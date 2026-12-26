package main

import (
	"context"
	cryptorand "crypto/rand"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dwlfrth/muxx/dmarcdb"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/http"
	"github.com/dwlfrth/muxx/imapserver"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/mtastsdb"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/rspamd"
	"github.com/dwlfrth/muxx/smtpserver"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/tlsrptdb"
	"github.com/dwlfrth/muxx/tlsrptsend"
)

func shutdown(log mlog.Log) {
	// We indicate we are shutting down. Causes new connections and new SMTP commands
	// to be rejected. Should stop active connections pretty quickly.
	mox.ShutdownCancel()

	// Now we are going to wait for all connections to be gone, up to a timeout.
	done := mox.Connections.Done()
	second := time.Tick(time.Second)
	select {
	case <-done:
		log.Print("connections shutdown, waiting until 1 second passed")
		<-second

	case <-time.Tick(3 * time.Second):
		// We now cancel all pending operations, and set an immediate deadline on sockets.
		// Should get us a clean shutdown relatively quickly.
		mox.ContextCancel()
		mox.Connections.Shutdown()

		second := time.Tick(time.Second)
		select {
		case <-done:
			log.Print("no more connections, shutdown is clean, waiting until 1 second passed")
			<-second // Still wait for second, giving processes like imports a chance to clean up.
		case <-second:
			log.Print("shutting down with pending sockets")
		}
	}
	err := os.Remove(mox.DataDirPath("ctl"))
	log.Check(err, "removing ctl unix domain socket during shutdown")
}

// start initializes all packages, starts all listeners and the switchboard
// goroutine, then returns.
func start(mtastsdbRefresher, sendDMARCReports, sendTLSReports, skipForkExec bool) error {
	if mox.Conf.Static.Rspamd != nil {
		// Only with rspamd configured, so the metrics don't appear otherwise.
		rspamd.Register()
	}

	smtpserver.Listen()
	imapserver.Listen()
	http.Listen()

	if !skipForkExec {
		// If we were just launched as root, fork and exec as unprivileged user, handing
		// over the bound sockets to the new process. We'll get to this same code path
		// again, skipping this if block, continuing below with the actual serving.
		if os.Getuid() == 0 {
			mox.ForkExecUnprivileged()
			panic("cannot happen")
		} else {
			mox.CleanupPassedFiles()
		}
	}

	if err := mtastsdb.Init(mtastsdbRefresher); err != nil {
		return fmt.Errorf("mtastsdb init: %s", err)
	}

	if err := tlsrptdb.Init(); err != nil {
		return fmt.Errorf("tlsrptdb init: %s", err)
	}

	if err := dmarcdb.Init(); err != nil {
		return fmt.Errorf("dmarcdb init: %s", err)
	}

	if err := store.Init(mox.Context); err != nil {
		return fmt.Errorf("store init: %s", err)
	}

	done := make(chan struct{}) // Goroutines for messages and webhooks, and cleaners.
	if err := queue.Start(dns.StrictResolver{Pkg: "queue"}, done); err != nil {
		return fmt.Errorf("queue start: %s", err)
	}

	if sendDMARCReports {
		dmarcdb.Start(dns.StrictResolver{Pkg: "dmarcdb"})
	}

	if sendTLSReports {
		tlsrptsend.Start(dns.StrictResolver{Pkg: "tlsrptsend"})
	}

	store.StartAuthCache()
	smtpserver.Serve()
	imapserver.Serve()
	http.Serve()

	go func() {
		store.Switchboard()
		<-make(chan struct{})
	}()
	return nil
}

// receivedIDInit initializes the key and random buffer for creating opaque SMTP
// transaction IDs based on "cid"s, creating the file if needed.
func receivedIDInit(log mlog.Log, path string) {
	buf, err := os.ReadFile(path)
	if err != nil || len(buf) != 16+8 {
		buf = make([]byte, 16+8)
		cryptorand.Read(buf)
		if err := os.WriteFile(path, buf, 0640); err != nil {
			log.Fatalx("writing receivedid.key", err, slog.String("path", path))
		}
	}
	if err := mox.ReceivedIDInit(buf[:16], buf[16:]); err != nil {
		log.Fatalx("init receivedid", err)
	}
}

// listenCtl starts serving commands on the unix domain socket "ctl", replacing
// the socket of an earlier process.
func listenCtl(log mlog.Log) {
	ctlpath := mox.DataDirPath("ctl")
	_ = os.Remove(ctlpath)
	ln, err := net.Listen("unix", ctlpath)
	if err != nil {
		log.Fatalx("listen on ctl unix domain socket", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				log.Printx("accept for ctl", err)
				time.Sleep(time.Second) // E.g. out of file descriptors.
				continue
			}
			cid := mox.Cid()
			ctx := context.WithValue(mox.Context, mlog.CidKey, cid)
			go servectl(ctx, cid, log.WithCid(cid), conn, func() { shutdown(log) })
		}
	}()
}

// waitShutdown waits for a signal to stop, shuts down gracefully and exits.
func waitShutdown(log mlog.Log) {
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	sig := <-sigc
	log.Print("shutting down, waiting max 3s for existing connections", slog.Any("signal", sig))
	shutdown(log)
	if num, ok := sig.(syscall.Signal); ok {
		os.Exit(int(num))
	}
	os.Exit(1)
}
