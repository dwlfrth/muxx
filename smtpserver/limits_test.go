package smtpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/adns"
	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/smtpclient"
	"github.com/dwlfrth/muxx/store"
)

// TestDeliverStoreError checks that a message we fail to store is refused with a
// temporary error, so the sender tries again. The failure was counted twice for one
// recipient, which looked like a partial failure: we accepted the message and sent
// a DSN, and the message was lost.
func TestDeliverStoreError(t *testing.T) {
	resolver := &dns.MockResolver{
		A:   map[string][]string{"example.org.": {"127.0.0.10"}},
		PTR: map[string][]string{"127.0.0.10": {"example.org."}},
		TXT: map[string][]string{"example.org.": {"v=spf1 ip4:127.0.0.10 -all"}},
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), resolver)
	defer ts.close()

	// Message files cannot be created below a regular file.
	msgDir := filepath.Join(ts.acc.Dir, "msg")
	tcheck(t, os.RemoveAll(msgDir), "removing message directory")
	tcheck(t, os.WriteFile(msgDir, nil, 0600), "writing file")
	defer os.Remove(msgDir)
	// This check on closing accounts does not expect the file.
	defer func(v bool) { store.CheckConsistencyOnClose = v }(store.CheckConsistencyOnClose)
	store.CheckConsistencyOnClose = false

	for _, rcptTo := range []string{"mjl@mox.example", "public@mox.example"} {
		ts.run(func(client *smtpclient.Client) {
			err := client.Deliver(ctxbg, "remote@example.org", rcptTo, int64(len(deliverMessage)), strings.NewReader(deliverMessage), false, false, false)
			ts.smtpErr(err, &smtpclient.Error{Permanent: false, Code: smtp.C451LocalErr, Secode: smtp.SeSys3Other0})
		})
	}
	n, err := queue.Count(ctxbg)
	tcheck(t, err, "count queue")
	tcompare(t, n, 0)
}

// TestTLSHandshakeConnectionLimit checks that connections waiting for a TLS
// handshake count for the limit of open connections per address: they were only
// counted after it, so any number could be kept open for the handshake's minute.
func TestTLSHandshakeConnectionLimit(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()

	const limit = 30
	for i := range limit + 1 {
		serverConn, clientConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve("test", int64(i), dns.Domain{ASCII: "mox.example"}, ts.serverConfig, serverConn, ts.resolver, true, true, false, false, 100<<20, true, true, true, nil, 0)
		}()
		defer func() { <-done }()
		defer clientConn.Close()

		// The server waits for our TLS client hello, or has closed the connection.
		clientConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := clientConn.Read(make([]byte, 1))
		if i < limit && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("connection %d: got %v, expected it to stay open", i, err)
		} else if i == limit && !errors.Is(err, io.EOF) {
			t.Fatalf("connection %d: got %v, expected it to be closed", i, err)
		}
	}
}

// TestTLSConnectionLimitRelease checks that a connection that failed its TLS
// handshake no longer counts.
func TestTLSConnectionLimitRelease(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	ts.submission = true
	ts.immediateTLS = true
	ts.clientConfig = &tls.Config{InsecureSkipVerify: true}
	for range 40 {
		ts.runRaw(func(conn net.Conn) {
			conn.(*tls.Conn).NetConn().Close()
		})
	}
	ts.runRaw(func(conn net.Conn) {
		defer conn.Close()
		buf := make([]byte, 4)
		_, err := io.ReadFull(conn, buf)
		tcheck(t, err, "read greeting")
		tcompare(t, string(buf), "220 ")
	})
}

// TestReasonLongWords checks that the reason header stays small: it lists words of
// the message known to the junk filter, which can be 32 KB each, and a header that
// is too large makes the message a single part for clients.
func TestReasonLongWords(t *testing.T) {
	resolver := &dns.MockResolver{A: map[string][]string{"example.org.": {"127.0.0.10"}}, PTR: map[string][]string{"127.0.0.10": {"example.org."}}}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/junk/mox.conf"), resolver)
	defer ts.close()

	var words []string
	for i := range 20 {
		words = append(words, strings.Repeat("a", 15000)+"b"+strings.Repeat("e", i+1))
	}
	msg := strings.Replace(deliverMessage, "test email", strings.Join(words, "\r\n"), 1)
	for range 3 {
		tinsertmsg(t, ts.acc, "Archive", &store.Message{Flags: store.Flags{Junk: true}, Size: int64(len(msg))}, msg)
	}
	tretrain(t, ts.acc)

	ts.run(func(client *smtpclient.Client) {
		err := client.Deliver(ctxbg, "remote@example.org", "mjl@mox.example", int64(len(msg)), strings.NewReader(msg), false, false, false)
		tcheck(t, err, "deliver") // Accepted: too few ham messages for a significant result.
	})
	m, err := bstore.QueryDB[store.Message](ctxbg, ts.acc.DB).SortDesc("ID").Limit(1).Get()
	tcheck(t, err, "get message")
	if !strings.Contains(string(m.MsgPrefix), "(spam words:") || !strings.Contains(string(m.MsgPrefix), "aaaaaaaaaa") {
		t.Fatalf("no spam words in reason header: %.2000s", m.MsgPrefix)
	}
	if len(m.MsgPrefix) > 8*1024 {
		t.Fatalf("headers added to message are %d bytes", len(m.MsgPrefix))
	}
	_, err = message.Parse(pkglog.Logger, false, ts.acc.MessageReader(m))
	tcheck(t, err, "parse stored message")
}

// dnsblResolver calls lookup for the DNSBL lookup of the remote address.
type dnsblResolver struct {
	dns.Resolver
	lookup func()
}

func (r dnsblResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, adns.Result, error) {
	if host == "10.0.0.127.dnsbl.example." {
		r.lookup()
	}
	return r.Resolver.LookupIP(ctx, network, host)
}

// TestJunkFilterClosedForDNSBL checks that the account's junk filter is closed
// during DNSBL lookups: those can take 30 seconds each, and other deliveries to the
// account wait 5 seconds for the filter, then get a temporary error.
func TestJunkFilterClosedForDNSBL(t *testing.T) {
	mock := &dns.MockResolver{
		A: map[string][]string{
			"example.org.":             {"127.0.0.10"},
			"2.0.0.127.dnsbl.example.": {"127.0.0.2"}, // For healthcheck.
		},
		PTR: map[string][]string{"127.0.0.10": {"example.org."}},
	}
	var ts *testserver
	openErr := fmt.Errorf("no dnsbl lookup")
	ts = newTestServer(t, filepath.FromSlash("../testdata/smtp/junk/mox.conf"), dnsblResolver{mock, func() {
		jf, _, err := ts.acc.OpenJunkFilter(ctxbg, pkglog)
		if err == nil {
			err = jf.Close()
		}
		openErr = err
	}})
	defer ts.close()
	ts.dnsbls = []dns.Domain{{ASCII: "dnsbl.example"}}
	ts.run(func(client *smtpclient.Client) {
		err := client.Deliver(ctxbg, "remote@example.org", "mjl@mox.example", int64(len(deliverMessage)), strings.NewReader(deliverMessage), false, false, false)
		tcheck(t, err, "deliver")
	})
	tcheck(t, openErr, "opening junk filter during dnsbl lookup")
}

// TestAuthParamIncomplete checks that an incomplete hexadecimal value in the AUTH
// parameter is a syntax error: it was an unhandled panic.
func TestAuthParamIncomplete(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{A: map[string][]string{"example.org.": {"127.0.0.10"}}})
	defer ts.close()
	ts.runRaw(func(conn net.Conn) {
		defer conn.Close()
		tc := textproto.NewConn(conn)
		_, _, err := tc.ReadResponse(220)
		tcheck(t, err, "greeting")
		for _, cmd := range []struct {
			line string
			code int
		}{
			{"EHLO example.org", 250},
			{"MAIL FROM:<remote@example.org> AUTH=+", 501},
			{"MAIL FROM:<remote@example.org> AUTH=a+2", 501},
			{"MAIL FROM:<remote@example.org> AUTH=a+2B", 250},
		} {
			tcheck(t, tc.PrintfLine("%s", cmd.line), "write command")
			_, _, err := tc.ReadResponse(cmd.code)
			tcheck(t, err, cmd.line)
		}
	})
}

// TestLoginAttemptMechanism checks that the mechanism is recorded for a login that
// fails before the credentials are read.
func TestLoginAttemptMechanism(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()
	ts.submission = true
	ts.runRaw(func(conn net.Conn) {
		defer conn.Close()
		tc := textproto.NewConn(conn)
		_, _, err := tc.ReadResponse(220)
		tcheck(t, err, "greeting")
		for _, cmd := range []struct {
			line string
			code int
		}{
			{"EHLO example.org", 250},
			{"AUTH LOGIN bWpsQG1veC5leGFtcGxl", 334},
			{"d3Jvbmc=", 535},
		} {
			tcheck(t, tc.PrintfLine("%s", cmd.line), "write command")
			_, _, err := tc.ReadResponse(cmd.code)
			tcheck(t, err, cmd.line)
		}
	})
	// Login attempts are written in the background.
	var l []store.LoginAttempt
	for range 100 {
		var err error
		l, err = store.LoginAttemptList(ctxbg, "", 0)
		tcheck(t, err, "list login attempts")
		if len(l) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	tcompare(t, len(l), 1)
	tcompare(t, l[0].AuthMech, "login")
	tcompare(t, l[0].LoginAddress, "mjl@mox.example")
}

// TestRequireTLSForDelivery checks that a listener that requires TLS for delivery
// refuses recipients without it, except addresses for TLS reports.
func TestRequireTLSForDelivery(t *testing.T) {
	resolver := dns.MockResolver{A: map[string][]string{"example.org.": {"127.0.0.10"}}}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/tlsrpt/mox.conf"), resolver)
	defer ts.close()

	dest := mox.Conf.Dynamic.Accounts["mjl"].Destinations["mjl@mox.example"]
	for _, reports := range []bool{false, true} {
		mox.Conf.AccountDestinationsLocked["mjl@mox.example"] = func() mox.AccountDestination {
			ad := mox.Conf.AccountDestinationsLocked["mjl@mox.example"]
			dest.HostTLSReports, dest.DomainTLSReports = reports, false
			ad.Destination = dest
			return ad
		}()
		serverConn, clientConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve("test", 1, dns.Domain{ASCII: "mox.example"}, ts.serverConfig, serverConn, ts.resolver, false, false, false, false, 100<<20, true, true, true, nil, 0)
		}()
		tc := textproto.NewConn(clientConn)
		_, _, err := tc.ReadResponse(220)
		tcheck(t, err, "greeting")
		code := 530
		if reports {
			code = 250
		}
		for _, cmd := range []struct {
			line string
			code int
		}{
			{"EHLO example.org", 250},
			{"MAIL FROM:<remote@example.org>", 250},
			{"RCPT TO:<mjl@mox.example>", code},
		} {
			tcheck(t, tc.PrintfLine("%s", cmd.line), "write command")
			_, _, err := tc.ReadResponse(cmd.code)
			tcheck(t, err, cmd.line)
		}
		clientConn.Close()
		<-done
	}
}
