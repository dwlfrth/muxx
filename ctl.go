package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/imapserver"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webapi"
)

// ctl represents a connection to the ctl unix domain socket of a running mox instance.
// ctl provides functions to read/write commands/responses/data streams.
type ctl struct {
	cmd  string // Set for server-side of commands.
	conn net.Conn
	r    *bufio.Reader // Reads from conn.
	x    any           // If set, errors are handled by calling panic(x) instead of log.Fatal.
	log  mlog.Log      // If set, along with x, logging is done here.
}

func newCtl(conn net.Conn, log mlog.Log) *ctl {
	return &ctl{conn: conn, r: bufio.NewReader(conn), log: log}
}

// xctl opens a ctl connection.
func xctl() *ctl {
	p := mox.DataDirPath("ctl")
	conn, err := net.Dial("unix", p)
	if err != nil {
		log.Fatalf("connecting to control socket at %q: %v", p, err)
	}
	ctl := newCtl(conn, mlog.Log{})
	version := ctl.xread()
	if version != "ctlv0" {
		log.Fatalf("ctl protocol mismatch, got %q, expected ctlv0", version)
	}
	return ctl
}

// Interpret msg as an error.
// If ctl.x is set, the string is also written to the ctl to be interpreted as error by the other party.
func (c *ctl) xerror(msg string) {
	if c.x == nil {
		log.Fatalln(msg)
	}
	c.log.Debug("ctl error", slog.String("err", msg), slog.String("cmd", c.cmd))
	fmt.Fprintln(c.conn, singleLine(msg))
	panic(c.x)
}

// Check if err is not nil. If so, handle error through ctl.x or log.Fatal. If
// ctl.x is set, the error string is written to ctl, to be interpreted as an error
// by the command reading from ctl.
func (c *ctl) xcheck(err error, msg string) {
	if err == nil {
		return
	}
	if c.x == nil {
		log.Fatalf("%s: %s", msg, err)
	}
	c.log.Debugx(msg, err, slog.String("cmd", c.cmd))
	fmt.Fprintln(c.conn, singleLine(fmt.Sprintf("%s: %s", msg, err)))
	panic(c.x)
}

// Commands, parameters and responses are lines, so cannot contain newlines.
func singleLine(s string) string {
	return strings.ReplaceAll(s, "\n", " ")
}

// Read a line and return it without trailing newline.
func (c *ctl) xread() string {
	line, err := c.r.ReadString('\n')
	c.xcheck(err, "read from ctl")
	return strings.TrimSuffix(line, "\n")
}

// Read a line. If not "ok", the string is interpreted as an error.
func (c *ctl) xreadok() {
	line := c.xread()
	if line != "ok" {
		c.xerror(line)
	}
}

// Write a string, typically a command or parameter. A newline in it would make the
// rest of the text the next parameter or command: refused for a client, replaced by
// a server.
func (c *ctl) xwrite(text string) {
	if c.x == nil && strings.Contains(text, "\n") {
		log.Fatalln("parameter must not contain a newline")
	}
	text = singleLine(text)
	_, err := fmt.Fprintln(c.conn, text)
	c.xcheck(err, "write")
}

// Write "ok" to indicate success.
func (c *ctl) xwriteok() {
	c.xwrite("ok")
}

// Copy data from a stream from ctl to dst.
func (c *ctl) xstreamto(dst io.Writer) {
	_, err := io.Copy(dst, c.reader())
	c.xcheck(err, "reading message")
}

// Copy data from src to a stream to ctl.
func (c *ctl) xstreamfrom(src io.Reader) {
	xw := c.writer()
	_, err := io.Copy(xw, src)
	c.xcheck(err, "copying")
	xw.xclose()
}

// Writer returns an io.Writer for a data stream to ctl.
// When done writing, caller must call xclose to signal the end of the stream.
func (c *ctl) writer() *ctlwriter {
	return &ctlwriter{c}
}

// Reader returns an io.Reader for a data stream from ctl.
func (c *ctl) reader() *ctlreader {
	return &ctlreader{ctl: c}
}

// The functions below are for the server side: reading parameters and writing
// results of commands.

func (c *ctl) xreadid() int64 {
	id, err := strconv.ParseInt(c.xread(), 10, 64)
	c.xcheck(err, "parsing id")
	return id
}

func (c *ctl) xreadbool(what string) bool {
	s := c.xread()
	if s != "true" && s != "false" {
		c.xerror(fmt.Sprintf("parsing %s: invalid boolean %q", what, s))
	}
	return s == "true"
}

func (c *ctl) xreaddomain() dns.Domain {
	d, err := dns.ParseDomain(c.xread())
	c.xcheck(err, "parsing domain")
	return d
}

func (c *ctl) xreadaddress() smtp.Address {
	addr, err := smtp.ParseAddress(c.xread())
	c.xcheck(err, "parsing address")
	return addr
}

func xreadJSON[T any](c *ctl) (v T) {
	dec := json.NewDecoder(strings.NewReader(c.xread()))
	dec.DisallowUnknownFields()
	err := dec.Decode(&v)
	c.xcheck(err, "parsing from ctl as json")
	return v
}

// Write "ok" and the number of changed items, or the error.
func (c *ctl) xwritecount(n int, err error, msg string) {
	c.xcheck(err, msg)
	c.xwriteok()
	c.xwrite(fmt.Sprintf("%d", n))
}

// Write the first element of a list of at most one as stream with indented JSON.
func xwritefirst[T any](c *ctl, l []T, err error, msg string) {
	c.xcheck(err, msg)
	if len(l) == 0 {
		c.xerror(msg + ": not found")
	}
	c.xwriteok()
	xw := c.writer()
	enc := json.NewEncoder(xw)
	enc.SetIndent("", "\t")
	err = enc.Encode(l[0])
	c.xcheck(err, "encoding as json")
	xw.xclose()
}

// Write a header and lines as stream, for a list.
func (c *ctl) xwritelist(header string, lines []string) {
	c.xwriteok()
	xw := c.writer()
	fmt.Fprintln(xw, header)
	for _, line := range lines {
		fmt.Fprintln(xw, line)
	}
	if len(lines) == 0 {
		fmt.Fprintln(xw, "(none)")
	}
	xw.xclose()
}

/*
Ctlwriter and ctlreader implement the writing and reading a data stream. They
implement the io.Writer and io.Reader interface. In the protocol below each
non-data message ends with a newline that is typically stripped when
interpreting.

Zero or more data transactions:

	> "123" (for data size) or an error message
	> data, 123 bytes
	< "ok" or an error message

Followed by a end of stream indicated by zero data bytes message:

	> "0"
*/

type ctlwriter struct {
	*ctl
}

// Write implements io.Writer. Errors are handled as for ctl.
func (s *ctlwriter) Write(buf []byte) (int, error) {
	if len(buf) == 0 {
		// Zero bytes would end the stream.
		return 0, nil
	}
	s.xwrite(fmt.Sprintf("%d", len(buf)))
	_, err := s.conn.Write(buf)
	s.xcheck(err, "write data")
	s.xreadok()
	return len(buf), nil
}

func (s *ctlwriter) xclose() {
	s.xwrite("0")
}

type ctlreader struct {
	*ctl
	eof      bool
	npending int // Number of bytes that can still be read until a new count line must be read.
}

// Read implements io.Reader. Errors other than EOF are handled as for ctl.
func (s *ctlreader) Read(buf []byte) (N int, Err error) {
	if s.eof {
		return 0, io.EOF
	}
	if s.npending == 0 {
		line := s.xread()
		n, err := strconv.ParseInt(line, 10, 32)
		if err != nil || n < 0 {
			s.xerror(line)
		}
		if n == 0 {
			s.eof = true
			return 0, io.EOF
		}
		s.npending = int(n)
	}
	n, err := s.r.Read(buf[:min(len(buf), s.npending)])
	s.xcheck(err, "read from ctl")
	s.npending -= n
	if s.npending == 0 {
		s.xwriteok()
	}
	return n, nil
}

// servectl handles requests on the unix domain socket "ctl", e.g. for graceful shutdown, local mail delivery.
func servectl(ctx context.Context, cid int64, log mlog.Log, conn net.Conn, shutdown func()) {
	log.Debug("ctl connection")

	var stop = struct{}{} // Sentinel value for panic and recover.
	xctl := newCtl(conn, log)
	xctl.x = stop
	defer func() {
		x := recover()
		if x == nil || x == stop {
			return
		}
		log.Error("servectl panic", slog.Any("err", x), slog.String("cmd", xctl.cmd))
		debug.PrintStack()
		metrics.PanicInc(metrics.Ctl)
	}()

	defer func() {
		err := conn.Close()
		log.Check(err, "close ctl connection")
	}()

	xctl.xwrite("ctlv0")
	for {
		servectlcmd(ctx, xctl, cid, shutdown)
	}
}

func servectlcmd(ctx context.Context, xctl *ctl, cid int64, shutdown func()) {
	log := xctl.log
	cmd := xctl.xread()
	xctl.cmd = cmd
	log.Info("ctl command", slog.String("cmd", cmd))
	switch cmd {
	case "stop":
		shutdown()
		os.Exit(0)

	case "deliver":
		/* The protocol, double quoted are literals.

		> "deliver"
		> address
		< "ok"
		> stream
		< "ok"
		*/

		to := xctl.xread()
		a, _, addr, err := store.OpenEmail(log, to, false)
		xctl.xcheck(err, "lookup destination address")
		defer func() {
			err := a.Close()
			log.Check(err, "closing account after delivering message")
		}()

		msgFile, err := store.CreateMessageTemp(log, "ctl-deliver")
		xctl.xcheck(err, "creating temporary message file")
		defer store.CloseRemoveTempFile(log, msgFile, "deliver message")
		mw := message.NewWriter(msgFile)
		xctl.xwriteok()

		xctl.xstreamto(mw)
		err = msgFile.Sync()
		xctl.xcheck(err, "syncing message to storage")

		m := store.Message{
			Received: time.Now(),
			Size:     mw.Size,
		}

		a.WithWLock(func() {
			err := a.DeliverDestination(log, addr, &m, msgFile)
			xctl.xcheck(err, "delivering message")
			log.Info("message delivered through ctl", slog.Any("to", to))
		})

		xctl.xwriteok()

	case "setaccountpassword":
		/* protocol:
		> "setaccountpassword"
		> account
		> password
		< "ok" or error
		*/

		account := xctl.xread()
		pw := xctl.xread()

		acc, err := store.OpenAccount(log, account, false)
		xctl.xcheck(err, "open account")
		defer func() {
			err := acc.Close()
			log.Check(err, "closing account after setting password")
		}()

		err = acc.SetPassword(log, pw)
		xctl.xcheck(err, "setting password")
		xctl.xwriteok()

	case "queueholdruleslist":
		/* protocol:
		> "queueholdruleslist"
		< "ok"
		< stream
		*/
		l, err := queue.HoldRuleList(ctx)
		xctl.xcheck(err, "listing hold rules")
		var lines []string
		for _, hr := range l {
			var elems []string
			if hr.Account != "" {
				elems = append(elems, fmt.Sprintf("account %q", hr.Account))
			}
			if !hr.SenderDomain.IsZero() {
				elems = append(elems, fmt.Sprintf("sender domain %q", hr.SenderDomain.Name()))
			}
			if !hr.RecipientDomain.IsZero() {
				elems = append(elems, fmt.Sprintf("recipient domain %q", hr.RecipientDomain.Name()))
			}
			if len(elems) == 0 {
				elems = []string{"all messages"}
			}
			lines = append(lines, fmt.Sprintf("id %d: %s", hr.ID, strings.Join(elems, ", ")))
		}
		xctl.xwritelist("hold rules:", lines)

	case "queueholdrulesadd":
		/* protocol:
		> "queueholdrulesadd"
		> account
		> senderdomainstr
		> recipientdomainstr
		< "ok" or error
		*/
		var hr queue.HoldRule
		hr.Account = xctl.xread()
		senderdomstr := xctl.xread()
		rcptdomstr := xctl.xread()
		var err error
		hr.SenderDomain, err = dns.ParseDomain(senderdomstr)
		xctl.xcheck(err, "parsing sender domain")
		hr.RecipientDomain, err = dns.ParseDomain(rcptdomstr)
		xctl.xcheck(err, "parsing recipient domain")
		hr, err = queue.HoldRuleAdd(ctx, log, hr)
		xctl.xcheck(err, "add hold rule")
		xctl.xwriteok()

	case "queueholdrulesremove":
		/* protocol:
		> "queueholdrulesremove"
		> id
		< "ok" or error
		*/
		err := queue.HoldRuleRemove(ctx, log, xctl.xreadid())
		xctl.xcheck(err, "remove hold rule")
		xctl.xwriteok()

	case "queuelist":
		/* protocol:
		> "queuelist"
		> filters as json
		> sort as json
		< "ok"
		< stream
		*/
		f := xreadJSON[queue.Filter](xctl)
		s := xreadJSON[queue.Sort](xctl)
		qmsgs, err := queue.List(ctx, f, s)
		xctl.xcheck(err, "listing queue")
		var lines []string
		for _, qm := range qmsgs {
			var lastAttempt string
			if qm.LastAttempt != nil {
				lastAttempt = time.Since(*qm.LastAttempt).Round(time.Second).String()
			}
			lines = append(lines, fmt.Sprintf("%5d %s from:%s to:%s next %s last %s error %q", qm.ID, qm.Queued.Format(time.RFC3339), qm.Sender().LogString(), qm.Recipient().LogString(), -time.Since(qm.NextAttempt).Round(time.Second), lastAttempt, qm.LastResult().Error))
		}
		xctl.xwritelist("messages:", lines)

	case "queueholdset":
		/* protocol:
		> "queueholdset"
		> queuefilters as json
		> "true" or "false"
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.Filter](xctl)
		hold := xctl.xread() == "true"
		count, err := queue.HoldSet(ctx, f, hold)
		xctl.xwritecount(count, err, "setting on hold status for messages")

	case "queueschedule":
		/* protocol:
		> "queueschedule"
		> queuefilters as json
		> relative to now
		> duration
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.Filter](xctl)
		relnow := xctl.xread()
		duration := xctl.xread()
		d, err := time.ParseDuration(duration)
		xctl.xcheck(err, "parsing duration for next delivery attempt")
		var count int
		if relnow == "" {
			count, err = queue.NextAttemptAdd(ctx, f, d)
		} else {
			count, err = queue.NextAttemptSet(ctx, f, time.Now().Add(d))
		}
		xctl.xwritecount(count, err, "setting next delivery attempts in queue")

	case "queuetransport":
		/* protocol:
		> "queuetransport"
		> queuefilters as json
		> transport
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.Filter](xctl)
		transport := xctl.xread()
		count, err := queue.TransportSet(ctx, f, transport)
		xctl.xwritecount(count, err, "setting transport for messages in queue")

	case "queuerequiretls":
		/* protocol:
		> "queuerequiretls"
		> queuefilters as json
		> reqtls (empty string, "true" or "false")
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.Filter](xctl)
		reqtls := xctl.xread()
		var req *bool
		switch reqtls {
		case "":
		case "true":
			v := true
			req = &v
		case "false":
			v := false
			req = &v
		default:
			xctl.xcheck(fmt.Errorf("unknown value %q", reqtls), "parsing value")
		}
		count, err := queue.RequireTLSSet(ctx, f, req)
		xctl.xwritecount(count, err, "setting tls requirements on messages in queue")

	case "queuefail":
		/* protocol:
		> "queuefail"
		> queuefilters as json
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.Filter](xctl)
		count, err := queue.Fail(ctx, log, f)
		xctl.xwritecount(count, err, "marking messages from queue as failed")

	case "queuedrop":
		/* protocol:
		> "queuedrop"
		> queuefilters as json
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.Filter](xctl)
		count, err := queue.Drop(ctx, log, f)
		xctl.xwritecount(count, err, "dropping messages from queue")

	case "queuedump":
		/* protocol:
		> "queuedump"
		> id
		< "ok" or error
		< stream
		*/

		mr, err := queue.OpenMessage(ctx, xctl.xreadid())
		xctl.xcheck(err, "opening message")
		defer func() {
			err := mr.Close()
			log.Check(err, "closing message from queue")
		}()
		xctl.xwriteok()
		xctl.xstreamfrom(mr)

	case "queueretiredlist":
		/* protocol:
		> "queueretiredlist"
		> filters as json
		> sort as json
		< "ok"
		< stream
		*/
		f := xreadJSON[queue.RetiredFilter](xctl)
		s := xreadJSON[queue.RetiredSort](xctl)
		qmsgs, err := queue.RetiredList(ctx, f, s)
		xctl.xcheck(err, "listing retired queue")
		var lines []string
		for _, qm := range qmsgs {
			var lastAttempt string
			if qm.LastAttempt != nil {
				lastAttempt = time.Since(*qm.LastAttempt).Round(time.Second).String()
			}
			result := "failure"
			if qm.Success {
				result = "success"
			}
			sender, err := qm.Sender()
			xctl.xcheck(err, "parsing sender")
			lines = append(lines, fmt.Sprintf("%5d %s %s from:%s to:%s last %s error %q", qm.ID, qm.Queued.Format(time.RFC3339), result, sender.LogString(), qm.Recipient().LogString(), lastAttempt, qm.LastResult().Error))
		}
		xctl.xwritelist("retired messages:", lines)

	case "queueretiredprint":
		/* protocol:
		> "queueretiredprint"
		> id
		< "ok"
		< stream
		*/
		l, err := queue.RetiredList(ctx, queue.RetiredFilter{IDs: []int64{xctl.xreadid()}}, queue.RetiredSort{})
		xwritefirst(xctl, l, err, "getting retired message")

	case "queuehooklist":
		/* protocol:
		> "queuehooklist"
		> filters as json
		> sort as json
		< "ok"
		< stream
		*/
		f := xreadJSON[queue.HookFilter](xctl)
		s := xreadJSON[queue.HookSort](xctl)
		hooks, err := queue.HookList(ctx, f, s)
		xctl.xcheck(err, "listing webhooks")
		var lines []string
		for _, h := range hooks {
			var lastAttempt string
			if len(h.Results) > 0 {
				lastAttempt = time.Since(h.LastResult().Start).Round(time.Second).String()
			}
			lines = append(lines, fmt.Sprintf("%5d %s account:%s next %s last %s error %q url %s", h.ID, h.Submitted.Format(time.RFC3339), h.Account, time.Until(h.NextAttempt).Round(time.Second), lastAttempt, h.LastResult().Error, h.URL))
		}
		xctl.xwritelist("webhooks:", lines)

	case "queuehookschedule":
		/* protocol:
		> "queuehookschedule"
		> hookfilters as json
		> relative to now
		> duration
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.HookFilter](xctl)
		relnow := xctl.xread()
		duration := xctl.xread()
		d, err := time.ParseDuration(duration)
		xctl.xcheck(err, "parsing duration for next delivery attempt")
		var count int
		if relnow == "" {
			count, err = queue.HookNextAttemptAdd(ctx, f, d)
		} else {
			count, err = queue.HookNextAttemptSet(ctx, f, time.Now().Add(d))
		}
		xctl.xwritecount(count, err, "setting next delivery attempts in queue")

	case "queuehookcancel":
		/* protocol:
		> "queuehookcancel"
		> hookfilters as json
		< "ok" or error
		< count
		*/

		f := xreadJSON[queue.HookFilter](xctl)
		count, err := queue.HookCancel(ctx, log, f)
		xctl.xwritecount(count, err, "canceling webhooks in queue")

	case "queuehookprint":
		/* protocol:
		> "queuehookprint"
		> id
		< "ok"
		< stream
		*/
		l, err := queue.HookList(ctx, queue.HookFilter{IDs: []int64{xctl.xreadid()}}, queue.HookSort{})
		xwritefirst(xctl, l, err, "getting webhook")

	case "queuehookretiredlist":
		/* protocol:
		> "queuehookretiredlist"
		> filters as json
		> sort as json
		< "ok"
		< stream
		*/
		f := xreadJSON[queue.HookRetiredFilter](xctl)
		s := xreadJSON[queue.HookRetiredSort](xctl)
		l, err := queue.HookRetiredList(ctx, f, s)
		xctl.xcheck(err, "listing retired webhooks")
		var lines []string
		for _, h := range l {
			var lastAttempt string
			if len(h.Results) > 0 {
				lastAttempt = time.Since(h.LastResult().Start).Round(time.Second).String()
			}
			result := "success"
			if !h.Success {
				result = "failure"
			}
			lines = append(lines, fmt.Sprintf("%5d %s %s account:%s last %s error %q url %s", h.ID, h.Submitted.Format(time.RFC3339), result, h.Account, lastAttempt, h.LastResult().Error, h.URL))
		}
		xctl.xwritelist("retired webhooks:", lines)

	case "queuehookretiredprint":
		/* protocol:
		> "queuehookretiredprint"
		> id
		< "ok"
		< stream
		*/
		l, err := queue.HookRetiredList(ctx, queue.HookRetiredFilter{IDs: []int64{xctl.xreadid()}}, queue.HookRetiredSort{})
		xwritefirst(xctl, l, err, "getting retired webhook")

	case "queuesuppresslist":
		/* protocol:
		> "queuesuppresslist"
		> account (or empty)
		< "ok" or error
		< stream
		*/

		account := xctl.xread()
		l, err := queue.SuppressionList(ctx, account)
		xctl.xcheck(err, "listing suppressions")
		var lines []string
		for _, sup := range l {
			manual := "No"
			if sup.Manual {
				manual = "Yes"
			}
			lines = append(lines, fmt.Sprintf("%q\t%q\t%s\t%s\t%q\t%q", sup.Account, sup.OriginalAddress, manual, sup.Created.Round(time.Second), sup.BaseAddress, sup.Reason))
		}
		xctl.xwritelist("suppressions (account, address, manual, time added, base address, reason):", lines)

	case "queuesuppressadd":
		/* protocol:
		> "queuesuppressadd"
		> account
		> address
		< "ok" or error
		*/

		account := xctl.xread()
		addr := xctl.xreadaddress()
		if _, ok := mox.Conf.Account(account); !ok {
			xctl.xerror("unknown account")
		}
		sup := webapi.Suppression{
			Account: account,
			Manual:  true,
			Reason:  "added through muxx cli",
		}
		err := queue.SuppressionAdd(ctx, addr.Path(), &sup)
		xctl.xcheck(err, "adding suppression")
		xctl.xwriteok()

	case "queuesuppressremove":
		/* protocol:
		> "queuesuppressremove"
		> account
		> address
		< "ok" or error
		*/

		account := xctl.xread()
		addr := xctl.xreadaddress()
		err := queue.SuppressionRemove(ctx, account, addr.Path())
		xctl.xcheck(err, "removing suppression")
		xctl.xwriteok()

	case "queuesuppresslookup":
		/* protocol:
		> "queuesuppresslookup"
		> account or empty
		> address
		< "ok" or error
		< stream
		*/

		account := xctl.xread()
		addr := xctl.xreadaddress()
		if _, ok := mox.Conf.Account(account); !ok && account != "" {
			xctl.xerror("unknown account")
		}
		sup, err := queue.SuppressionLookup(ctx, account, addr.Path())
		xctl.xcheck(err, "looking up suppression")
		xctl.xwriteok()
		xw := xctl.writer()
		if sup == nil {
			fmt.Fprintln(xw, "not present")
		} else {
			manual := "no"
			if sup.Manual {
				manual = "yes"
			}
			fmt.Fprintf(xw, "present\nadded: %s\nmanual: %s\nbase address: %s\nreason: %q\n", sup.Created.Round(time.Second), manual, sup.BaseAddress, sup.Reason)
		}
		xw.xclose()

	case "importmaildir", "importmbox":
		mbox := cmd == "importmbox"
		ximportctl(ctx, xctl, mbox)

	case "domainadd":
		/* protocol:
		> "domainadd"
		> disabled as "true" or "false"
		> domain
		> account
		> localpart
		< "ok" or error
		*/
		disabled := xctl.xreadbool("disabled")
		d := xctl.xreaddomain()
		account := xctl.xread()
		localpart := xctl.xread()
		err := admin.DomainAdd(ctx, disabled, d, account, smtp.Localpart(localpart))
		xctl.xcheck(err, "adding domain")
		xctl.xwriteok()

	case "domainrm":
		/* protocol:
		> "domainrm"
		> domain
		< "ok" or error
		*/
		err := admin.DomainRemove(ctx, xctl.xreaddomain())
		xctl.xcheck(err, "removing domain")
		xctl.xwriteok()

	case "domaindisabled":
		/* protocol:
		> "domaindisabled"
		> domain
		> "true" or "false"
		< "ok" or error
		*/
		domain := xctl.xread()
		disabled := xctl.xreadbool("disabled")
		err := admin.DomainSave(ctx, domain, func(d *config.Domain) error {
			d.Disabled = disabled
			return nil
		})
		xctl.xcheck(err, "saving domain")
		xctl.xwriteok()

	case "accountadd":
		/* protocol:
		> "accountadd"
		> account
		> address
		< "ok" or error
		*/
		account := xctl.xread()
		address := xctl.xread()
		err := admin.AccountAdd(ctx, account, address)
		xctl.xcheck(err, "adding account")
		xctl.xwriteok()

	case "accountrm":
		/* protocol:
		> "accountrm"
		> account
		< "ok" or error
		*/
		account := xctl.xread()
		err := admin.AccountRemove(ctx, account)
		xctl.xcheck(err, "removing account")
		xctl.xwriteok()

	case "accountlist":
		/* protocol:
		> "accountlist"
		< "ok" or error
		< stream
		*/
		xctl.xwriteok()
		xw := xctl.writer()
		all, disabled := mox.Conf.AccountsDisabled()
		slices.Sort(all)
		for _, account := range all {
			var extra string
			if slices.Contains(disabled, account) {
				extra += "\t(disabled)"
			}
			fmt.Fprintf(xw, "%s%s\n", account, extra)
		}
		xw.xclose()

	case "accountaddresses":
		/* protocol:
		> "accountaddresses"
		> account
		< "ok" or error
		< stream
		*/
		account := xctl.xread()
		accConf, ok := mox.Conf.Account(account)
		if !ok {
			xctl.xerror("no such account")
		}
		xctl.xwriteok()
		xw := xctl.writer()
		for _, addr := range slices.Sorted(maps.Keys(accConf.Destinations)) {
			fmt.Fprintf(xw, "%s\n", addr)
		}
		xw.xclose()

	case "accountdisabled":
		/* protocol:
		> "accountdisabled"
		> account
		> message (if empty, then enabled)
		< "ok" or error
		*/
		account := xctl.xread()
		message := xctl.xread()

		acc, err := store.OpenAccount(log, account, false)
		xctl.xcheck(err, "open account")
		defer func() {
			err := acc.Close()
			log.Check(err, "closing account")
		}()

		err = admin.AccountSave(ctx, account, func(acc *config.Account) {
			acc.LoginDisabled = message
		})
		xctl.xcheck(err, "saving account")

		err = acc.SessionsClear(ctx, xctl.log)
		xctl.xcheck(err, "clearing active web sessions")

		xctl.xwriteok()

	case "tlspubkeylist":
		/* protocol:
		> "tlspubkeylist"
		> account (or empty)
		< "ok" or error
		< stream
		*/
		accountOpt := xctl.xread()
		tlspubkeys, err := store.TLSPublicKeyList(ctx, accountOpt)
		xctl.xcheck(err, "list tls public keys")
		xctl.xwriteok()
		xw := xctl.writer()
		fmt.Fprintf(xw, "# fingerprint, type, name, account, login address, no imap preauth (%d)\n", len(tlspubkeys))
		for _, k := range tlspubkeys {
			fmt.Fprintf(xw, "%s\t%s\t%q\t%s\t%s\t%v\n", k.Fingerprint, k.Type, k.Name, k.Account, k.LoginAddress, k.NoIMAPPreauth)
		}
		xw.xclose()

	case "tlspubkeyget":
		/* protocol:
		> "tlspubkeyget"
		> fingerprint
		< "ok" or error
		< type
		< name
		< account
		< address
		< noimappreauth (true/false)
		< stream (certder)
		*/
		fp := xctl.xread()
		tlspubkey, err := store.TLSPublicKeyGet(ctx, fp)
		xctl.xcheck(err, "looking up tls public key")
		xctl.xwriteok()
		xctl.xwrite(tlspubkey.Type)
		xctl.xwrite(tlspubkey.Name)
		xctl.xwrite(tlspubkey.Account)
		xctl.xwrite(tlspubkey.LoginAddress)
		xctl.xwrite(fmt.Sprintf("%v", tlspubkey.NoIMAPPreauth))
		xctl.xstreamfrom(bytes.NewReader(tlspubkey.CertDER))

	case "tlspubkeyadd":
		/* protocol:
		> "tlspubkeyadd"
		> loginaddress
		> name (or empty)
		> noimappreauth (true/false)
		> stream (certder)
		< "ok" or error
		*/
		loginAddress := xctl.xread()
		name := xctl.xread()
		noimappreauth := xctl.xreadbool("noimappreauth")
		var b bytes.Buffer
		xctl.xstreamto(&b)
		tlspubkey, err := store.ParseTLSPublicKeyCert(b.Bytes())
		xctl.xcheck(err, "parsing certificate")
		if name != "" {
			tlspubkey.Name = name
		}
		acc, _, _, err := store.OpenEmail(xctl.log, loginAddress, false)
		xctl.xcheck(err, "open account for address")
		defer func() {
			err := acc.Close()
			xctl.log.Check(err, "close account")
		}()
		tlspubkey.Account = acc.Name
		tlspubkey.LoginAddress = loginAddress
		tlspubkey.NoIMAPPreauth = noimappreauth

		err = store.TLSPublicKeyAdd(ctx, &tlspubkey)
		xctl.xcheck(err, "adding tls public key")
		xctl.xwriteok()

	case "tlspubkeyrm":
		/* protocol:
		> "tlspubkeyrm"
		> fingerprint
		< "ok" or error
		*/
		fp := xctl.xread()
		err := store.TLSPublicKeyRemove(ctx, fp)
		xctl.xcheck(err, "removing tls public key")
		xctl.xwriteok()

	case "addressadd":
		/* protocol:
		> "addressadd"
		> address
		> account
		< "ok" or error
		*/
		address := xctl.xread()
		account := xctl.xread()
		err := admin.AddressAdd(ctx, address, account)
		xctl.xcheck(err, "adding address")
		xctl.xwriteok()

	case "addressrm":
		/* protocol:
		> "addressrm"
		> address
		< "ok" or error
		*/
		address := xctl.xread()
		err := admin.AddressRemove(ctx, address)
		xctl.xcheck(err, "removing address")
		xctl.xwriteok()

	case "addressaccount":
		/* protocol:
		> "addressaccount"
		> address
		< "ok" or error
		< account
		*/
		address := xctl.xread()
		var addr smtp.Address
		if strings.HasPrefix(address, "@") {
			// Handle catchall address.
			dom, err := dns.ParseDomain(address[1:])
			xctl.xcheck(err, "parsing domain")
			addr = smtp.Address{Domain: dom}
		} else {
			var err error
			addr, err = smtp.ParseAddress(address)
			xctl.xcheck(err, "parsing address")
		}
		account, _, _, _, err := mox.LookupAddress(addr.Localpart, addr.Domain, true, false, true)
		xctl.xcheck(err, "looking up address")
		xctl.xwriteok()
		xctl.xwrite(account)

	case "aliaslist":
		/* protocol:
		> "aliaslist"
		> domain
		< "ok" or error
		< stream
		*/
		dc, ok := mox.Conf.Domain(xctl.xreaddomain())
		if !ok {
			xctl.xerror("no such domain")
		}
		xctl.xwriteok()
		xw := xctl.writer()
		for _, name := range slices.Sorted(maps.Keys(dc.Aliases)) {
			a := dc.Aliases[name]
			lp, err := smtp.ParseLocalpart(a.LocalpartStr)
			xctl.xcheck(err, "parsing alias localpart")
			fmt.Fprintln(xw, smtp.NewAddress(lp, a.Domain).Pack(true))
		}
		xw.xclose()

	case "aliasprint":
		/* protocol:
		> "aliasprint"
		> address
		< "ok" or error
		< stream
		*/
		address := xctl.xread()
		_, alias, ok := mox.Conf.AccountDestination(address)
		if !ok {
			xctl.xerror("no such address")
		} else if alias == nil {
			xctl.xerror("address not an alias")
		}
		xctl.xwriteok()
		xw := xctl.writer()
		fmt.Fprintf(xw, "# postpublic %v\n", alias.PostPublic)
		fmt.Fprintf(xw, "# listmembers %v\n", alias.ListMembers)
		fmt.Fprintf(xw, "# allowmsgfrom %v\n", alias.AllowMsgFrom)
		fmt.Fprintln(xw, "# members:")
		for _, a := range alias.Addresses {
			fmt.Fprintln(xw, a)
		}
		xw.xclose()

	case "aliasadd":
		/* protocol:
		> "aliasadd"
		> address
		> json alias
		< "ok" or error
		*/
		addr := xctl.xreadaddress()
		alias := xreadJSON[config.Alias](xctl)
		err := admin.AliasAdd(ctx, addr, alias)
		xctl.xcheck(err, "adding alias")
		xctl.xwriteok()

	case "aliasupdate":
		/* protocol:
		> "aliasupdate"
		> alias
		> "true", "false" or "" (unchanged) for postpublic
		> "true", "false" or "" (unchanged) for listmembers
		> "true", "false" or "" (unchanged) for allowmsgfrom
		< "ok" or error
		*/
		addr := xctl.xreadaddress()
		xreadopt := func() *bool {
			v := xctl.xread()
			if v != "" && v != "true" && v != "false" {
				xctl.xerror(fmt.Sprintf("invalid boolean %q", v))
			}
			if v == "" {
				return nil
			}
			b := v == "true"
			return &b
		}
		postpublic := xreadopt()
		listmembers := xreadopt()
		allowmsgfrom := xreadopt()
		err := admin.DomainSave(ctx, addr.Domain.Name(), func(d *config.Domain) error {
			a, ok := d.Aliases[addr.Localpart.String()]
			if !ok {
				return fmt.Errorf("alias does not exist")
			}

			update := func(b *bool, v *bool) {
				if v != nil {
					*b = *v
				}
			}
			update(&a.PostPublic, postpublic)
			update(&a.ListMembers, listmembers)
			update(&a.AllowMsgFrom, allowmsgfrom)

			d.Aliases[addr.Localpart.String()] = a
			return nil
		})
		xctl.xcheck(err, "saving alias")
		xctl.xwriteok()

	case "aliasrm":
		/* protocol:
		> "aliasrm"
		> alias
		< "ok" or error
		*/
		addr := xctl.xreadaddress()
		err := admin.AliasRemove(ctx, addr)
		xctl.xcheck(err, "removing alias")
		xctl.xwriteok()

	case "aliasaddaddr":
		/* protocol:
		> "aliasaddaddr"
		> alias
		> addresses as json
		< "ok" or error
		*/
		addr := xctl.xreadaddress()
		addresses := xreadJSON[[]string](xctl)
		err := admin.AliasAddressesAdd(ctx, addr, addresses)
		xctl.xcheck(err, "adding addresses to alias")
		xctl.xwriteok()

	case "aliasrmaddr":
		/* protocol:
		> "aliasrmaddr"
		> alias
		> addresses as json
		< "ok" or error
		*/
		addr := xctl.xreadaddress()
		addresses := xreadJSON[[]string](xctl)
		err := admin.AliasAddressesRemove(ctx, addr, addresses)
		xctl.xcheck(err, "removing addresses from alias")
		xctl.xwriteok()

	case "loglevels":
		/* protocol:
		> "loglevels"
		< "ok"
		< stream
		*/
		xctl.xwriteok()
		xw := xctl.writer()
		l := mox.Conf.LogLevels()
		for _, k := range slices.Sorted(maps.Keys(l)) {
			name := k
			if name == "" {
				name = "(default)"
			}
			fmt.Fprintf(xw, "%s: %s\n", name, mlog.LevelStrings[l[k]])
		}
		xw.xclose()

	case "setloglevels":
		/* protocol:
		> "setloglevels"
		> pkg
		> level (if empty, log level for pkg will be unset)
		< "ok" or error
		*/
		pkg := xctl.xread()
		levelstr := xctl.xread()
		if levelstr == "" {
			mox.Conf.LogLevelRemove(log, pkg)
		} else {
			level, ok := mlog.Levels[levelstr]
			if !ok {
				xctl.xerror("bad level")
			}
			mox.Conf.LogLevelSet(log, pkg, level)
		}
		xctl.xwriteok()

	case "retrain":
		xretrainctl(ctx, xctl)

	case "recalculatemailboxcounts":
		xrecalculatectl(ctx, xctl)

	case "fixmsgsize":
		xfixmsgsizectl(ctx, xctl)

	case "reparse":
		xreparsectl(ctx, xctl)

	case "reassignthreads":
		xreassignthreadsctl(ctx, xctl)

	case "backup":
		xbackupctl(ctx, xctl)

	case "imapserve":
		/* protocol:
		> "imapserve"
		> address
		< "ok or error"
		imap protocol
		*/
		address := xctl.xread()
		xctl.xwriteok()
		imapserver.ServeConnPreauth("(imapserve)", cid, xctl.conn, address)
		xctl.log.Debug("imap connection finished")

	default:
		log.Info("unrecognized command", slog.String("cmd", cmd))
		xctl.xwrite("unrecognized command")
		return
	}
}
