//go:build !integration

package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/adns"
	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

// TestSendmailFlags checks that a flag's value as a separate word is not taken as
// the recipient, as cron passes "-f root".
func TestSendmailFlags(t *testing.T) {
	for _, x := range []struct {
		args  string
		tflag bool
		rest  string
	}{
		{"-FCronDaemon -i -odi -oem -oi -t -f root", true, ""},
		{"-i -FCronDaemon -B8BITMIME -oem user@mox.example", false, "user@mox.example"},
		{"-f root -- -x@mox.example", false, "-x@mox.example"},
		{"-t", true, ""},
		{"-f", false, ""},
	} {
		tflag, rest := sendmailFlags(strings.Fields(x.args))
		if tflag != x.tflag || strings.Join(rest, " ") != x.rest {
			t.Fatalf("%q: got %v %q, expected %v %q", x.args, tflag, rest, x.tflag, x.rest)
		}
	}
}

func TestSendmailMessage(t *testing.T) {
	orig := submitconf
	defer func() { submitconf = orig }()
	submitconf.From = "me@mox.example"
	submitconf.DefaultDestination = "admin@mox.example"

	test := func(input, recipient, expMsg, expRecipient, expErr string) {
		t.Helper()
		msg, rcpt, err := sendmailMessage(strings.NewReader(input), recipient)
		if expErr != "" {
			if err == nil || !strings.Contains(err.Error(), expErr) {
				t.Fatalf("got error %v, expected %q", err, expErr)
			}
			return
		}
		tcheck(t, err, "message")
		if msg != expMsg || rcpt != expRecipient {
			t.Fatalf("got message %q to %q, expected %q to %q", msg, rcpt, expMsg, expRecipient)
		}
	}

	const from = "From: <me@mox.example>\r\n"
	// From is replaced, with its continuation lines. Other folded headers are kept.
	test("From: root\n (Cron: daily)\nSubject: a\n b\n\nbody\n.\nlast", "x@mox.example",
		from+"Subject: a\r\n b\r\nTo: <x@mox.example>\r\n\r\nbody\r\n.\r\nlast\r\n", "x@mox.example", "")
	// Recipient from folded To, and to the default destination.
	test("To: Name\r\n <x@mox.example>\r\n\r\nbody\r\n", "", from+"To: Name\r\n <x@mox.example>\r\n\r\nbody\r\n", "x@mox.example", "")
	test("To: root\n\nbody\n", "", from+"To: root\r\n\r\nbody\r\n", "admin@mox.example", "")
	// Bcc is removed, with its continuation lines.
	test("Bcc: a@mox.example,\n b@mox.example\nTo: x@mox.example\n\nbody\n", "", from+"To: x@mox.example\r\n\r\nbody\r\n", "x@mox.example", "")
	// Only a header, without empty line.
	test("Subject: x", "x@mox.example", from+"Subject: x\r\nTo: <x@mox.example>\r\n\r\n", "x@mox.example", "")

	test("Subject: x\n\nbody\n", "", "", "", "no recipient")
	test("To: a@mox.example\nTo: b@mox.example\n\n", "", "", "", "only single To")
	test("To: a@mox.example, b@mox.example\n\n", "", "", "", "exactly one address")
	test("hello\n", "x@mox.example", "", "", "missing colon")
	test(" x: hello\n", "x@mox.example", "", "", "continuation")

	submitconf.RequireTLS = RequireTLSNo
	test("Subject: x\n\n", "x@mox.example", from+"Subject: x\r\nTo: <x@mox.example>\r\nTLS-Required: No\r\n\r\n", "x@mox.example", "")
	submitconf.DefaultDestination = ""
	test("To: root\n\n", "", "", "", "no default destination")
}

func TestFormatAge(t *testing.T) {
	const day = 24 * time.Hour
	for age, exp := range map[time.Duration]string{
		time.Hour:     "0 days",
		day:           "1 day",
		364 * day:     "364 days",
		366 * day:     "1 year, 1 day",
		2 * 365 * day: "2 years, 0 days",
	} {
		if s := formatAge(age); s != exp {
			t.Errorf("age %s: got %q, expected %q", age, s, exp)
		}
	}
}

// Reassigning the UIDs of one mailbox must leave the other mailboxes alone.
func TestReassignUIDs(t *testing.T) {
	os.RemoveAll("testdata/ctl/data")
	mox.ConfigStaticPath = filepath.FromSlash("testdata/ctl/config/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("testdata/ctl/config/domains.conf")
	mox.MustLoadConfig(true, false)
	tcheck(t, store.Init(ctxbg), "store init")
	defer store.Close()
	defer store.Switchboard()()

	acc, err := store.OpenAccount(pkglog, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		acc.Close()
		acc.WaitClosed()
	}()

	deliver := func(mailbox string) store.Message {
		t.Helper()
		const msg = "Subject: hi\r\n\r\nbody\r\n"
		f, err := store.CreateMessageTemp(pkglog, "test")
		tcheck(t, err, "temp file")
		defer store.CloseRemoveTempFile(pkglog, f, "test")
		_, err = f.WriteString(msg)
		tcheck(t, err, "write")
		m := store.Message{Size: int64(len(msg))}
		acc.WithWLock(func() {
			tcheck(t, acc.DeliverMailbox(pkglog, mailbox, "", &m, f), "deliver")
		})
		return m
	}
	deliver("Inbox")
	m2 := deliver("Inbox")
	other := deliver("Archive")

	get := func(id int64) store.Mailbox {
		mb := store.Mailbox{ID: id}
		tcheck(t, acc.DB.Get(ctxbg, &mb), "get mailbox")
		return mb
	}
	inbox0, other0 := get(m2.MailboxID), get(other.MailboxID)

	reassign := func(id int64) error {
		return acc.DB.Write(ctxbg, func(tx *bstore.Tx) error { return reassignUIDs(tx, acc, id) })
	}
	tcheck(t, reassign(m2.MailboxID), "reassign uids")
	if mb := get(other.MailboxID); mb.UIDNext != other0.UIDNext || mb.UIDValidity != other0.UIDValidity || mb.ModSeq != other0.ModSeq {
		t.Fatalf("other mailbox changed from %v to %v", other0, mb)
	}
	if mb := get(m2.MailboxID); mb.UIDValidity <= inbox0.UIDValidity || mb.UIDNext != 3 {
		t.Fatalf("got uidvalidity %d and uidnext %d, expected higher than %d and 3", mb.UIDValidity, mb.UIDNext, inbox0.UIDValidity)
	}
	if err := reassign(9999); err == nil {
		t.Fatalf("no error for unknown mailbox")
	}

	// Without a mailbox, all of them.
	tcheck(t, reassign(0), "reassign uids for all mailboxes")
	if mb := get(other.MailboxID); mb.UIDValidity <= other0.UIDValidity || mb.UIDNext != 2 {
		t.Fatalf("got uidvalidity %d and uidnext %d, expected higher than %d and 2", mb.UIDValidity, mb.UIDNext, other0.UIDValidity)
	}
}

func TestCtlStream(t *testing.T) {
	stop := struct{}{}
	run := func(write func(conn net.Conn), read func(c *ctl)) (failed bool) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		go func() {
			go io.Copy(io.Discard, a)
			write(a)
		}()
		c := newCtl(b, pkglog)
		c.x = stop
		defer func() {
			x := recover()
			if x != nil && x != any(stop) {
				panic(x)
			}
			failed = x != nil
		}()
		read(c)
		return false
	}

	read := func(c *ctl) { c.xstreamto(io.Discard) }
	if run(func(conn net.Conn) { io.WriteString(conn, "3\nabc0\n") }, read) {
		t.Fatalf("valid stream refused")
	}
	if !run(func(conn net.Conn) { io.WriteString(conn, "-1\nabc0\n") }, read) {
		t.Fatalf("negative size accepted")
	}

	// Writing nothing must not end the stream. A newline cannot start another line.
	a, b := net.Pipe()
	defer a.Close()
	done := make(chan string)
	go func() {
		buf, _ := io.ReadAll(a)
		done <- string(buf)
	}()
	c := newCtl(b, pkglog)
	c.x = stop
	n, err := c.writer().Write(nil)
	tcheck(t, err, "write")
	c.xwrite("a\nb")
	b.Close()
	if s := <-done; n != 0 || s != "a b\n" {
		t.Fatalf("got n %d, %q", n, s)
	}
}

func TestParseTLSAUsage(t *testing.T) {
	for s, exp := range map[string]adns.TLSAUsage{"pkix-ta": 0, "1": 1, "DANE-TA": 2, "dane-ee": 3} {
		if u, ok := parseTLSAUsage(s); !ok || u != exp {
			t.Errorf("%q: got %v, %v", s, u, ok)
		}
	}
	for _, s := range []string{"", "4", "dane"} {
		if _, ok := parseTLSAUsage(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
}
