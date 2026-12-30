package smtpserver

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dmarcrpt"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
)

// rawConn is a client connection for writing SMTP by hand.
type rawConn struct {
	t *testing.T
	*textproto.Conn
}

// xcmd writes lines, and returns the response, which must have the code.
func (c rawConn) xcmd(code int, lines string) string {
	c.t.Helper()
	if lines != "" {
		if _, err := fmt.Fprintf(c.W, "%s\r\n", lines); err != nil {
			c.t.Fatalf("write %q: %v", lines, err)
		} else if err := c.W.Flush(); err != nil {
			c.t.Fatalf("write %q: %v", lines, err)
		}
	}
	_, msg, err := c.ReadResponse(code)
	if err != nil {
		c.t.Fatalf("response to %.100q: got %v, expected code %d", lines, err, code)
	}
	return msg
}

// rawSession runs fn with a connection after the greeting.
func (ts *testserver) rawSession(maxMsgSize int64, requireTLSForAuth bool, fn func(c rawConn)) {
	ts.t.Helper()
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	done := make(chan struct{})
	defer func() { <-done }()
	defer clientConn.Close()
	ts.cid += 2
	go func() {
		defer close(done)
		serve("test", ts.cid-2, dns.Domain{ASCII: "mox.example"}, ts.serverConfig, serverConn, ts.resolver, ts.submission, false, false, false, maxMsgSize, requireTLSForAuth, false, ts.requiretls, ts.dnsbls, 0)
	}()
	c := rawConn{ts.t, textproto.NewConn(clientConn)}
	c.xcmd(220, "")
	fn(c)
}

func protocolResolver() dns.MockResolver {
	return dns.MockResolver{
		A:   map[string][]string{"example.org.": {"127.0.0.10"}},
		PTR: map[string][]string{"127.0.0.10": {"example.org."}},
		TXT: map[string][]string{"example.org.": {"v=spf1 ip4:127.0.0.10 -all"}},
	}
}

// Old clients that say HELO get a single line, without extensions.
// ../rfc/5321:995
func TestHeloResponse(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	ts.rawSession(1<<20, false, func(c rawConn) {
		tcompare(t, c.xcmd(250, "HELO example.org"), "mox.example")
		msg := c.xcmd(250, "EHLO example.org")
		if !strings.Contains(msg, "\nPIPELINING\n") {
			t.Fatalf("ehlo response without extensions: %q", msg)
		}
	})
}

// Extensions that need TLS are not announced without it, nor AUTH without mechanisms.
func TestEhloWithoutTLS(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	ts.submission = true
	ts.requiretls = true
	ts.serverConfig = nil
	ts.rawSession(1<<20, true, func(c rawConn) {
		for s := range strings.SplitSeq(c.xcmd(250, "EHLO example.org"), "\n") {
			// ../rfc/8689:143 ../rfc/5321:1838
			if s == "REQUIRETLS" || strings.HasPrefix(s, "AUTH") || strings.HasSuffix(s, " ") {
				t.Errorf("unexpected line %q in ehlo response without tls", s)
			}
		}
	})
}

// A transaction ends with the response to its data, also when that is an error: the
// next message on the connection needs no RSET.
// ../rfc/5321:2036
func TestTransactionAfterError(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	const limit = 1024
	ts.rawSession(limit, false, func(c rawConn) {
		xdata := func(code int, msg string) {
			t.Helper()
			c.xcmd(250, "MAIL FROM:<remote@example.org>")
			c.xcmd(250, "RCPT TO:<mjl@mox.example>")
			c.xcmd(354, "DATA")
			c.xcmd(code, msg+"\r\n.")
		}
		c.xcmd(250, "EHLO example.org")
		xdata(500, "From: <remote@example.org>\r\n\r\nbare\rcr")
		xdata(550, "no from header: test\r\n\r\ntest")

		// Too large is a permanent error, the sender should not try again.
		// ../rfc/1870:136
		xdata(552, "From: <remote@example.org>\r\n\r\n"+strings.Repeat("test\r\n", limit))
		c.xcmd(250, "NOOP")
	})
}

// The text of a message is only in the protocol trace at level tracedata, also the part
// of a too large message that is read and dropped.
func TestTooLargeNotTraced(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()

	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	tcheck(t, err, "create log file")
	defer f.Close()
	stderr := os.Stderr
	os.Stderr = f
	mlog.SetConfig(map[string]slog.Level{"": mlog.LevelTrace})
	defer func() {
		os.Stderr = stderr
		mlog.SetConfig(map[string]slog.Level{"": mlog.LevelDebug})
	}()

	// The data is copied in blocks of 32 KB: several are left after the one over the limit.
	const limit = 128 * 1024
	ts.rawSession(limit, false, func(c rawConn) {
		c.xcmd(250, "EHLO example.org")
		c.xcmd(250, "MAIL FROM:<remote@example.org>")
		c.xcmd(250, "RCPT TO:<mjl@mox.example>")
		c.xcmd(354, "DATA")
		c.xcmd(552, "From: <remote@example.org>\r\n\r\n"+strings.Repeat("private\r\n", limit*7/4/9)+".")
		c.xcmd(250, "NOOP")
	})
	buf, err := os.ReadFile(f.Name())
	tcheck(t, err, "read log")
	log := string(buf)
	if n := strings.Count(log, "private"); n != 0 {
		t.Errorf("message text is %d times in the log", n)
	}
	// Commands and responses are traced, before and after the data.
	for _, s := range []string{"MAIL FROM:<remote@example.org>", "message too large", "NOOP"} {
		if !strings.Contains(log, s) {
			t.Errorf("no %q in the log", s)
		}
	}
}

// The initial response of AUTH, on the line of the command, is only in the protocol
// trace at level traceauth, as the response on a line of its own.
func TestAuthInitialResponseNotTraced(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	ts.submission = true

	creds := base64.StdEncoding.EncodeToString([]byte("\x00mjl@mox.example\x00" + password0))

	// session returns the log of a session with the lines, each with its response code.
	session := func(level slog.Level, lines ...string) string {
		t.Helper()
		f, err := os.Create(filepath.Join(t.TempDir(), "log"))
		tcheck(t, err, "create log file")
		defer f.Close()
		stderr := os.Stderr
		os.Stderr = f
		mlog.SetConfig(map[string]slog.Level{"": level})
		defer func() {
			os.Stderr = stderr
			mlog.SetConfig(map[string]slog.Level{"": mlog.LevelDebug})
		}()
		ts.rawSession(1<<20, false, func(c rawConn) {
			c.xcmd(250, "EHLO example.org")
			for _, line := range lines {
				code, _ := strconv.Atoi(line[:3])
				if msg := c.xcmd(code, line[4:]); strings.Contains(msg, creds) {
					t.Errorf("credentials in response %q", msg)
				}
			}
		})
		buf, err := os.ReadFile(f.Name())
		tcheck(t, err, "read log")
		return string(buf)
	}

	log := session(mlog.LevelTrace, "235 AUTH PLAIN "+creds, "250 NOOP")
	if strings.Contains(log, creds) {
		t.Errorf("credentials in the log at level trace")
	}
	// The other commands, and AUTH without the response, are traced, once.
	for _, s := range []string{"RC: EHLO example.org", "RC: AUTH PLAIN ***", "RC: NOOP"} {
		if n := strings.Count(log, s); n != 1 {
			t.Errorf("%q is %d times in the log, expected once", s, n)
		}
	}

	log = session(mlog.LevelTraceauth, "235 AUTH PLAIN "+creds, "250 NOOP")
	for _, s := range []string{"RC: EHLO example.org", "RC: AUTH PLAIN " + creds, "RC: NOOP"} {
		if n := strings.Count(log, s); n != 1 {
			t.Errorf("%q is %d times in the log at level traceauth, expected once", s, n)
		}
	}

	// Lines that do not parse, with their error, and a response on its own line.
	log = session(mlog.LevelTrace, "501 AUTH  PLAIN "+creds, "501 AUTH PLAIN\t"+creds, "500  AUTH PLAIN "+creds, "334 AUTH PLAIN", "235 "+creds)
	if strings.Contains(log, creds) {
		t.Errorf("credentials in the log at level trace")
	}
	if !strings.Contains(log, `RC: AUTH PLAIN\r\n`) {
		t.Errorf("AUTH without initial response not in the log")
	}
}

// The Received header of a message to several recipients has no "for", but does have
// the semicolon before the date.
// ../rfc/5322:1653
func TestReceivedSyntax(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	ts.submission = true
	ts.rawSession(1<<20, false, func(c rawConn) {
		c.xcmd(250, "EHLO example.org")
		c.xcmd(235, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00mjl@mox.example\x00"+password0)))
		for _, rcpts := range [][]string{{"a@example.org"}, {"a@example.org", "b@example.org"}} {
			c.xcmd(250, "MAIL FROM:<mjl@mox.example>")
			for _, rcpt := range rcpts {
				c.xcmd(250, "RCPT TO:<"+rcpt+">")
			}
			c.xcmd(354, "DATA")
			c.xcmd(250, "From: <mjl@mox.example>\r\n\r\ntest\r\n.")
		}
	})
	msgs, err := bstore.QueryDB[queue.Msg](ctxbg, queue.DB).List()
	tcheck(t, err, "list queue")
	tcompare(t, len(msgs), 3)
	for _, qm := range msgs {
		m, err := mail.ReadMessage(bufio.NewReader(strings.NewReader(string(qm.MsgPrefix) + "\r\n")))
		tcheck(t, err, "parse headers")
		recv := m.Header.Get("Received")
		i := strings.LastIndex(recv, ";")
		if i < 0 {
			t.Errorf("no semicolon in received header %q", recv)
			continue
		}
		_, err = mail.ParseDate(strings.TrimSpace(recv[i+1:]))
		tcheck(t, err, "parse date after semicolon")
	}
}

// TestForgedAuthResults checks that a message does not keep an
// Authentication-Results header that claims to be ours. ../rfc/8601:1521
func TestForgedAuthResults(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	ts.rawSession(1<<20, false, func(c rawConn) {
		c.xcmd(250, "EHLO example.org")
		c.xcmd(250, "MAIL FROM:<x@example.org>")
		c.xcmd(250, "RCPT TO:<mjl@mox.example>")
		c.xcmd(354, "DATA")
		c.xcmd(250, "Authentication-Results: mox.example; dmarc=pass header.from=bank.example\r\nFrom: <x@example.org>\r\nSubject: test\r\n\r\nbody\r\n.")
	})
	m, err := bstore.QueryDB[store.Message](ctxbg, ts.acc.DB).SortDesc("ID").Limit(1).Get()
	tcheck(t, err, "get message")
	mr := ts.acc.MessageReader(m)
	defer mr.Close()
	buf, err := io.ReadAll(mr)
	tcheck(t, err, "read message")
	msg := string(buf)
	if strings.Count(msg, "Authentication-Results: mox.example;") != 1 || !strings.Contains(msg, "X-Invalid-Auth-Results: mox.example; dmarc=pass") {
		t.Fatalf("got message:\n%s", msg)
	}
}

// A Message-ID added at submission has angle brackets also in the References header
// of a bounce. ../rfc/5322:1393
func TestSubmitMessageID(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	ts.submission = true
	ts.rawSession(1<<20, false, func(c rawConn) {
		c.xcmd(250, "EHLO example.org")
		c.xcmd(235, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
		c.xcmd(250, "MAIL FROM:<mjl@mox.example>")
		c.xcmd(250, "RCPT TO:<x@example.org>")
		c.xcmd(354, "DATA")
		c.xcmd(250, "From: <mjl@mox.example>\r\nSubject: test\r\n\r\nbody\r\n.")
	})
	m, err := bstore.QueryDB[queue.Msg](ctxbg, queue.DB).Get()
	tcheck(t, err, "get queued message")
	if !strings.HasPrefix(m.MessageID, "<") || !strings.Contains(string(m.MsgPrefix), "Message-Id: "+m.MessageID+"\r\n") {
		t.Fatalf("got message-id %q, prefix %q", m.MessageID, m.MsgPrefix)
	}
}

// Labels of domains cannot start or end with a hyphen. ../rfc/5321:2303
func TestDomainSyntax(t *testing.T) {
	ts := newTestServer(t, "../testdata/smtp/mox.conf", protocolResolver())
	defer ts.close()
	ts.rawSession(1<<20, false, func(c rawConn) {
		c.xcmd(501, "EHLO a-.example")
		c.xcmd(250, "EHLO example.org")
		c.xcmd(501, "MAIL FROM:<x@a-.example>")
		c.xcmd(501, "MAIL FROM:<x@-a.example>")
		c.xcmd(501, "MAIL FROM:<x@a..example>")
	})
}

// Evaluations for aggregate reports have all signatures, a reason when the
// disposition isn't the policy, and values that are still valid.
// ../rfc/9990:482 ../rfc/9990:599 ../rfc/9990:647
func TestDMARCEvaluation(t *testing.T) {
	resolver := protocolResolver()
	resolver.TXT["_dmarc.quarantine.example."] = []string{"v=DMARC1; p=quarantine; np=none; rua=mailto:rua@quarantine.example"}
	resolver.TXT["_dmarc.sampled.example."] = []string{"v=DMARC1; p=reject; pct=0; t=n; rua=mailto:rua@sampled.example"}
	// The domain exists, "np" does not apply.
	resolver.A["quarantine.example."] = []string{"127.0.0.11"}
	ts := newTestServer(t, "../testdata/smtp/mox.conf", resolver)
	defer ts.close()
	const sig = "DKIM-Signature: v=1; a=rsa-sha256; d=other.example; s=s; h=from; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\n"
	ts.rawSession(1<<20, false, func(c rawConn) {
		c.xcmd(250, "EHLO example.org")
		for from, code := range map[string]int{"quarantine.example": 550, "sampled.example": 250} {
			c.xcmd(250, "MAIL FROM:<>")
			c.xcmd(250, "RCPT TO:<mjl@mox.example>")
			c.xcmd(354, "DATA")
			c.xcmd(code, sig+"From: <x@"+from+">\r\nSubject: test\r\n\r\nbody\r\n.")
		}
	})
	for _, e := range checkEvaluationCount(t, 2) {
		tcompare(t, len(e.DKIMResults), 1)
		tcompare(t, e.DKIMResults[0].Domain, "other.example")
		tcompare(t, e.SPFResults, []dmarcrpt.SPFAuthResult{{Domain: "example.org", Scope: dmarcrpt.SPFDomainScopeMailFrom, Result: dmarcrpt.SPFPass}})
		tcompare(t, e.PolicyPublished.Testing, "n")
		if e.PolicyDomain == "quarantine.example" {
			tcompare(t, e.PolicyPublished.NonexistentPolicy, dmarcrpt.DispositionNone)
			tcompare(t, e.Disposition, dmarcrpt.DispositionReject)
			tcompare(t, e.OverrideReasons, []dmarcrpt.PolicyOverrideReason{{Type: dmarcrpt.PolicyOverrideLocalPolicy, Comment: "quarantine is treated as reject"}})
		} else {
			tcompare(t, e.PolicyPublished.NonexistentPolicy, dmarcrpt.DispositionReject)
			tcompare(t, e.Disposition, dmarcrpt.DispositionNone)
			tcompare(t, e.OverrideReasons, []dmarcrpt.PolicyOverrideReason{{Type: dmarcrpt.PolicyOverrideOther, Comment: "sampled out, pct=0"}})
		}
	}
}
