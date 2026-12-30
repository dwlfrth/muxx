package imapserver

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/store"
)

// rawCmd writes "<tag> <cmd>" and returns the response lines up to and including
// the tagged one. On a read error (timeout, connection closed) it returns the
// lines so far and the error.
func rawCmd(tc *testconn, tag, cmd string) ([]string, error) {
	tc.t.Helper()
	if err := tc.client.Writelinef("%s %s", tag, cmd); err != nil {
		return nil, err
	}
	return rawRead(tc, tag)
}

func rawRead(tc *testconn, tag string) ([]string, error) {
	tc.t.Helper()
	defer tc.conn.SetReadDeadline(time.Time{})
	var lines []string
	for {
		// Long: a refused login takes over 3 seconds under the race detector.
		tc.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		line, err := tc.client.Readline()
		if err != nil {
			return lines, err
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if strings.HasPrefix(line, tag+" ") {
			return lines, nil
		}
	}
}

func countPrefix(lines []string, prefix string) (n int) {
	for _, l := range lines {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

// A failed FETCH, STORE or SEARCH must not send pending expunges either: the
// sequence numbers of a next, pipelined, command would be for other messages.
func TestFailedCommandNoExpunge(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc3 := startNoSwitchboard(t, false)
	defer tc3.closeNoWait()
	tc2 := startNoSwitchboard(t, false)
	defer tc2.closeNoWait()
	tc.login("mjl@mox.example", password0)
	for range 3 {
		tc.client.Append("inbox", makeAppend(exampleMsg))
	}
	tc.client.Select("inbox")

	tc3.login("mjl@mox.example", password0)
	tc3.client.Examine("inbox")

	tc2.login("mjl@mox.example", password0)
	tc2.client.Select("inbox")
	tc2.client.UIDStoreFlagsAdd("1", true, `\Deleted`)
	tc2.client.Expunge()

	for _, x := range []struct {
		tc             *testconn
		cmd, expPrefix string
	}{
		{tc, "FETCH 99 FLAGS", "x1 BAD"},
		{tc, "SEARCH CHARSET ISO-8859-1 ALL", "x1 NO [BADCHARSET]"},
		{tc3, `STORE 1 +FLAGS (\Seen)`, "x1 NO"},
	} {
		lines, err := rawCmd(x.tc, "x1", x.cmd)
		tcheck(t, err, x.cmd)
		if len(lines) != 1 || !strings.HasPrefix(lines[0], x.expPrefix) {
			t.Fatalf("%s: got %q, expected only %q", x.cmd, lines, x.expPrefix)
		}
	}

	// The expunge is not lost.
	lines, err := rawCmd(tc, "x2", "NOOP")
	tcheck(t, err, "noop")
	if countPrefix(lines, "* 1 EXPUNGE") != 1 {
		t.Fatalf("noop: got %q, expected an expunge", lines)
	}
}

// After an error for a command line that ends in a non-synchronizing literal the
// connection is closed: the literal would be read as commands.
func TestNonSyncLiteralError(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tcn := startNoSwitchboard(t, false)
	defer tcn.closeNoWait()
	tcl := startNoSwitchboard(t, false)
	defer tcl.closeNoWait()
	tc.login("mjl@mox.example", password0)
	tc.client.Select("inbox")

	// With NOTIFY, the command line is read in another way.
	tcn.login("mjl@mox.example", password0)
	tcn.transactf("ok", "Notify Set (personal (mailboxName))")
	lines, err := rawCmd(tcn, "x1", "APPEND inbox {200000000+}")
	if err != nil || countPrefix(lines, "x1 BAD [TOOBIG]") != 1 {
		t.Fatalf("too large append with notify: %q, %v", lines, err)
	}
	if lines, err := rawCmd(tcn, "x2", "CREATE Injected"); err == nil {
		t.Fatalf("connection still open after syntax error before literal, with notify: %q", lines)
	}

	// A NO where the literal is consumed first keeps the connection open.
	err = tc.client.Writelinef("x3 APPEND nonexistent {%d+}\r\n%s", len(exampleMsg), exampleMsg)
	tcheck(t, err, "write")
	lines, err = rawRead(tc, "x3")
	if err != nil || countPrefix(lines, "x3 NO [TRYCREATE]") != 1 {
		t.Fatalf("append to missing mailbox: %q, %v", lines, err)
	}
	err = tcl.client.Writelinef("x4 LOGIN mjl@mox.example {5+}\r\nwrong")
	tcheck(t, err, "write")
	lines, err = rawRead(tcl, "x4")
	if err != nil || countPrefix(lines, "x4 NO [AUTHENTICATIONFAILED]") != 1 {
		t.Fatalf("login with literal: %q, %v", lines, err)
	}
	for _, tc := range []*testconn{tc, tcl} {
		if lines, err := rawCmd(tc, "x5", "NOOP"); err != nil {
			t.Fatalf("connection closed after error with literal consumed: %q, %v", lines, err)
		}
	}

	// A NO before the literal is read. The literal has the length of the command in
	// it, which must not be run.
	const lit = "x7 DELETE Archive"
	err = tc.client.Writelinef("x6 UID SEARCH CHARSET ISO-8859-1 SUBJECT {%d+}\r\n%s", len(lit), lit)
	tcheck(t, err, "write")
	lines, err = rawRead(tc, "x6")
	if err != nil || countPrefix(lines, "x6 NO [BADCHARSET]") != 1 {
		t.Fatalf("search with unknown charset: %q, %v", lines, err)
	}
	if lines, err := rawRead(tc, "x7"); err == nil {
		t.Fatalf("literal was run as command: %q", lines)
	}
	tcl.transactf("ok", `login mjl@mox.example "%s"`, password0)
	tcl.transactf("ok", `list "" "Archive"`)
	if len(tcl.lastResponse.Untagged) != 1 {
		t.Fatalf("mailbox Archive is gone")
	}
}

// SELECT must not write its responses while it holds the account lock: a client
// that does not read would keep it.
func TestSelectLockFree(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)

	// A FLAGS response of 1 MB, more than the socket buffers hold.
	err := tc.account.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		mb, err := tc.account.MailboxFind(tx, "Inbox")
		if err != nil {
			return err
		}
		for i := range 5000 {
			mb.Keywords = append(mb.Keywords, fmt.Sprintf("kw%04d%s", i, strings.Repeat("a", 200)))
		}
		return tx.Update(mb)
	})
	tcheck(t, err, "add keywords")

	err = tc.client.Writelinef("x1 select inbox")
	tcheck(t, err, "write")

	// With the first byte read, the server is writing the response.
	br := bufio.NewReader(tc.conn)
	_, err = br.ReadByte()
	tcheck(t, err, "read")

	locked := make(chan struct{})
	go func() {
		tc.account.WithWLock(func() {})
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Errorf("account lock held while writing response to select")
	}

	for {
		line, err := br.ReadString('\n')
		tcheck(t, err, "read")
		if strings.HasPrefix(line, "x1 OK") {
			break
		}
	}
}

// Renaming Inbox moves its messages away, also for the session that does it.
func TestRenameInboxSelected(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Append("inbox", makeAppend(exampleMsg))
	tc.client.Append("inbox", makeAppend(exampleMsg))
	tc.client.Select("inbox")

	lines, err := rawCmd(tc, "x1", "RENAME INBOX x")
	tcheck(t, err, "rename")
	if countPrefix(lines, "* 1 EXPUNGE") != 2 || countPrefix(lines, "x1 OK") != 1 {
		t.Fatalf("rename: got %q, expected two expunges", lines)
	}
	lines, err = rawCmd(tc, "x2", "FETCH 1 BODY[]")
	tcheck(t, err, "fetch")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "x2 BAD") {
		t.Fatalf("fetch after rename: got %q, expected BAD for a message not in the mailbox", lines)
	}
	lines, err = rawCmd(tc, "x3", "STATUS x (MESSAGES)")
	tcheck(t, err, "status")
	if countPrefix(lines, "* STATUS x (MESSAGES 2)") != 1 {
		t.Fatalf("status of new mailbox: got %q", lines)
	}
}

// With NOTIFY without events for the selected mailbox, a session is not told of
// new messages. Commands with the UID of such a message handle it as absent.
func TestNotifyUnknownUID(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc2 := startNoSwitchboard(t, false)
	defer tc2.closeNoWait()
	tc.login("mjl@mox.example", password0)
	tc.client.Select("inbox")
	tc.transactf("ok", "Notify Set (personal (messageNew messageExpunge))")

	tc2.login("mjl@mox.example", password0)
	tc2.client.Append("inbox", makeAppend(exampleMsg))
	tc2.client.Select("inbox")
	tc2.client.UIDStoreFlagsAdd("1", true, `\Deleted`)

	// Its own message gets UID 2: uidnext is now past UID 1, which it does not know.
	err := tc.client.Writelinef("x1 APPEND inbox {%d+}\r\n%s", len(exampleMsg), exampleMsg)
	tcheck(t, err, "write")
	lines, err := rawRead(tc, "x1")
	if err != nil || countPrefix(lines, "* 1 EXISTS") != 1 || countPrefix(lines, "x1 OK [APPENDUID") != 1 {
		t.Fatalf("append: %q, %v", lines, err)
	}

	lines, err = rawCmd(tc, "x2", "UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1)")
	if err != nil || countPrefix(lines, "* 1 FETCH (UID 2 ") != 1 || countPrefix(lines, "x2 OK") != 1 || strings.Count(strings.Join(lines, "\n"), " FETCH (") != 1 {
		t.Fatalf("uid fetch changedsince: %q, %v", lines, err)
	}
	lines, err = rawCmd(tc, "x3", "UID EXPUNGE 1")
	if err != nil || len(lines) != 1 || !strings.HasPrefix(lines[0], "x3 OK") {
		t.Fatalf("uid expunge: %q, %v", lines, err)
	}
	err = tc.client.Writelinef("x4 UID REPLACE 1 inbox {%d+}\r\n%s", len(exampleMsg), exampleMsg)
	tcheck(t, err, "write")
	lines, err = rawRead(tc, "x4")
	if err != nil || len(lines) != 1 || !strings.HasPrefix(lines[0], "x4 NO") {
		t.Fatalf("uid replace: %q, %v", lines, err)
	}

	// The message is still there.
	lines, err = rawCmd(tc2, "x5", "UID FETCH 1 (FLAGS)")
	if err != nil || countPrefix(lines, "* 1 FETCH (UID 1 ") != 1 {
		t.Fatalf("message of other session is gone: %q, %v", lines, err)
	}
}

// A connection with a TLS client certificate without preauth is not told about
// changes to the account before it has logged in.
func TestNoChangesBeforeLogin(t *testing.T) {
	tc := start(t, false)
	defer tc.close()

	cert := fakeCert(t, true)
	pk, err := store.ParseTLSPublicKeyCert(cert.Certificate[0])
	tcheck(t, err, "parse certificate")
	pk.Account, pk.LoginAddress, pk.NoIMAPPreauth = "mjl", "mjl@mox.example", true
	err = store.TLSPublicKeyAdd(ctxbg, &pk)
	tcheck(t, err, "add tls public key")
	defer store.TLSPublicKeyRemove(ctxbg, pk.Fingerprint)
	config := &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}}
	tcu := startArgsMore(t, false, false, true, nil, config, false, false, "mjl", nil)
	defer tcu.closeNoWait()
	if tcu.client.Preauth {
		t.Fatalf("connection is preauthenticated")
	}
	tc.login("mjl@mox.example", password0) // After all connections are started: starting resets the limiters a login reads.

	tc.client.Create("SecretProject", nil)
	lines, err := rawCmd(tcu, "x1", "NOOP")
	if err != nil || len(lines) != 1 {
		t.Fatalf("noop before login: got %q, %v, expected only the tagged response", lines, err)
	}

	// Nor with the login: a client has no state yet to apply them to.
	tc.client.Create("Other", nil)
	lines, err = rawCmd(tcu, "x2", fmt.Sprintf(`LOGIN mjl@mox.example "%s"`, password0))
	if err != nil || len(lines) != 1 || !strings.HasPrefix(lines[0], "x2 OK") {
		t.Fatalf("login: got %q, %v, expected only the tagged response", lines, err)
	}

	// Later changes do come.
	tc.client.Create("Third", nil)
	lines, err = rawCmd(tcu, "x3", "NOOP")
	if err != nil || len(lines) != 2 || !strings.Contains(lines[0], "Third") {
		t.Fatalf("noop after login: got %q, %v, expected the new mailbox", lines, err)
	}
}

// Passwords are only logged at level traceauth, not at trace.
func TestTracePasswords(t *testing.T) {
	// The log goes to stderr: each level runs in a process of its own.
	const levelEnv = "MUXX_TEST_TRACELEVEL"
	b64 := base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000secret0"))
	if level := os.Getenv(levelEnv); level != "" {
		tc := start(t, false)
		defer tc.close()

		// Reading the command line with NOTIFY is another path.
		tcn := startNoSwitchboard(t, false)
		defer tcn.closeNoWait()
		tcn.login("mjl@mox.example", password0)
		tcn.transactf("ok", "Notify Set (personal (mailboxName))")

		mlog.SetConfig(map[string]slog.Level{"": mlog.Levels[level]})
		tc.transactf("no", "LOGIN mjl@mox.example secret1")
		tc.cmdf("", "LOGIN mjl@mox.example {7+}\r\nsecret2")
		tc.response("no")
		tc.transactf("bad", `LOGIN mjl@mox.example "secret3`)
		tc.writelinef("x1  LOGIN mjl@mox.example secret4") // Two spaces.
		if lines, err := rawRead(tc, "x1"); err != nil || countPrefix(lines, "x1 BAD") != 1 {
			t.Fatalf("login with two spaces: %q, %v", lines, err)
		}
		tc.transactf("no", "AUTHENTICATE PLAIN %s", b64)
		tc.cmdf("", "AUTHENTICATE PLAIN")
		tc.readprefixline("+ ")
		tc.writelinef("%s", b64)
		tc.readstatus("no")
		tcn.transactf("no", "LOGIN mjl@mox.example secret5")
		return
	}

	for _, level := range []string{"trace", "traceauth"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTracePasswords$", "-test.count=1")
		cmd.Env = append(os.Environ(), levelEnv+"="+level)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("level %s: %v\n%s", level, err, out)
		}
		log := stderr.String()

		for _, s := range []string{" LOGIN", " AUTHENTICATE"} {
			if !strings.Contains(log, s) {
				t.Errorf("level %s: command%s not in log", level, s)
			}
		}
		for i, s := range []string{b64, "secret1", "secret2", "secret3", "secret4", "secret5"} {
			exp := 0
			if level == "traceauth" {
				exp = 1
				if i == 0 {
					exp = 2
				}
			}
			if n := strings.Count(log, s); n != exp {
				t.Errorf("level %s: %q is in the log %d times, expected %d", level, s, n, exp)
			}
		}
	}
}
