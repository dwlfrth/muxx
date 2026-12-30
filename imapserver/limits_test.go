package imapserver

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/imapclient"
	"github.com/dwlfrth/muxx/store"
)

// TestMoveFailure checks that a move that fails halfway keeps the messages: the
// cleanup removed the files of the messages moved so far, instead of the new files.
func TestMoveFailure(t *testing.T) {
	for _, cmd := range []string{"uid move 1:3 Trash", "rename inbox newbox"} {
		func() {
			tc := start(t, false)
			defer tc.close()
			tc.login("mjl@mox.example", password0)
			for range 3 {
				tc.client.Append("inbox", makeAppend(exampleMsg))
			}
			tc.client.Select("inbox")

			l, err := bstore.QueryDB[store.Message](ctxbg, tc.account.DB).SortAsc("ID").List()
			tcheck(t, err, "list messages")
			tcompare(t, len(l), 3)

			// The new file for the second message cannot be created.
			block := tc.account.MessagePath(l[2].ID + 2)
			tcheck(t, os.MkdirAll(block, 0700), "blocking message file")
			tc.transactf("no", "%s", cmd)
			tcheck(t, os.Remove(block), "unblocking message file")

			for _, m := range l {
				_, err := os.Stat(tc.account.MessagePath(m.ID))
				tcheck(t, err, "message file after failed move")
			}
			_, err = os.Stat(tc.account.MessagePath(l[2].ID + 1))
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stat new file after failed move: %v, expected it to be removed", err)
			}

			tc.transactf("ok", "%s", cmd)
		}()
	}
}

// TestAppendOtherMailbox checks that changes in the selected mailbox are reported
// after appending to another mailbox: they were dropped, so a client saving a sent
// message did not learn about a new message in its inbox.
func TestAppendOtherMailbox(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Select("inbox")

	tc2 := startNoSwitchboard(t, false)
	defer tc2.closeNoWait()
	tc2.login("mjl@mox.example", password0)
	tc2.client.Append("inbox", makeAppend(exampleMsg))

	tc.transactf("ok", "append Sent {1+}\r\nx")
	tc.xuntagged(imapclient.UntaggedExists(1), tc.untaggedFetch(1, 1, imapclient.FetchFlags(nil)))
	tc.transactf("ok", "fetch 1 uid")
}

// TestAppendManyFiles checks that a command appending many messages does not keep
// a file open for each.
func TestAppendManyFiles(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)

	count := func() int {
		l, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Skipf("listing open files: %v", err)
		}
		return len(l)
	}
	before := count()
	tc.client.LastTagSet("x")
	tc.writelinef("x append inbox {1+}")
	for range 200 {
		tc.writelinef("x {1+}")
	}
	tc.writelinef("x {1}")
	tc.readprefixline("+ ") // All earlier messages have been read.
	if n := count() - before; n > 50 {
		t.Fatalf("%d more open files during append", n)
	}
	tc.writelinef("x")
	tc.response("ok")
	tc.client.Select("inbox")
	tc.transactf("ok", "uid search return (count) all")
	tc.xesearch(imapclient.UntaggedEsearch{UID: true, Count: uint32ptr(202)})
}

// TestHighUIDs checks that ranges up to the highest possible UID only take time for
// UIDs that can have existed: iterating over them never ended.
func TestHighUIDs(t *testing.T) {
	for _, uidonly := range []bool{false, true} {
		func() {
			defer mockUIDValidity()()
			tc := start(t, uidonly)
			defer tc.close()
			tc.login("mjl@mox.example", password0)
			tc.client.Enable(imapclient.CapQresync)
			for range 3 {
				tc.client.Append("inbox", makeAppend(exampleMsg))
			}
			tc.client.Select("inbox")
			tc.client.UIDStoreFlagsAdd("1,3", true, `\Deleted`)
			tc.client.Expunge()
			err := tc.account.DB.Write(ctxbg, func(tx *bstore.Tx) error {
				syncState := store.SyncState{ID: 1}
				err := tx.Get(&syncState)
				tcheck(t, err, "get syncstate")
				syncState.HighestDeletedModSeq = 1000
				return tx.Update(&syncState)
			})
			tcheck(t, err, "update syncstate")

			tc.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
			vanished := imapclient.UntaggedVanished{Earlier: true, UIDs: xparseNumSet("1,3")}
			tc.transactf("ok", "uid fetch 1:4294967295,2:4294967295 flags (changedsince 1 vanished)")
			tc.xuntaggedOpt(false, vanished)
			tc.client.Unselect()
			tc.transactf("ok", "select inbox (qresync (1 1 4294967295:1))")
			tc.xuntaggedOpt(false, vanished)
		}()
	}
}

// TestStoreUnchangedSinceFlags checks that a message not changed due to
// UNCHANGEDSINCE is reported with its current flags, not with those requested.
func TestStoreUnchangedSinceFlags(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Append("inbox", makeAppend(exampleMsg))
	tc.client.Select("inbox")
	tc.transactf("ok", `uid store 1 (unchangedsince 1) +flags (\Flagged)`)
	m, err := bstore.QueryDB[store.Message](ctxbg, tc.account.DB).FilterNonzero(store.Message{UID: 1}).Get()
	tcheck(t, err, "get message")
	tcompare(t, m.Flagged, false)
	tc.xuntaggedOpt(false, tc.untaggedFetch(1, 1, imapclient.FetchFlags(nil), imapclient.FetchModSeq(m.ModSeq.Client())))
}

// TestQuotedString checks escaped characters: a string with an escaped backslash,
// e.g. in a password, was refused.
func TestQuotedString(t *testing.T) {
	for _, x := range []struct{ in, exp string }{
		{`"" `, ""},
		{`"a\\b\"c" `, `a\b"c`},
		{`"\\" `, `\`},
		{`"\\\\\"" `, `\\"`},
	} {
		p := newParser(x.in, &conn{})
		tcompare(t, p.xstring(), x.exp)
		tcompare(t, p.remainder(), " ")
	}

	tc := start(t, false)
	defer tc.close()
	err := tc.account.SetPassword(pkglog, `back\slash1`)
	tcheck(t, err, "set password")
	tc.transactf("bad", `login "mjl@mox.example" "back\slash1"`)
	tc.transactf("ok", `login "mjl@mox.example" "back\\slash1"`)
}

// TestAppendDate checks that dates that cannot be written as JSON, which the webmail
// needs, are refused.
func TestAppendDate(t *testing.T) {
	for _, s := range []string{" 1-Jan-2022 10:10:00 +9900", " 1-Jan-2022 10:10:00 -2400", "31-Feb-2022 10:10:00 +0000", " 1-Jan-2022 25:10:00 +0000", " 1-Jan-2022 10:10:00 +-100"} {
		func() {
			defer func() {
				if _, ok := recover().(syntaxError); !ok {
					t.Fatalf("no syntax error for date %q", s)
				}
			}()
			newParser(`"`+s+`"`, &conn{}).xdateTime()
		}()
	}
	tm := newParser(`" 1-jan-2022 10:10:00 -0130"`, &conn{}).xdateTime()
	tcompare(t, tm.UTC(), time.Date(2022, 1, 1, 11, 40, 0, 0, time.UTC))
}

// TestMailboxNameLimits checks the limits on names and patterns: a single name could
// create thousands of parent mailboxes, and matching a long pattern took seconds for
// each mailbox.
func TestMailboxNameLimits(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.transactf("no", "create %s", strings.Repeat("a/", 501)+"b")
	tc.transactf("ok", "create %s", strings.Repeat("a", 1000))
	tc.transactf("no", `list "" (%s)`, strings.Repeat("a* ", 5000)+"b*")
	tc.transactf("ok", `list "" (%s)`, strings.Repeat("a* ", 1000)+"b*")
	tc.xuntagged(imapclient.UntaggedList{Separator: '/', Mailbox: strings.Repeat("a", 1000)})
}

// TestEsearchMailboxName checks that the mailbox name in a response is quoted.
func TestEsearchMailboxName(t *testing.T) {
	defer mockUIDValidity()()
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Create(`a "b"`, nil)
	tc.client.Append(`a "b"`, makeAppend(exampleMsg))
	tc.cmdf("tag1", "esearch in (personal) all")
	tc.response("ok")
	tc.xuntagged(imapclient.UntaggedEsearch{Tag: "tag1", Mailbox: `a "b"`, UIDValidity: 3, UID: true, All: esearchall0("1")})
}

// TestSearchSentSince checks that the date itself matches too.
func TestSearchSentSince(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Append("inbox", makeAppend("Date: Mon, 7 Feb 1994 21:52:25 -0800\r\n\r\ntest\r\n"))
	tc.client.Select("inbox")
	for _, x := range []struct {
		date string
		exp  []uint32
	}{{"6-Feb-1994", []uint32{1}}, {"7-Feb-1994", []uint32{1}}, {"8-Feb-1994", nil}} {
		tc.transactf("ok", "search sentsince %s", x.date)
		tc.xsearch(x.exp...)
	}
}

// TestNotifyMoveStatus checks that the status sent for the source mailbox of a move
// is not the destination's.
func TestNotifyMoveStatus(t *testing.T) {
	defer mockUIDValidity()()
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	for range 3 {
		tc.client.Append("inbox", makeAppend(exampleMsg))
	}
	tc2 := startNoSwitchboard(t, false)
	defer tc2.closeNoWait()
	tc2.login("mjl@mox.example", password0)
	tc2.transactf("ok", "notify set (mailboxes inbox (messageNew messageExpunge))")

	tc.client.Select("inbox")
	tc.transactf("ok", "uid move 1 Trash")
	tc2.readuntagged(imapclient.UntaggedStatus{Mailbox: "Inbox", Attrs: map[imapclient.StatusAttr]int64{imapclient.StatusMessages: 2, imapclient.StatusUIDNext: 4, imapclient.StatusUnseen: 2}})
}

// TestFetchLargePart checks a part larger than what is kept in memory.
func TestFetchLargePart(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	defer func(v int64) { readerSyncliteralMemory = v }(readerSyncliteralMemory)
	readerSyncliteralMemory = 1024
	body := strings.Repeat("0123456789abcdef\r\n", 1024)
	tc.client.Append("inbox", makeAppend("Subject: test\r\n\r\n"+body))
	tc.client.Select("inbox")
	for _, x := range []struct {
		att string
		exp imapclient.FetchAttr
	}{
		{"body.peek[1]", imapclient.FetchBody{RespAttr: "BODY[1]", Section: "1", Body: body}},
		{"binary.peek[1]", imapclient.FetchBinary{RespAttr: "BINARY[1]", Parts: []uint32{1}, Data: body}},
	} {
		tc.transactf("ok", "fetch 1 %s", x.att)
		tc.xuntagged(tc.untaggedFetch(1, 1, x.exp))
	}
	l, err := filepath.Glob(filepath.Join("..", "testdata", "imap", "data", "tmp", "*"))
	tcheck(t, err, "list temporary files")
	tcompare(t, len(l), 0)
}

// TestFetchAttsLimit checks the number of attributes of a FETCH, and of a NOTIFY
// for new messages.
func TestFetchAttsLimit(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Append("inbox", makeAppend(exampleMsg))
	tc.client.Select("inbox")
	atts := strings.Repeat("envelope ", fetchAttsMax-1) + "envelope"
	tc.transactf("ok", "fetch 1 (%s)", atts)
	tc.transactf("bad", "fetch 1 (%s envelope)", atts)
	tc.transactf("bad", "notify set (selected (messageNew (%s envelope) messageExpunge))", atts)
}

// TestReplaceUnknown checks that replacing a message that never existed is the
// client's error.
func TestReplaceUnknown(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)
	tc.client.Append("inbox", makeAppend(exampleMsg))
	tc.client.Select("inbox")
	tc.transactf("no", "uid replace 9 inbox {1+}\r\nx")
	if strings.Contains(tc.lastResponse.Text, "absent") {
		t.Fatalf("got server error %q", tc.lastResponse.Text)
	}
}

// TestTLSHandshakeConnectionLimit checks that connections waiting for a TLS
// handshake count for the limit of open connections per address.
func TestTLSHandshakeConnectionLimit(t *testing.T) {
	limitersInit()
	defer limitersInit()

	const limit = 30
	for i := range limit + 1 {
		serverConn, clientConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve("test", int64(i), &tls.Config{}, serverConn, true, false, false, false, "")
		}()
		defer func() { <-done }()
		defer clientConn.Close()

		// The server waits for our TLS client hello, or has closed the connection.
		clientConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := clientConn.Read(make([]byte, 1))
		if i < limit && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("connection %d: got %v, expected it to stay open", i, err)
		} else if i == limit && !errors.Is(err, io.EOF) {
			t.Fatalf("connection %d: got %v, expected it to be closed", i, err)
		}
	}
}

func tcompare(t *testing.T, got, exp any) {
	t.Helper()
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("got %v, expected %v", got, exp)
	}
}

// wrappedConn is like the HTTP server's connections.
type wrappedConn struct{ net.Conn }

func (c wrappedConn) NetConn() net.Conn { return c.Conn }

// Keepalive is set on the TCP connection, also for IMAP through the HTTP server.
func TestUnwrapConn(t *testing.T) {
	tc := &net.TCPConn{}
	for _, c := range []net.Conn{tc, tls.Server(tc, nil), tls.Server(wrappedConn{tc}, nil)} {
		if got := unwrapConn(c); got != tc {
			t.Fatalf("unwrapping %T: got %T, expected the tcp connection", c, got)
		}
	}
}
