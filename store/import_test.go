package store

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxio"
)

func TestMboxReader(t *testing.T) {
	createTemp := func(log mlog.Log, pattern string) (*os.File, error) {
		return os.CreateTemp("", pattern)
	}
	mboxf, err := os.Open("../testdata/importtest.mbox")
	if err != nil {
		t.Fatalf("open mbox: %v", err)
	}
	defer mboxf.Close()

	log := mlog.New("mboxreader", nil)
	mr, err := NewMboxReader(log, createTemp, mboxf.Name(), mboxf)
	if err != nil {
		t.Fatalf("new mbox reader: %v", err)
	}
	_, mf0, _, err := mr.Next()
	if err != nil {
		t.Fatalf("next mbox message: %v", err)
	}
	defer os.Remove(mf0.Name())
	defer mf0.Close()

	_, mf1, _, err := mr.Next()
	if err != nil {
		t.Fatalf("next mbox message: %v", err)
	}
	defer os.Remove(mf1.Name())
	defer mf1.Close()

	_, _, _, err = mr.Next()
	if err != io.EOF {
		t.Fatalf("got err %v, expected eof for next mbox message", err)
	}
}

func TestMaildirReader(t *testing.T) {
	createTemp := func(log mlog.Log, pattern string) (*os.File, error) {
		return os.CreateTemp("", pattern)
	}

	// todo: rename 1642966915.1.mox to "1642966915.1.mox:2,"? cannot have that name in the git repo because go module (or the proxy) doesn't like it. could also add some flags and test they survive the import.

	names := []string{
		"cur/1642966915.1.mox",
		"cur/1642970123.9.mox",
		"new/1642968136.5.mox",
		"new/1642972987.13.mox",
	}

	log := mlog.New("maildirreader", nil)
	mr, err := NewMaildirReader(log, createTemp, "../testdata/importtest.maildir")
	if err != nil {
		t.Fatalf("new maildir reader: %v", err)
	}
	for _, exp := range names {
		_, mf, fn, err := mr.Next()
		if err != nil {
			t.Fatalf("next maildir message: %v", err)
		}
		defer os.Remove(mf.Name())
		defer mf.Close()

		if !strings.HasSuffix(fn, exp) {
			t.Fatalf("next maildir message, got %q, expected path ending in %q", fn, exp)
		}
	}

	_, _, _, err = mr.Next()
	if err != io.EOF {
		t.Fatalf("got err %v, expected eof for next maildir message", err)
	}
}

func TestParseDovecotKeywords(t *testing.T) {
	const data = `0 Old
1 Junk
2 NonJunk
3 $Forwarded
4 $Junk
`
	flags, err := ParseDovecotKeywordsFlags(strings.NewReader(data), mlog.New("dovecotkeywords", nil))
	if err != nil {
		t.Fatalf("parsing dovecot-keywords: %v", err)
	}
	got := strings.Join(flags, ",")
	want := "old,junk,nonjunk,$forwarded,$junk"
	if got != want {
		t.Fatalf("parsing dovecot keywords, got %q, expect %q", got, want)

	}
}

// TestImportLongLine checks that imports read a line longer than maxImportLine
// in pieces, storing it unchanged: lines are read into memory, and a small
// compressed upload can hold a line of GBs. Refusing such lines made a whole
// import fail on, e.g., an attachment encoded without line breaks.
func TestImportLongLine(t *testing.T) {
	createTemp := func(log mlog.Log, pattern string) (*os.File, error) {
		return os.CreateTemp("", pattern)
	}
	// A CRLF may be split between pieces: no second CR may be added.
	// The first ends its first piece with the CR: pieces end at multiples of the
	// read buffer of 4 KB, from maxImportLine on.
	long := strings.Repeat("a", maxImportLine-1) + "\r\n" + strings.Repeat("a", 2*maxImportLine+maxImportLine/2) + "\r\n"
	msg1 := "Subject: a\r\n\r\n" + long + "From inside a long line is not a separator\r\n"
	mbox := "From a\n" + msg1 + "\nFrom b\nSubject: b\n\nlast line without newline"

	mr, err := NewMboxReader(pkglog, createTemp, "x.mbox", strings.NewReader(mbox))
	if err != nil {
		t.Fatalf("mbox reader: %v", err)
	}
	read := func() string {
		t.Helper()
		_, mf, _, err := mr.Next()
		if err != nil {
			t.Fatalf("next message: %v", err)
		}
		defer CloseRemoveTempFile(pkglog, mf, "test")
		buf, err := io.ReadAll(&moxio.AtReader{R: mf})
		if err != nil {
			t.Fatalf("read message: %v", err)
		}
		return string(buf)
	}
	if got := read(); got != msg1+"\r\n" {
		t.Fatalf("message with long line: got %d bytes, %d CRs, expected %d bytes", len(got), strings.Count(got, "\r"), len(msg1)+2)
	}
	if got := read(); got != "Subject: b\r\n\r\nlast line without newline" {
		t.Fatalf("second message: got %q", got)
	}
	if _, _, _, err := mr.Next(); err != io.EOF {
		t.Fatalf("after last message: got err %v, expected EOF", err)
	}
}

// TestMboxMaxMessageSize checks that a message over MaxMessageSize is skipped,
// its temporary file removed, and that the next message is read.
func TestMboxMaxMessageSize(t *testing.T) {
	var files []string
	createTemp := func(log mlog.Log, pattern string) (*os.File, error) {
		f, err := os.CreateTemp("", pattern)
		if err == nil {
			files = append(files, f.Name())
		}
		return f, err
	}
	mbox := "From a\nSubject: a\n\n" + strings.Repeat("x\n", 1000) + "\nFrom b\nSubject: b\n\nb\n"
	mr, err := NewMboxReader(pkglog, createTemp, "x.mbox", strings.NewReader(mbox))
	if err != nil {
		t.Fatalf("mbox reader: %v", err)
	}
	mr.MaxMessageSize = 100
	if _, _, _, err := mr.Next(); !errors.Is(err, ErrImportMessageTooLarge) {
		t.Fatalf("large message: got err %v, expected ErrImportMessageTooLarge", err)
	}
	if _, err := os.Stat(files[0]); !os.IsNotExist(err) {
		t.Fatalf("temp file of skipped message not removed: %v", err)
	}
	m, mf, _, err := mr.Next()
	if err != nil {
		t.Fatalf("message after skipped message: %v", err)
	}
	defer CloseRemoveTempFile(pkglog, mf, "test")
	if m.Size != int64(len("Subject: b\r\n\r\nb\r\n")) {
		t.Fatalf("message after skipped message: size %d", m.Size)
	}
}

// Flags survive an export and import, in both formats.
func TestExportImportFlags(t *testing.T) {
	acc := openTestAccount(t)
	m := deliverTest(t, acc, "Inbox", "Status: O\nSubject: x\n\ntest\nFrom me\n>From you\n")
	orig := m
	defer func() {
		// The changes below don't match the mailbox counts.
		err := acc.DB.Update(ctxbg, &orig)
		tcheck(t, err, "restore message")
	}()
	flags := Flags{Seen: true, Answered: true, Flagged: true, Forwarded: true, Notjunk: true, Deleted: true, Draft: true, Phishing: true, MDNSent: true}
	m.Flags = flags
	m.Received = time.Unix(1700000000, 0)
	m.MailFrom = "sender@x.example"
	acc.WithWLock(func() {
		err := acc.DB.Update(ctxbg, &m)
		tcheck(t, err, "update message")
	})

	check := func(mr MsgSource, expMsg string) {
		t.Helper()
		defer mr.Close()
		nm, f, _, err := mr.Next()
		tcheck(t, err, "next message")
		defer CloseRemoveTempFile(pkglog, f, "message")
		if nm.Flags != flags || len(nm.Keywords) != 0 || !nm.Received.Equal(m.Received) {
			t.Fatalf("got flags %v, keywords %v, received %v, expected %v, none, %v", nm.Flags, nm.Keywords, nm.Received, flags, m.Received)
		}
		buf, err := os.ReadFile(f.Name())
		tcheck(t, err, "read message")
		if string(buf) != strings.ReplaceAll(expMsg, "\n", "\r\n") {
			t.Fatalf("got message %q, expected %q", buf, expMsg)
		}
		if _, _, _, err := mr.Next(); err != io.EOF {
			t.Fatalf("got err %v, expected eof", err)
		}
	}

	dir := t.TempDir()
	err := ExportMessages(ctxbg, pkglog, acc.DB, acc.Dir, DirArchiver{dir}, true, "Inbox", nil, false)
	tcheck(t, err, "export maildir")
	mdr, err := NewMaildirReader(pkglog, CreateMessageTemp, filepath.Join(dir, "Inbox"))
	tcheck(t, err, "maildir reader")
	check(mdr, "Status: O\nSubject: x\n\ntest\nFrom me\n>From you\n")

	// The date in an mbox file has no timezone.
	m.Received = time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC)
	err = acc.DB.Update(ctxbg, &m)
	tcheck(t, err, "update message")
	var mbox bytes.Buffer
	err = ExportMessages(ctxbg, pkglog, acc.DB, acc.Dir, &MboxArchiver{Writer: &mbox}, false, "Inbox", nil, false)
	tcheck(t, err, "export mbox")
	text := strings.Replace(mbox.String(), m.Received.Local().Format(time.ANSIC), m.Received.Format(time.ANSIC), 1)
	mbr, err := NewMboxReader(pkglog, CreateMessageTemp, "test.mbox", strings.NewReader(text))
	tcheck(t, err, "mbox reader")
	// With the exported flags, and the empty line that ends each message in an mbox file.
	check(mbr, "Status: R\nX-Status: AFTD\nX-Keywords: $Forwarded,$NotJunk,$Phishing,$MDNSent\nSubject: x\n\ntest\nFrom me\n>From you\n\n")
}

// A letter without line in dovecot-keywords isn't a keyword.
func TestMaildirKeywordGap(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"cur", "new"} {
		err := os.Mkdir(filepath.Join(dir, d), 0700)
		tcheck(t, err, "mkdir")
	}
	err := os.WriteFile(filepath.Join(dir, "cur", "1.1.x:2,Pabcz"), []byte("Subject: x\n\n"), 0600)
	tcheck(t, err, "write message")
	err = os.WriteFile(filepath.Join(dir, "dovecot-keywords"), []byte("0 custom\n2 $NonJunk\n"), 0600)
	tcheck(t, err, "write keywords")
	mr, err := NewMaildirReader(pkglog, CreateMessageTemp, dir)
	tcheck(t, err, "maildir reader")
	defer mr.Close()
	m, f, _, err := mr.Next()
	tcheck(t, err, "next message")
	defer CloseRemoveTempFile(pkglog, f, "message")
	if m.Flags != (Flags{Notjunk: true}) || strings.Join(m.Keywords, ",") != "custom" {
		t.Fatalf("got flags %v, keywords %q", m.Flags, m.Keywords)
	}
}
