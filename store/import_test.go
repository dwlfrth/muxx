package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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

// A file name in milliseconds, or of the future, gives no time: a year past 9999
// cannot be written as JSON, and the webmail could not list the mailbox.
func TestMaildirReceived(t *testing.T) {
	for name, exp := range map[string]int64{
		"1642966915.1.mox:2,S":       1642966915,
		"1700000000000.M1P2.host:2,": -1,
		"-5.1.mox":                   -1,
		"x.1.mox":                    -1,
	} {
		tm, ok := MaildirReceived(name)
		if ok != (exp >= 0) || ok && tm.Unix() != exp {
			t.Fatalf("%q: got %v %v, expected %d", name, tm, ok, exp)
		}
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

// A file of bad lines, as an uploaded archive can hold, gives a short error: one
// message was kept per line, 567 MB for a 5 MB file.
func TestParseDovecotKeywordsBadLines(t *testing.T) {
	data := strings.Repeat("0\n", 100*1000) + "1 Junk\n"
	flags, err := ParseDovecotKeywordsFlags(strings.NewReader("0 Old\n"+data), mlog.New("dovecotkeywords", nil))
	if err == nil || len(err.Error()) > 1000 {
		t.Fatalf("parsing dovecot-keywords with bad lines: got error %.100q, expected a short error", fmt.Sprint(err))
	}
	if got := strings.Join(flags, ","); got != "old" {
		t.Fatalf("got flags %q, expected the one from before the bad lines", got)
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
	// Without the empty line before the next message.
	if got := read(); got != msg1 {
		t.Fatalf("message with long line: got %d bytes, %d CRs, expected %d bytes", len(got), strings.Count(got, "\r"), len(msg1))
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

// Flags, labels and the time received survive an export and import, in both formats.
func TestExportImportFlags(t *testing.T) {
	// Not UTC: the date in an mbox file is.
	origLocal := time.Local
	time.Local = time.FixedZone("test", -5*3600)
	defer func() { time.Local = origLocal }()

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
	m.MailFrom = `"a b"@x.example`
	m.Keywords = []string{"a,b", "invoice", "junk"} // "junk" would be imported as flag.
	acc.WithWLock(func() {
		err := acc.DB.Update(ctxbg, &m)
		tcheck(t, err, "update message")
	})

	check := func(mr MsgSource, expKeywords []string, expMsg string) {
		t.Helper()
		defer mr.Close()
		nm, f, _, err := mr.Next()
		tcheck(t, err, "next message")
		defer CloseRemoveTempFile(pkglog, f, "message")
		if nm.Flags != flags || !slices.Equal(nm.Keywords, expKeywords) || !nm.Received.Equal(m.Received) {
			t.Fatalf("got flags %v, keywords %v, received %v, expected %v, %v, %v", nm.Flags, nm.Keywords, nm.Received, flags, expKeywords, m.Received)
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
	errs, err := os.ReadFile(filepath.Join(dir, "errors.txt"))
	tcheck(t, err, "read errors.txt")
	if strings.Count(string(errs), "\n") != 1 || !strings.Contains(string(errs), `label "junk"`) {
		t.Fatalf("got errors %q, expected one for label junk", errs)
	}
	mdr, err := NewMaildirReader(pkglog, CreateMessageTemp, filepath.Join(dir, "Inbox"))
	tcheck(t, err, "maildir reader")
	check(mdr, []string{"a,b", "invoice"}, "Status: O\nSubject: x\n\ntest\nFrom me\n>From you\n")

	dir = t.TempDir()
	err = ExportMessages(ctxbg, pkglog, acc.DB, acc.Dir, DirArchiver{dir}, false, "Inbox", nil, false)
	tcheck(t, err, "export mbox")
	errs, err = os.ReadFile(filepath.Join(dir, "errors.txt"))
	tcheck(t, err, "read errors.txt")
	if strings.Count(string(errs), "\n") != 2 || !strings.Contains(string(errs), `label "a,b"`) {
		t.Fatalf("got errors %q, expected for labels junk and a,b", errs)
	}
	mbox, err := os.ReadFile(filepath.Join(dir, "Inbox.mbox"))
	tcheck(t, err, "read mbox")
	mbr, err := NewMboxReader(pkglog, CreateMessageTemp, "test.mbox", bytes.NewReader(mbox))
	tcheck(t, err, "mbox reader")
	// Without the headers for flags, which an export replaces, also those of the message.
	check(mbr, []string{"invoice"}, "Subject: x\n\ntest\nFrom me\n>From you\n")
}

// Messages stay apart and as they were through an export and import as mbox, also
// without newline or with empty lines at the end, and a second time.
func TestMboxRoundTrip(t *testing.T) {
	acc := openTestAccount(t)
	msgs := []string{"Subject: a\n\nno newline at end", "Subject: b\n\nbody\n\n\n", "Subject: c\n\n", "Subject: d\n\nFrom x\n"}
	for _, msg := range msgs {
		deliverTest(t, acc, "Archive", msg)
	}
	msgs[0] += "\n" // Only this changes.

	dir := t.TempDir()
	err := ExportMessages(ctxbg, pkglog, acc.DB, acc.Dir, DirArchiver{dir}, false, "Archive", nil, false)
	tcheck(t, err, "export mbox")
	mbox, err := os.ReadFile(filepath.Join(dir, "Archive.mbox"))
	tcheck(t, err, "read mbox")

	// Read, and written as an export would again.
	read := func(mbox []byte) (l []string, again string) {
		t.Helper()
		mr, err := NewMboxReader(pkglog, CreateMessageTemp, "test.mbox", bytes.NewReader(mbox))
		tcheck(t, err, "mbox reader")
		for {
			_, f, _, err := mr.Next()
			if err == io.EOF {
				return l, again
			}
			tcheck(t, err, "next message")
			buf, err := os.ReadFile(f.Name())
			tcheck(t, err, "read message")
			CloseRemoveTempFile(pkglog, f, "message")
			msg := strings.ReplaceAll(string(buf), "\r\n", "\n")
			l = append(l, msg)
			again += "From mox Thu Jan  1 00:00:00 2026\n" + strings.ReplaceAll(msg, "\nFrom ", "\n>From ") + "\n"
		}
	}
	l, again := read(mbox)
	tcompare(t, l, msgs)
	l, _ = read([]byte(again))
	tcompare(t, l, msgs)

	// A long header line with flags, in pieces, and a folded one.
	long := strings.Repeat("x", 2*maxImportLine)
	l, _ = read([]byte("From x\nX-Keywords: " + long + "\nSubject: e\nStatus: R\n O\n\nbody\n\nFrom x\nSubject: f\n\n\n"))
	tcompare(t, l, []string{"Subject: e\n\nbody\n", "Subject: f\n\n"})
}

// Labels leave room for the flags that need a letter in a maildir.
func TestMaildirLabelsMax(t *testing.T) {
	f := newMaildirFlags()
	for i := range maildirLabelsMax + 1 {
		if s := f.Label(fmt.Sprintf("label%d", i)); (s == "") != (i == maildirLabelsMax) {
			t.Fatalf("label %d: got letter %q", i, s)
		}
	}
	for i, flag := range []string{"$Forwarded", "$Junk", "$NotJunk", "$Phishing", "$MDNSent"} {
		if s := f.Flag(flag); s != string(rune('a'+maildirLabelsMax+i)) {
			t.Fatalf("flag %s: got letter %q", flag, s)
		}
	}
}

// The letters for flags and labels in the file names of a maildir export are in
// ASCII order, also when a later message has a label that sorts before an earlier
// one's.
func TestMaildirFlagOrder(t *testing.T) {
	acc := openTestAccount(t)
	a := deliverTest(t, acc, "Archive", "Subject: a\n\nx\n")
	b := deliverTest(t, acc, "Archive", "Subject: b\n\nx\n")
	origA, origB := a, b
	defer func() {
		// The changes below don't match the mailbox counts.
		tcheck(t, acc.DB.Update(ctxbg, &origA), "restore message")
		tcheck(t, acc.DB.Update(ctxbg, &origB), "restore message")
	}()
	a.Keywords = []string{"zebra"}
	a.Forwarded = true
	b.Keywords = []string{"apple", "zebra"}
	b.Flags = Flags{Seen: true, Answered: true, Flagged: true, Draft: true}
	tcheck(t, acc.DB.Update(ctxbg, &a), "update message")
	tcheck(t, acc.DB.Update(ctxbg, &b), "update message")

	dir := t.TempDir()
	err := ExportMessages(ctxbg, pkglog, acc.DB, acc.Dir, DirArchiver{dir}, true, "Archive", nil, false)
	tcheck(t, err, "export maildir")
	var flags []string
	for _, sub := range []string{"new", "cur"} {
		entries, err := os.ReadDir(filepath.Join(dir, "Archive", sub))
		tcheck(t, err, "read maildir")
		for _, e := range entries {
			_, f, _ := strings.Cut(e.Name(), ":2,")
			flags = append(flags, f)
		}
	}
	// Letters: a for $Forwarded, b for zebra, c for apple.
	tcompare(t, flags, []string{"ab", "DFRSbc"})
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
