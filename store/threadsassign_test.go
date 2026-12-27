package store

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

// openTestAccount opens a new, empty account.
func openTestAccount(t *testing.T) *Account {
	t.Helper()
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	t.Cleanup(Switchboard())
	acc, err := OpenAccount(pkglog, "mjl", false)
	tcheck(t, err, "open account")
	t.Cleanup(func() {
		err := acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	})
	return acc
}

// deliverTest delivers a message, with bare newlines, to mailbox.
func deliverTest(t *testing.T, acc *Account, mailbox, msg string) Message {
	t.Helper()
	f, err := CreateMessageTemp(pkglog, "store-test")
	tcheck(t, err, "temp file")
	defer CloseRemoveTempFile(pkglog, f, "test message")
	msg = strings.ReplaceAll(msg, "\n", "\r\n")
	_, err = f.Write([]byte(msg))
	tcheck(t, err, "write message")
	m := Message{Size: int64(len(msg)), Received: time.Now()}
	acc.WithWLock(func() {
		err = acc.DeliverMailbox(pkglog, mailbox, "", &m, f)
	})
	tcheck(t, err, "deliver")
	return m
}

func TestAssignThreads(t *testing.T) {
	log := mlog.New("store", nil)
	acc := openTestAccount(t)

	reassign := func(batchSize int) {
		t.Helper()
		_, err := acc.ResetThreading(ctxbg, log, 1000, true)
		tcheck(t, err, "reset threading")
		err = acc.AssignThreads(ctxbg, log, nil, 0, batchSize, io.Discard)
		tcheck(t, err, "assign threads")
	}
	check := func(m, expThread Message, expParents ...Message) {
		t.Helper()
		m = Message{ID: m.ID}
		err := acc.DB.Get(ctxbg, &m)
		tcheck(t, err, "get message")
		var parentIDs []int64
		for _, p := range expParents {
			parentIDs = append(parentIDs, p.ID)
		}
		if m.ThreadID != expThread.ID || !slices.Equal(m.ThreadParentIDs, parentIDs) {
			t.Fatalf("message %d: got thread %d, parents %v, expected %d, %v", m.ID, m.ThreadID, m.ThreadParentIDs, expThread.ID, parentIDs)
		}
	}
	deliver := func(msg string) Message {
		t.Helper()
		return deliverTest(t, acc, "Inbox", msg)
	}

	// A child waiting for its parent isn't put below another message with the parent's
	// Message-ID but a different subject.
	child := deliver("Message-ID: <a1@x>\nReferences: <a0@x>\nSubject: a\n\ntest\n")
	other := deliver("Message-ID: <a0@x>\nSubject: other\n\ntest\n")
	parent := deliver("Message-ID: <a0@x>\nSubject: a\n\ntest\n")

	// Header without any newline at its end.
	short := deliver("Message-ID: <b0@x>\nSubject: b")

	// Cycle below another message with one of the Message-IDs.
	c0 := deliver("Message-ID: <c0@x>\nReferences: <c1@x>\nSubject: c\n\ntest\n")
	c1 := deliver("Message-ID: <c1@x>\nReferences: <c0@x>\nSubject: c\n\ntest\n")
	c0other := deliver("Message-ID: <c0@x>\nReferences: <c1@x>\nSubject: other c\n\ntest\n")

	for _, batchSize := range []int{1, 1000} {
		reassign(batchSize)
		check(other, other)
		check(parent, parent)
		check(child, parent, parent)
		check(short, short)
		check(c0, c0)
		check(c1, c0, c0)
		check(c0other, c0other)
	}

	// Long thread, each message arrived before its parent.
	var chain []Message
	for i := range 200 {
		chain = append(chain, deliver(fmt.Sprintf("Message-ID: <d%d@x>\nReferences: <d%d@x>\nSubject: d\n\ntest\n", i, i+1)))
	}
	reassign(1000)
	slices.Reverse(chain)
	check(chain[0], chain[0])
	check(chain[2], chain[0], chain[1], chain[0])
	last := Message{ID: chain[len(chain)-1].ID}
	err := acc.DB.Get(ctxbg, &last)
	tcheck(t, err, "get message")
	if last.ThreadID != chain[0].ID || len(last.ThreadParentIDs) != len(chain)-1 {
		t.Fatalf("got thread %d with %d parents, expected %d with %d", last.ThreadID, len(last.ThreadParentIDs), chain[0].ID, len(chain)-1)
	}
}

// Messages can be removed between the transactions of AssignThreads: a message
// waiting for a removed parent becomes a root.
func TestAssignThreadsRemoved(t *testing.T) {
	acc := openTestAccount(t)
	a := deliverTest(t, acc, "Inbox", "Message-ID: <a@x>\nSubject: x\n\ntest\n")
	b := deliverTest(t, acc, "Inbox", "Message-ID: <b@x>\nSubject: x\n\ntest\n")
	c := deliverTest(t, acc, "Inbox", "Message-ID: <c@x>\nSubject: x\n\ntest\n")

	var changes []Change
	err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		mb, err := acc.MailboxFind(tx, "Inbox")
		tcheck(t, err, "find inbox")
		modseq, err := acc.NextModSeq(tx)
		tcheck(t, err, "next modseq")
		var ch ChangeRemoveUIDs
		ch, _, err = acc.MessageRemove(pkglog, tx, modseq, mb, RemoveOpts{}, b)
		tcheck(t, err, "remove message")
		changes = append(changes, ch)
		err = tx.Update(mb)
		tcheck(t, err, "update mailbox")

		// c waits for b, b for a, and a for a message that is not waiting itself.
		ta := threadAssigner{
			log:      pkglog,
			tx:       tx,
			parent:   map[int64]int64{a.ID: 1000, b.ID: a.ID, c.ID: b.ID},
			children: map[int64][]pendingChild{1000: {{a.ID, false}}, a.ID: {{b.ID, false}}, b.ID: {{c.ID, false}}},
		}
		err = ta.resolveCycles()
		tcheck(t, err, "resolve cycles")
		for _, m := range []Message{a, c} {
			nm := Message{ID: m.ID}
			err := tx.Get(&nm)
			tcheck(t, err, "get message")
			if nm.ThreadID != m.ID || len(nm.ThreadParentIDs) != 0 || !nm.ThreadMissingLink {
				t.Fatalf("message %d: got thread %d, parents %v, missing link %v, expected a root with missing link", m.ID, nm.ThreadID, nm.ThreadParentIDs, nm.ThreadMissingLink)
			}
		}
		return nil
	})
	tcheck(t, err, "transaction")
	BroadcastChanges(acc, changes) // For erasing b.
}

// Only the last references are looked up, a header can have tens of thousands.
func TestThreadReferencesMax(t *testing.T) {
	acc := openTestAccount(t)
	a := deliverTest(t, acc, "Inbox", "Message-ID: <a@x>\nSubject: x\n\ntest\n")
	refs := strings.Repeat(" <b@x>\n", 30000)
	t0 := time.Now()
	m := deliverTest(t, acc, "Inbox", "References: <a@x>\n"+refs+"Subject: x\n\ntest\n")
	t.Logf("delivery with 30000 references: %v", time.Since(t0))
	if m.ThreadID != m.ID || !m.ThreadMissingLink {
		t.Fatalf("got thread %d, missing link %v, expected own thread with missing link", m.ThreadID, m.ThreadMissingLink)
	}
	refs = strings.Repeat(" <b@x>\n", maxThreadReferences-1)
	m = deliverTest(t, acc, "Inbox", "References: <a@x>\n"+refs+"Subject: x\n\ntest\n")
	if m.ThreadID != a.ID {
		t.Fatalf("got thread %d, expected %d", m.ThreadID, a.ID)
	}
}
