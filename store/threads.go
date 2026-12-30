package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"runtime"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxio"
)

// Assign a new/incoming message to a thread. Message does not yet have an ID. If
// this isn't a response, ThreadID should remain 0 (unless this is a message with
// existing message-id) and the caller must set ThreadID to ID.
// If the account is still busy upgrading messages with threadids in the background, parents
// may have a threadid 0. That results in this message getting threadid 0, which
// will handled by the background upgrade process assigning a threadid when it gets
// to this message.
func assignThread(log mlog.Log, tx *bstore.Tx, m *Message, part *message.Part) error {
	if m.MessageID != "" {
		// Match against existing different message with same Message-ID. With the same
		// subject too, as for references: anyone can send a message with the Message-ID
		// of another, it would join that thread, and be marked read if it is muted.
		q := bstore.QueryTx[Message](tx)
		q.FilterNonzero(Message{MessageID: m.MessageID})
		if !m.DSN {
			q.FilterEqual("SubjectBase", m.SubjectBase)
		}
		q.FilterEqual("Expunged", false)
		q.FilterNotEqual("ID", m.ID)
		q.FilterNotEqual("ThreadID", int64(0))
		q.SortAsc("ID")
		q.Limit(1)
		em, err := q.Get()
		if err != nil && err != bstore.ErrAbsent {
			return fmt.Errorf("looking up existing message with message-id: %v", err)
		} else if err == nil {
			assignParent(m, em, true)
			return nil
		}
	}

	h, err := part.Header()
	if err != nil {
		log.Infox("assigning threads: parsing references/in-reply-to headers, not matching by message-id", err, slog.Int64("msgid", m.ID))
	}
	messageIDs, err := message.ReferencedIDs(h.Values("References"), h.Values("In-Reply-To"))
	if err != nil {
		log.Infox("assigning threads: parsing references/in-reply-to headers, not matching by message-id", err, slog.Int64("msgid", m.ID))
	}
	for _, messageID := range slices.Backward(lastReferences(messageIDs)) {
		if messageID == m.MessageID {
			continue
		}
		tm, err := lookupThreadMessage(tx, m, messageID)
		if err != nil {
			return fmt.Errorf("looking up thread message for new message: %v", err)
		} else if tm != nil && tm.ThreadID != 0 {
			assignParent(m, *tm, true)
			return nil
		}
		m.ThreadMissingLink = true
	}
	if len(messageIDs) > 0 {
		return nil
	}

	var isResp bool
	if part.Envelope != nil {
		m.SubjectBase, isResp = threadSubject(part.Envelope.Subject)
	}
	if !isResp || m.SubjectBase == "" {
		return nil
	}
	m.ThreadMissingLink = true
	tm, err := lookupThreadMessageSubject(tx, *m, m.SubjectBase)
	if err != nil {
		return fmt.Errorf("looking up thread message by subject: %v", err)
	} else if tm != nil {
		assignParent(m, *tm, true)
	}
	return nil
}

// subjectBaseMax is how many bytes of a base subject are stored and matched on.
// SubjectBase is indexed, and the database refuses keys over 32768 bytes: a
// message with a longer subject could not be stored.
const subjectBaseMax = 1024

// threadSubject is message.ThreadSubject, with the base subject cut to
// subjectBaseMax bytes, at a character.
func threadSubject(subject string) (string, bool) {
	s, isResp := message.ThreadSubject(subject, false)
	if len(s) > subjectBaseMax {
		n := subjectBaseMax
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return s, isResp
}

// maxThreadReferences is how many of the last ids in References are looked up in the
// database for the parent of a message. The direct parent is last. A header has
// room for tens of thousands.
const maxThreadReferences = 100

func lastReferences(ids []string) []string {
	return ids[max(0, len(ids)-maxThreadReferences):]
}

// assignParent assigns threading fields to m that make it a child of parent message pm.
// updateSeen indicates if m.Seen should be cleared if pm is thread-muted.
func assignParent(m *Message, pm Message, updateSeen bool) {
	if pm.ThreadID == 0 {
		panic(fmt.Sprintf("assigning message id %d/d%q to parent message id %d/%q which has threadid 0", m.ID, m.MessageID, pm.ID, pm.MessageID))
	}
	if m.ID == pm.ID {
		panic(fmt.Sprintf("trying to make message id %d/%q its own parent", m.ID, m.MessageID))
	}
	m.ThreadID = pm.ThreadID
	// Make sure we don't add cycles.
	if !slices.Contains(pm.ThreadParentIDs, m.ID) {
		m.ThreadParentIDs = append([]int64{pm.ID}, pm.ThreadParentIDs...)
	} else if pm.ID != m.ID {
		m.ThreadParentIDs = []int64{pm.ID}
	} else {
		m.ThreadParentIDs = nil
	}
	if m.MessageID != "" && m.MessageID == pm.MessageID {
		m.ThreadMissingLink = true
	}
	m.ThreadMuted = pm.ThreadMuted
	m.ThreadCollapsed = pm.ThreadCollapsed
	if updateSeen && m.ThreadMuted {
		m.Seen = true
	}
}

// ResetThreading resets the MessageID and SubjectBase fields for all messages in
// the account. If clearIDs is true, all Thread* fields are also cleared. Changes
// are made in transactions of batchSize changes. The total number of updated
// messages is returned.
//
// ModSeq is not changed. Callers should bump the uid validity of the mailboxes
// to propagate the changes to IMAP clients.
func (a *Account) ResetThreading(ctx context.Context, log mlog.Log, batchSize int, clearIDs bool) (int, error) {
	// todo: should this send Change events for ThreadMuted and ThreadCollapsed? worth it?

	var lastID int64
	total := 0
	for {
		n := 0

		prepareMessages := func(in, out chan moxio.Work[Message, Message]) {
			for {
				w, ok := <-in
				if !ok {
					return
				}

				m := w.In

				// We have the Message-ID and Subject headers in ParsedBuf. We use a partial part
				// struct so we don't generate so much garbage for the garbage collector to sift
				// through.
				var part struct {
					Envelope *message.Envelope
				}
				if err := json.Unmarshal(m.ParsedBuf, &part); err != nil {
					log.Errorx("unmarshal json parsedbuf for setting message-id, skipping", err, slog.Int64("msgid", m.ID))
				} else {
					m.MessageID = ""
					if part.Envelope != nil && part.Envelope.MessageID != "" {
						s, _, err := message.MessageIDCanonical(part.Envelope.MessageID)
						if err != nil {
							log.Debugx("parsing message-id, skipping", err, slog.Int64("msgid", m.ID), slog.String("messageid", part.Envelope.MessageID))
						}
						m.MessageID = s
					}
					if part.Envelope != nil {
						m.SubjectBase, _ = threadSubject(part.Envelope.Subject)
					}
				}
				w.Out = m

				out <- w
			}
		}

		err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
			processMessage := func(in, m Message) error {
				if clearIDs {
					m.ThreadID = 0
					m.ThreadParentIDs = nil
					m.ThreadMissingLink = false
				}
				return tx.Update(&m)
			}

			// JSON parsing is relatively heavy, we benefit from multiple goroutines.
			procs := runtime.GOMAXPROCS(0)
			wq := moxio.NewWorkQueue[Message, Message](procs, 2*procs, prepareMessages, processMessage)

			q := bstore.QueryTx[Message](tx)
			q.FilterEqual("Expunged", false)
			q.FilterGreater("ID", lastID)
			q.SortAsc("ID")
			err := q.ForEach(func(m Message) error {
				// We process in batches so we don't block other operations for a long time.
				if n >= batchSize {
					return bstore.StopForEach
				}
				// Update starting point for next batch.
				lastID = m.ID

				n++
				return wq.Add(m)
			})
			if err == nil {
				err = wq.Finish()
			}
			wq.Stop()
			return err
		})
		if err != nil {
			return total, fmt.Errorf("upgrading account to threads storage, step 1/2: %w", err)
		}
		total += n
		if n == 0 {
			break
		}
	}
	return total, nil
}

// AssignThreads assigns thread-related fields to messages with ID >=
// startMessageID. Changes are committed each batchSize changes if txOpt is nil
// (i.e. during automatic account upgrade, we don't want to block database access
// for a long time). If txOpt is not nil, all changes are made in that
// transaction.
//
// When resetting thread assignments, the caller must first clear the existing
// thread fields.
//
// Messages are processed in order of ID, so when added to the account, not
// necessarily by received/date. Most threaded messages can immediately be matched
// to their parent message. If not, we keep track of the parent and resolve as soon
// as it has a thread. At the end, we resolve all remaining
// messages, they start with a cycle.
//
// Does not set Seen flag for muted threads.
//
// Progress is written to progressWriter, every 100k messages.
func (a *Account) AssignThreads(ctx context.Context, log mlog.Log, txOpt *bstore.Tx, startMessageID int64, batchSize int, xprogressWriter io.Writer) error {
	// We use a more basic version of the thread-matching algorithm describe in:
	// ../rfc/5256:443
	// The algorithm assumes you'll select messages, then group into threads. We normally do
	// thread-calculation when messages are delivered. Here, we assign threads as soon
	// as we can, but will queue messages that reference known ancestors and resolve as
	// soon as we process them. We can handle large number of messages, but not very
	// quickly because we make lots of database queries.

	// xprogressWriter can call panic on write errors, when assigning threads through a
	// ctl command.

	ta := threadAssigner{
		log:      log,
		tx:       txOpt,
		parent:   map[int64]int64{},
		children: map[int64][]pendingChild{},
	}

	// Clean up our own transaction before we leave.
	defer func() {
		if ta.tx != nil && ta.tx != txOpt {
			err := ta.tx.Rollback()
			log.Check(err, "rolling back transaction")
		}
	}()
	begin := func() (err error) {
		if txOpt == nil {
			ta.tx, err = a.DB.Begin(ctx, true)
		}
		return err
	}
	commit := func() (err error) {
		if txOpt == nil {
			err = ta.tx.Commit()
			ta.tx = nil
		}
		return err
	}

	// Assign threads to messages, possibly in batches.
	nassigned := 0
	for {
		if err := begin(); err != nil {
			return fmt.Errorf("begin transaction: %w", err)
		}

		// Use multiple worker goroutines to parse headers from on-disk messages.
		procs := runtime.GOMAXPROCS(0)
		prepare := func(in, out chan moxio.Work[Message, threadHeaders]) {
			a.readThreadHeaders(log, in, out)
		}
		wq := moxio.NewWorkQueue(2*procs, 4*procs, prepare, ta.process)

		// We assign threads in order by ID, so messages delivered in between our
		// transaction will get assigned threads too: they'll have the highest id's.
		n := 0
		q := bstore.QueryTx[Message](ta.tx)
		q.FilterGreaterEqual("ID", startMessageID)
		q.FilterEqual("Expunged", false)
		q.SortAsc("ID")
		err := q.ForEach(func(m Message) error {
			// Batch number of changes, so we give other users of account a change to run.
			if txOpt == nil && n >= batchSize {
				return bstore.StopForEach
			}
			// Starting point for next batch.
			startMessageID = m.ID + 1
			// Don't process again. Can happen when earlier upgrade was aborted.
			if m.ThreadID != 0 {
				return nil
			}

			n++
			return wq.Add(m)
		})
		if err == nil {
			err = wq.Finish()
		}
		wq.Stop()
		if err == nil {
			err = commit()
		}
		if err != nil {
			return fmt.Errorf("assigning threads: %w", err)
		}
		if n == 0 {
			break
		}
		nassigned += n
		if nassigned%100000 == 0 {
			log.Debug("assigning threads, progress", slog.Int("count", nassigned), slog.Int("unresolved", len(ta.parent)))
			if _, err := fmt.Fprintf(xprogressWriter, "assigning threads, progress: %d messages\n", nassigned); err != nil {
				return fmt.Errorf("writing progress: %v", err)
			}
		}
	}
	if _, err := fmt.Fprintf(xprogressWriter, "assigning threads, done: %d messages\n", nassigned); err != nil {
		return fmt.Errorf("writing progress: %v", err)
	}

	log.Debug("assigning threads, mostly done, finishing with resolving of cyclic messages", slog.Int("count", nassigned), slog.Int("unresolved", len(ta.parent)))

	if _, err := fmt.Fprintf(xprogressWriter, "assigning threads, resolving %d messages in or below a cycle\n", len(ta.parent)); err != nil {
		return fmt.Errorf("writing progress: %v", err)
	}

	if err := begin(); err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	if err := ta.resolveCycles(); err != nil {
		return fmt.Errorf("resolving cyclic messages: %w", err)
	}

	// Check that there are no more messages without threadid.
	q := bstore.QueryTx[Message](ta.tx)
	q.FilterEqual("ThreadID", int64(0))
	q.FilterEqual("Expunged", false)
	if exists, err := q.Exists(); err != nil {
		return fmt.Errorf("looking for messages without threadid: %v", err)
	} else if exists {
		return errors.New("found messages without threadid")
	}

	if err := commit(); err != nil {
		return fmt.Errorf("commit resolving cyclic thread roots: %v", err)
	}
	return nil
}

// threadHeaders are the headers of a message needed for assigning it to a thread.
type threadHeaders struct {
	references []string
	inReplyTo  []string
	subject    string
}

// readThreadHeaders is a worker goroutine that reads the threading headers of
// messages from disk. We start with a reasonably large buffer for reading the
// header into. And we have scratch space to copy the needed headers into. That
// means we normally won't allocate any more buffers.
func (a *Account) readThreadHeaders(log mlog.Log, in, out chan moxio.Work[Message, threadHeaders]) {
	fields := [][]byte{
		[]byte("references"),
		[]byte("in-reply-to"),
		[]byte("subject"),
	}
	headerbuf := make([]byte, 8*1024)
	scratch := make([]byte, 4*1024)

	read := func(m Message) (th threadHeaders, rerr error) {
		var part struct {
			HeaderOffset int64
			BodyOffset   int64
		}
		if err := json.Unmarshal(m.ParsedBuf, &part); err != nil {
			return th, fmt.Errorf("unmarshal part: %v", err)
		}
		size := part.BodyOffset - part.HeaderOffset
		if size <= 0 {
			return th, nil
		}
		if int(size) > len(headerbuf) {
			headerbuf = make([]byte, size)
		}
		buf := headerbuf[:int(size)]

		mr := a.MessageReader(m)
		defer func() {
			err := mr.Close()
			log.Check(err, "closing message reader")
		}()
		// ReadAt returns whole buffer or error. Single read should be fast.
		if n, err := mr.ReadAt(buf, part.HeaderOffset); err != nil || n != len(buf) {
			return th, fmt.Errorf("read header: %v", err)
		}
		h, err := message.ParseHeaderFields(buf, scratch, fields)
		if err != nil {
			return th, err
		}
		return threadHeaders{h["References"], h["In-Reply-To"], h.Get("Subject")}, nil
	}

	for w := range in {
		var err error
		w.Out, err = read(w.In)
		if err != nil {
			// One bad message must not keep all others from getting a thread.
			log.Infox("assigning threads: reading headers, not matching by references or subject", err, slog.Int64("msgid", w.In.ID))
		}
		out <- w
	}
}

// pendingChild is a message waiting for its parent to be assigned to a thread. It
// is fetched and updated with the threading fields once that happens.
type pendingChild struct {
	id          int64
	missingLink bool // For ThreadMissingLink.
}

// threadAssigner assigns messages to threads, for AssignThreads.
type threadAssigner struct {
	log mlog.Log
	tx  *bstore.Tx

	// Messages whose parent is known, but doesn't have a ThreadID yet. Once it does,
	// its children get the same ThreadID, and then their children, and so on. A
	// duplicate message (with the same Message-ID) is a child of its original.
	parent   map[int64]int64 // From child to parent.
	children map[int64][]pendingChild
}

// process assigns a message to a thread, and the messages waiting for it, or adds
// it to the messages waiting for their parent.
func (ta *threadAssigner) process(m Message, h threadHeaders) error {
	parentID, missingLink, err := ta.assign(&m, h)
	if err != nil {
		return fmt.Errorf("for msgid %d: %w", m.ID, err)
	}
	if parentID != 0 {
		ta.parent[m.ID] = parentID
		ta.children[parentID] = append(ta.children[parentID], pendingChild{m.ID, missingLink})
		return nil
	}
	return ta.resolve(m)
}

// assign sets the thread-related fields of a message. If its parent does not have
// a thread yet, the parent's ID is returned and the message is unchanged.
func (ta *threadAssigner) assign(m *Message, h threadHeaders) (pendingParentID int64, missingLink bool, rerr error) {
	if m.MessageID != "" {
		// Match against the first message with the same Message-ID.
		q := bstore.QueryTx[Message](ta.tx)
		q.FilterNonzero(Message{MessageID: m.MessageID})
		if !m.DSN {
			q.FilterEqual("SubjectBase", m.SubjectBase) // As in assignThread.
		}
		q.FilterEqual("Expunged", false)
		q.FilterLess("ID", m.ID)
		q.SortAsc("ID")
		q.Limit(1)
		em, err := q.Get()
		if err != nil && err != bstore.ErrAbsent {
			return 0, false, fmt.Errorf("looking up existing message with message-id: %v", err)
		} else if err == nil {
			if em.ThreadID == 0 {
				return em.ID, true, nil
			}
			assignParent(m, em, false)
			return 0, false, nil
		}
	}

	refids, err := message.ReferencedIDs(h.references, h.inReplyTo)
	if err != nil {
		ta.log.Infox("assigning threads: parsing references/in-reply-to headers, not matching by message-id", err, slog.Int64("msgid", m.ID))
	}
	refids = lastReferences(refids)
	for i, messageID := range slices.Backward(refids) {
		if messageID == m.MessageID {
			continue
		}
		tm, err := lookupThreadMessage(ta.tx, m, messageID)
		if err != nil {
			return 0, false, fmt.Errorf("lookup up thread by message-id %s for message id %d: %w", messageID, m.ID, err)
		} else if tm != nil && tm.ThreadID == 0 {
			return tm.ID, i < len(refids)-1, nil
		} else if tm != nil {
			assignParent(m, *tm, false)
			return 0, false, nil
		}
	}

	var subjectBase string
	var isResp bool
	if h.subject != "" {
		subjectBase, isResp = threadSubject(h.subject)
	}
	m.ThreadID = m.ID
	if len(refids) > 0 || !isResp || subjectBase == "" {
		m.ThreadMissingLink = len(refids) > 0
		return 0, false, nil
	}

	// No references to use. If this is a reply/forward (based on subject), we'll match
	// against base subject, at most 4 weeks back so we don't match against ancient
	// messages and 1 day ahead so we can match against delayed deliveries.
	tm, err := lookupThreadMessageSubject(ta.tx, *m, subjectBase)
	if err != nil {
		return 0, false, fmt.Errorf("looking up recent messages by base subject %q: %w", subjectBase, err)
	} else if tm != nil {
		m.ThreadID = tm.ThreadID
		m.ThreadParentIDs = []int64{tm.ThreadID} // Always under root message with subject-match.
		m.ThreadMissingLink = true
		m.ThreadMuted = tm.ThreadMuted
		m.ThreadCollapsed = tm.ThreadCollapsed
	}
	return 0, false, nil
}

// resolve saves a message that was assigned to a thread, and assigns all messages
// waiting for it, directly or through another message, to the same thread.
func (ta *threadAssigner) resolve(m Message) error {
	todo := []Message{m}
	for len(todo) > 0 {
		m := todo[len(todo)-1]
		todo = todo[:len(todo)-1]

		delete(ta.parent, m.ID)
		if err := ta.tx.Update(&m); err != nil {
			return fmt.Errorf("storing thread of message %d: %w", m.ID, err)
		}

		l := ta.children[m.ID]
		delete(ta.children, m.ID)
		for _, c := range l {
			if _, ok := ta.parent[c.id]; !ok {
				// Already has a thread: the root of a cycle.
				continue
			}
			cm := Message{ID: c.id}
			if err := ta.tx.Get(&cm); err != nil {
				return fmt.Errorf("get message %d for resolving pending thread for message %d: %w", c.id, m.ID, err)
			} else if cm.Expunged {
				// Removed between two of our transactions. Its children become roots.
				delete(ta.parent, c.id)
				continue
			}
			assignParent(&cm, m, false)
			cm.ThreadMissingLink = c.missingLink
			todo = append(todo, cm)
		}
	}
	return nil
}

// resolveCycles assigns threads to the remaining messages. Each has a parent
// without a thread, so following the parents ends in a cycle, or at a message
// whose parent was removed between two of our transactions. The first message of
// the cycle, or the one with the removed parent, becomes the root of the thread.
func (ta *threadAssigner) resolveCycles() error {
	for _, id := range slices.Sorted(maps.Keys(ta.parent)) {
		// More than once if the root found was removed.
		for {
			parentID, ok := ta.parent[id]
			if !ok {
				break // Has a thread now.
			}

			root := id
			seen := map[int64]bool{}
			for ok && !seen[root] {
				seen[root] = true
				if _, ok = ta.parent[parentID]; ok {
					root, parentID = parentID, ta.parent[parentID]
				}
			}
			if ok {
				// In a cycle: take its first message.
				for p := parentID; p != root; p = ta.parent[p] {
					parentID = min(parentID, p)
				}
				root = min(root, parentID)
			}

			m := Message{ID: root}
			if err := ta.tx.Get(&m); err != nil {
				return fmt.Errorf("get message %d as thread root: %w", root, err)
			} else if m.Expunged {
				delete(ta.parent, root)
				continue
			}
			m.ThreadID = m.ID
			m.ThreadParentIDs = nil
			m.ThreadMissingLink = true
			if err := ta.resolve(m); err != nil {
				return err
			}
		}
	}
	return nil
}

// lookupThreadMessage finds the parent of m with messageID, that must have the same
// base subject (unless m is a DSN). A message without a thread yet (ThreadID 0) is
// only returned if there is no other. Without any message, nil is returned.
func lookupThreadMessage(tx *bstore.Tx, m *Message, messageID string) (*Message, error) {
	q := bstore.QueryTx[Message](tx)
	q.FilterNonzero(Message{MessageID: messageID})
	if !m.DSN {
		q.FilterEqual("SubjectBase", m.SubjectBase)
	}
	q.FilterEqual("Expunged", false)
	q.FilterNotEqual("ID", m.ID)
	q.SortAsc("ID")
	var parent *Message
	err := q.ForEach(func(tm Message) error {
		if parent == nil || tm.ThreadID != 0 {
			parent = &tm
		}
		if tm.ThreadID != 0 {
			return bstore.StopForEach
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("message-id %s: %w", messageID, err)
	}
	return parent, nil
}

// lookupThreadMessageSubject looks up a parent/ancestor message for the message
// thread based on a matching subject. The message must have been delivered to the same mailbox originally.
//
// If no message (with a threadid) is found a nil message and nil error is returned.
func lookupThreadMessageSubject(tx *bstore.Tx, m Message, subjectBase string) (*Message, error) {
	q := bstore.QueryTx[Message](tx)
	q.FilterGreater("Received", m.Received.Add(-4*7*24*time.Hour))
	q.FilterLess("Received", m.Received.Add(1*24*time.Hour))
	q.FilterNonzero(Message{SubjectBase: subjectBase, MailboxOrigID: m.MailboxOrigID})
	q.FilterEqual("Expunged", false)
	q.FilterNotEqual("ID", m.ID)
	q.FilterNotEqual("ThreadID", int64(0))
	q.SortDesc("Received")
	q.Limit(1)
	tm, err := q.Get()
	if err == bstore.ErrAbsent {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return &tm, nil
}

func upgradeThreads(ctx context.Context, log mlog.Log, acc *Account, up Upgrade) error {
	log = log.With(slog.String("account", acc.Name))

	if up.Threads == 0 {
		// Step 1 in the threads upgrade is storing the canonicalized Message-ID for each
		// message and the base subject for thread matching. This allows efficient thread
		// lookup in the second step.

		log.Info("upgrading account for threading, step 1/2: updating all messages with message-id and base subject")
		t0 := time.Now()

		const batchSize = 10000
		total, err := acc.ResetThreading(ctx, log, batchSize, true)
		if err != nil {
			return fmt.Errorf("resetting message threading fields: %v", err)
		}

		// Must refresh up, it may have been modified by another upgrade progress.
		err = acc.DB.Write(ctx, func(tx *bstore.Tx) error {
			up = Upgrade{ID: up.ID}
			if err := tx.Get(&up); err != nil {
				return err
			}
			up.Threads = 1
			return tx.Update(&up)
		})
		if err != nil {
			return fmt.Errorf("saving upgrade process while upgrading account to threads storage, step 1/2: %w", err)
		}
		log.Info("upgrading account for threading, step 1/2: completed", slog.Duration("duration", time.Since(t0)), slog.Int("messages", total))
	}

	if up.Threads == 1 {
		// Step 2 of the upgrade is going through all messages and assigning threadid's.
		// Lookup of messageid and base subject is now fast through indexed database
		// access.

		log.Info("upgrading account for threading, step 2/2: matching messages to threads")
		t0 := time.Now()

		const batchSize = 10000
		if err := acc.AssignThreads(ctx, log, nil, 1, batchSize, io.Discard); err != nil {
			return fmt.Errorf("upgrading to threads storage, step 2/2: %w", err)
		}

		// Must refresh up, it may have been modified by another upgrade progress.
		err := acc.DB.Write(ctx, func(tx *bstore.Tx) error {
			up = Upgrade{ID: up.ID}
			if err := tx.Get(&up); err != nil {
				return err
			}
			up.Threads = 2
			return tx.Update(&up)
		})
		if err != nil {
			return fmt.Errorf("saving upgrade process for thread storage, step 2/2: %w", err)
		}

		log.Info("upgrading account for threading, step 2/2: completed", slog.Duration("duration", time.Since(t0)))
	}

	// Note: Not bumping uidvalidity or setting modseq. Clients haven't been able to
	// use threadid's before, so there is nothing to be out of date.

	return nil
}
