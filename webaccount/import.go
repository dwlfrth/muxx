package webaccount

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	cryptrand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

type importListener struct {
	Token    string
	Events   chan importEvent
	Register chan []byte // SSE messages with the state so far. Nil if the token is unknown.
}

type importEvent struct {
	Token  string
	SSEMsg []byte // Full SSE message, including event: ... and data: ... \n\n
	Event  any    // nil, importCount, importProblem, importDone, importAborted
	Cancel func() // For cancelling the context causing abort of the import. Set in first, import-registering, event.
}

type importAbortRequest struct {
	Token    string
	Response chan error
}

var importers = struct {
	Register   chan *importListener
	Unregister chan *importListener
	Events     chan importEvent
	Abort      chan importAbortRequest
	Stop       chan struct{}
}{
	make(chan *importListener, 1),
	make(chan *importListener, 1),
	make(chan importEvent),
	make(chan importAbortRequest),
	make(chan struct{}),
}

// ImportManage should be run as a goroutine, it manages imports of mboxes/maildirs, propagating progress over SSE connections.
func ImportManage() {
	log := mlog.New("httpimport", nil)
	defer func() {
		if x := recover(); x != nil {
			log.Error("import manage panic", slog.Any("err", x))
			debug.PrintStack()
			metrics.PanicInc(metrics.Importmanage)
		}
	}()

	type state struct {
		MailboxCounts map[string]int
		Problems      []string
		Done          *time.Time
		Aborted       *time.Time
		Listeners     map[*importListener]struct{}
		Cancel        func()
	}

	imports := map[string]state{} // Token to state.
	for {
		select {
		case l := <-importers.Register:
			// If we have state, send it so the client is up to date.
			s, ok := imports[l.Token]
			if !ok {
				l.Register <- nil
				break
			}
			s.Listeners[l] = struct{}{}

			msg := []byte(": keepalive\n\n")
			for m, c := range s.MailboxCounts {
				msg = append(msg, sseMessage(log, "count", importCount{m, c})...)
			}
			for _, p := range s.Problems {
				msg = append(msg, sseMessage(log, "problem", importProblem{p})...)
			}
			if s.Done != nil {
				msg = append(msg, sseMessage(log, "done", importDone{})...)
			} else if s.Aborted != nil {
				msg = append(msg, sseMessage(log, "aborted", importAborted{})...)
			}
			l.Register <- msg

		case l := <-importers.Unregister:
			delete(imports[l.Token].Listeners, l)

		case e := <-importers.Events:
			s, ok := imports[e.Token]
			if !ok {
				s = state{
					MailboxCounts: map[string]int{},
					Listeners:     map[*importListener]struct{}{},
					Cancel:        e.Cancel,
				}
				imports[e.Token] = s
			}
			for l := range s.Listeners {
				// The oldest events are dropped for a slow consumer, never the last: it tells
				// that the import has ended.
				for sent := false; !sent; {
					select {
					case l.Events <- e:
						sent = true
					default:
						log.Debug("dropping import event to slow consumer")
						select {
						case <-l.Events:
						default:
						}
					}
				}
			}
			if e.Event != nil {
				s := imports[e.Token]
				switch x := e.Event.(type) {
				case importCount:
					s.MailboxCounts[x.Mailbox] = x.Count
				case importProblem:
					s.Problems = append(s.Problems, x.Message)
				case importDone:
					now := time.Now()
					s.Done = &now
					s.Cancel() // Releases the context.
				case importAborted:
					now := time.Now()
					s.Aborted = &now
					s.Cancel()
				}
				imports[e.Token] = s
			}

		case a := <-importers.Abort:
			s, ok := imports[a.Token]
			if !ok {
				a.Response <- errors.New("import not found")
			} else if s.Done != nil || s.Aborted != nil {
				a.Response <- errors.New("import already finished")
			} else {
				s.Cancel()
				a.Response <- nil
			}

		case <-importers.Stop:
			return
		}

		// Cleanup old state.
		for t, s := range imports {
			if len(s.Listeners) > 0 {
				continue
			}
			if s.Done != nil && time.Since(*s.Done) > time.Minute || s.Aborted != nil && time.Since(*s.Aborted) > time.Minute {
				delete(imports, t)
			}
		}
	}
}

// sseMessage returns an event for the browser.
func sseMessage(log mlog.Log, kind string, v any) []byte {
	buf, err := json.Marshal(v)
	if err != nil {
		log.Errorx("marshal event", err, slog.String("kind", kind), slog.Any("event", v))
		return nil
	}
	return fmt.Appendf(nil, "event: %s\ndata: %s\n\n", kind, buf)
}

type importCount struct {
	Mailbox string
	Count   int
}
type importProblem struct {
	Message string
}
type importDone struct{}
type importAborted struct{}
type importStep struct {
	Title string
}

// importStart prepare the import and launches the goroutine to actually import.
// importStart is responsible for closing f and removing f.
func importStart(log mlog.Log, accName string, f *os.File, skipMailboxPrefix string) (string, bool, error) {
	defer func() {
		if f != nil {
			store.CloseRemoveTempFile(log, f, "upload for import")
		}
	}()

	var buf [16]byte
	cryptrand.Read(buf[:])
	token := fmt.Sprintf("%x", buf)

	if _, err := f.Seek(0, 0); err != nil {
		return "", false, fmt.Errorf("seek to start of file: %v", err)
	}

	// Recognize file format.
	var iszip bool
	magicZip := []byte{0x50, 0x4b, 0x03, 0x04}
	magicGzip := []byte{0x1f, 0x8b}
	magic := make([]byte, 4)
	if _, err := f.ReadAt(magic, 0); err != nil {
		return "", true, fmt.Errorf("detecting file format: %v", err)
	}
	if bytes.Equal(magic, magicZip) {
		iszip = true
	} else if !bytes.Equal(magic[:2], magicGzip) {
		return "", true, fmt.Errorf("file is not a zip or gzip file")
	}

	var zr *zip.Reader
	var tr *tar.Reader
	if iszip {
		fi, err := f.Stat()
		if err != nil {
			return "", false, fmt.Errorf("stat temporary import zip file: %v", err)
		}
		zr, err = zip.NewReader(f, fi.Size())
		if err != nil {
			return "", true, fmt.Errorf("opening zip file: %v", err)
		}
	} else {
		gzr, err := gzip.NewReader(f)
		if err != nil {
			return "", true, fmt.Errorf("gunzip: %v", err)
		}
		tr = tar.NewReader(gzr)
	}

	acc, err := store.OpenAccount(log, accName, false)
	if err != nil {
		return "", false, fmt.Errorf("open account: %v", err)
	}
	acc.Lock() // Not using WithWLock because importMessage is responsible for unlocking.

	tx, err := acc.DB.Begin(context.Background(), true)
	if err != nil {
		acc.Unlock()
		xerr := acc.Close()
		log.Check(xerr, "closing account")
		return "", false, fmt.Errorf("start transaction: %v", err)
	}

	// Ensure token is registered before returning, with context that can be canceled.
	ctx, cancel := context.WithCancel(mox.Shutdown)
	importers.Events <- importEvent{token, []byte(": keepalive\n\n"), nil, cancel}

	log.Info("starting import")
	go importMessages(ctx, log.WithCid(mox.Cid()), token, acc, tx, zr, tr, f, skipMailboxPrefix)
	f = nil // importMessages is now responsible for closing and removing.

	return token, false, nil
}

// importProblemsMax is the number of problems reported for an import: they are
// kept in memory, and a small zip file can hold very many files to skip.
const importProblemsMax = 1000

// importMessages imports the messages from zip/tgz file f.
// importMessages is responsible for unlocking and closing acc, and closing tx and f.
func importMessages(ctx context.Context, log mlog.Log, token string, acc *store.Account, tx *bstore.Tx, zr *zip.Reader, tr *tar.Reader, f *os.File, skipMailboxPrefix string) {
	// If a fatal processing error occurs, we panic with this type.
	type importError struct{ Err error }

	// During import we collect all changes and broadcast them at the end, when successful.
	var changes []store.Change

	// ID's of delivered messages. If we have to rollback, we have to remove this files.
	var newIDs []int64

	sendEvent := func(kind string, v any) {
		importers.Events <- importEvent{token, sseMessage(log, kind, v), v, nil}
	}

	canceled := func() bool {
		select {
		case <-ctx.Done():
			sendEvent("aborted", importAborted{})
			return true
		default:
			return false
		}
	}

	var problems int
	problemf := func(format string, args ...any) {
		problems++
		if problems < importProblemsMax {
			sendEvent("problem", importProblem{Message: fmt.Sprintf(format, args...)})
		} else if problems == importProblemsMax {
			sendEvent("problem", importProblem{Message: "too many problems, not showing more"})
		}
	}

	defer func() {
		store.CloseRemoveTempFile(log, f, "uploaded messages")

		for _, id := range newIDs {
			p := acc.MessagePath(id)
			err := os.Remove(p)
			log.Check(err, "removing message file after import error", slog.String("path", p))
		}
		if tx != nil {
			err := tx.Rollback()
			log.Check(err, "rolling back transaction")
		}
		if acc != nil {
			acc.Unlock()
			err := acc.Close()
			log.Check(err, "closing account")
		}

		x := recover()
		if x == nil {
			return
		}
		if err, ok := x.(importError); ok {
			log.Errorx("import error", err.Err)
			sendEvent("problem", importProblem{Message: fmt.Sprintf("%s (aborting)", err.Err)})
		} else {
			log.Error("import panic", slog.Any("err", x))
			debug.PrintStack()
			metrics.PanicInc(metrics.Importmessages)
			sendEvent("problem", importProblem{Message: "internal error (aborting)"})
		}
		sendEvent("aborted", importAborted{})
	}()

	ximportcheckf := func(err error, format string, args ...any) {
		if err != nil {
			panic(importError{fmt.Errorf("%s: %s", fmt.Sprintf(format, args...), err)})
		}
	}

	err := acc.ThreadingWait(log)
	ximportcheckf(err, "waiting for account thread upgrade")

	jf, _, err := acc.OpenJunkFilter(ctx, log)
	if err != nil && !errors.Is(err, store.ErrNoJunkFilter) {
		ximportcheckf(err, "open junk filter")
	}
	defer func() {
		if jf != nil {
			err := jf.CloseDiscard()
			log.Check(err, "closing junk filter")
		}
	}()

	// Mailboxes we imported, and message counts.
	mailboxNames := map[string]*store.Mailbox{}
	mailboxIDs := map[int64]*store.Mailbox{}
	mailboxKeywordCounts := map[int64]int{}
	messages := map[string]int{}

	maxSize := acc.QuotaMessageSize()
	du := store.DiskUsage{ID: 1}
	err = tx.Get(&du)
	ximportcheckf(err, "get disk usage")
	var addSize int64

	// For maildirs, we are likely to get a possible dovecot-keywords file after having
	// imported the messages. Once we see the keywords, we use them. But before that
	// time we remember which messages miss keywords. Once the keywords become
	// available, we'll fix up the flags for the unknown messages
	mailboxKeywords := map[string]map[rune]string{}                // Mailbox to 'a'-'z' to flag name.
	mailboxMissingKeywordMessages := map[string]map[int64]string{} // Mailbox to message id to string consisting of the unrecognized flags.

	// Previous mailbox an event was sent for. We send an event for new mailboxes, when
	// another 100 messages were added, when adding a message to another mailbox, and
	// finally at the end as a closing statement.
	var prevMailbox string

	var modseq store.ModSeq // Assigned on first message, used for all messages.

	openTrainMessage := func(m *store.Message) {
		path := acc.MessagePath(m.ID)
		f, err := os.Open(path)
		if err != nil {
			problemf("opening message again for training junk filter: %v (continuing)", err)
			return
		}
		defer func() {
			err := f.Close()
			log.Check(err, "closing file after training junkfilter")
		}()
		p, err := m.LoadPart(f)
		if err != nil {
			problemf("loading parsed message again for training junk filter: %v (continuing)", err)
			return
		}
		if err := m.ImportTrain(ctx, jf, p); err != nil {
			problemf("message id %d: %v (continuing)", m.ID, err)
		}
	}

	xensureMailbox := func(name string) *store.Mailbox {
		// Ensure name is normalized.
		name = norm.NFC.String(name)
		name, _, err := config.CheckMailboxName(name, true)
		ximportcheckf(err, "checking mailbox name")

		if mb, ok := mailboxNames[name]; ok {
			return mb
		}

		// Without special-use flags: this existing account probably already has such mailboxes.
		nmb, chl, err := acc.MailboxEnsure(tx, name, true, store.SpecialUse{}, &modseq)
		ximportcheckf(err, "ensuring mailbox %s to import to exists", name)
		changes = append(changes, chl...)
		mb := &nmb
		if prevMailbox != "" && mb.Name != prevMailbox {
			sendEvent("count", importCount{prevMailbox, messages[prevMailbox]})
		}
		mailboxKeywordCounts[mb.ID] = len(mb.Keywords)
		mailboxNames[mb.Name] = mb
		mailboxIDs[mb.ID] = mb
		sendEvent("count", importCount{mb.Name, 0})
		prevMailbox = mb.Name
		return mb
	}

	// As IMAP APPEND: without a quota, nothing else limits a message's size. Checked
	// while copying, so a small compressed upload cannot fill the disk first.
	const maxImportMessageSize = config.DefaultMaxMsgSize

	xdeliver := func(mb *store.Mailbox, m *store.Message, f *os.File, pos string) {
		defer store.CloseRemoveTempFile(log, f, "message file for import")

		addSize += m.Size
		if maxSize > 0 && du.MessageSize+addSize > maxSize {
			ximportcheckf(fmt.Errorf("account over maximum total size %d", maxSize), "checking quota")
		}

		if modseq == 0 {
			var err error
			modseq, err = acc.NextModSeq(tx)
			ximportcheckf(err, "assigning next modseq")
		}

		problem, err := acc.ImportMessageAdd(ctx, log, tx, jf, mb, m, f, modseq)
		if problem != nil {
			problemf("message %s: %v (continuing)", pos, problem)
		}
		// Not continuing on an error: the transaction can hold the message without file.
		ximportcheckf(err, "importing message %s", pos)
		newIDs = append(newIDs, m.ID)
		changes = append(changes, m.ChangeAddUID(*mb))
		messages[mb.Name]++
		if messages[mb.Name]%100 == 0 || prevMailbox != mb.Name {
			prevMailbox = mb.Name
			sendEvent("count", importCount{mb.Name, messages[mb.Name]})
		}
	}

	ximportMbox := func(mailbox, filename string, r io.Reader) {
		if mailbox == "" {
			problemf("empty mailbox name for mbox file %s (skipping)", filename)
			return
		}
		mb := xensureMailbox(mailbox)

		mr, err := store.NewMboxReader(log, store.CreateMessageTemp, filename, r)
		ximportcheckf(err, "open mbox")
		mr.MaxMessageSize = maxImportMessageSize
		defer func() {
			err := mr.Close()
			log.Check(err, "closing mbox reader")
		}()
		for {
			// The caller sends the event: canceled does for each call.
			if ctx.Err() != nil {
				return
			}
			m, mf, pos, err := mr.Next()
			if err == io.EOF {
				break
			} else if errors.Is(err, store.ErrImportMessageTooLarge) {
				problemf("message ending at %s larger than allowed %d bytes (skipping)", pos, maxImportMessageSize)
				continue
			} else if err != nil {
				ximportcheckf(err, "next message in mbox file")
			}

			xdeliver(mb, m, mf, pos)
		}
	}

	ximportMaildir := func(mailbox, filename string, r io.Reader) {
		if mailbox == "" {
			problemf("empty mailbox name for maildir file %s (skipping)", filename)
			return
		}
		mb := xensureMailbox(mailbox)

		f, err := store.CreateMessageTemp(log, "import")
		ximportcheckf(err, "creating temp message")
		defer func() {
			if f != nil {
				store.CloseRemoveTempFile(log, f, "message to import")
			}
		}()

		size, err := store.CopyImportMessage(f, r, maxImportMessageSize)
		if errors.Is(err, store.ErrImportMessageTooLarge) {
			problemf("message %s larger than allowed %d bytes (skipping)", filename, maxImportMessageSize)
			return
		}
		ximportcheckf(err, "copying message")

		received, _ := store.MaildirReceived(path.Base(filename))

		var keepFlags strings.Builder
		flags, letters := store.ParseMaildirFlags(path.Base(filename))
		keywords := map[string]bool{}
		dovecotKeywords, ok := mailboxKeywords[mailbox]
		for _, c := range letters {
			if !ok {
				// No keywords file seen yet, we'll try later if it comes in.
				keepFlags.WriteRune(c)
			} else {
				store.ImportKeyword(&flags, keywords, dovecotKeywords[c])
			}
		}

		m := store.Message{
			Received: received,
			Flags:    flags,
			Keywords: slices.Sorted(maps.Keys(keywords)),
			Size:     size,
		}
		mf := f
		f = nil // Closed and removed by xdeliver, also on error.
		xdeliver(mb, &m, mf, filename)
		if keepFlags.String() != "" {
			if _, ok := mailboxMissingKeywordMessages[mailbox]; !ok {
				mailboxMissingKeywordMessages[mailbox] = map[int64]string{}
			}
			mailboxMissingKeywordMessages[mailbox][m.ID] = keepFlags.String()
		}
	}

	importFile := func(name string, r io.Reader) {
		origName := name

		if strings.HasPrefix(name, skipMailboxPrefix) {
			name = strings.TrimPrefix(name[len(skipMailboxPrefix):], "/")
		}

		if before, ok := strings.CutSuffix(name, "/"); ok {
			name = before
			dir := path.Dir(name)
			switch path.Base(dir) {
			case "new", "cur", "tmp":
				// Maildir, ensure it exists.
				mailbox := path.Dir(dir)
				xensureMailbox(mailbox)
			}
			// Otherwise, this is just a directory that probably holds mbox files and maildirs.
			return
		}

		if strings.HasSuffix(path.Base(name), ".mbox") {
			mailbox := name[:len(name)-len(".mbox")]
			ximportMbox(mailbox, origName, r)
			return
		}
		dir := path.Dir(name)
		dirbase := path.Base(dir)
		switch dirbase {
		case "new", "cur", "tmp":
			mailbox := path.Dir(dir)
			ximportMaildir(mailbox, origName, r)
			return
		}

		if path.Base(name) != "dovecot-keywords" {
			problemf("unrecognized file %s (skipping)", origName)
			return
		}

		// Handle dovecot-keywords.
		mailbox := path.Dir(name)
		dovecotKeywords := map[rune]string{}
		words, err := store.ParseDovecotKeywordsFlags(r, log)
		log.Check(err, "parsing dovecot keywords for mailbox", slog.String("mailbox", mailbox))
		for i, kw := range words {
			dovecotKeywords['a'+rune(i)] = kw
		}
		mailboxKeywords[mailbox] = dovecotKeywords

		for id, chars := range mailboxMissingKeywordMessages[mailbox] {
			var flags, zeroflags store.Flags
			keywords := map[string]bool{}
			for _, c := range chars {
				kw, ok := dovecotKeywords[c]
				if !ok {
					problemf("unspecified dovecot message flag %c for message id %d (continuing)", c, id)
					continue
				}
				store.ImportKeyword(&flags, keywords, kw)
			}
			if flags == zeroflags && len(keywords) == 0 {
				continue
			}

			m := store.Message{ID: id}
			err := tx.Get(&m)
			ximportcheckf(err, "get imported message for flag update")

			mb := mailboxIDs[m.MailboxID]
			mb.Sub(m.MailboxCounts())

			oflags := m.Flags
			m.Flags = m.Flags.Set(flags, flags)
			m.Keywords = slices.Sorted(maps.Keys(keywords))

			mb.Add(m.MailboxCounts())

			mb.Keywords, _ = store.MergeKeywords(mb.Keywords, m.Keywords)

			// We train before updating, training may set m.TrainedJunk.
			if jf != nil && m.NeedsTraining() {
				openTrainMessage(&m)
			}
			err = tx.Update(&m)
			ximportcheckf(err, "updating message after flag update")
			changes = append(changes, m.ChangeFlags(oflags, *mb))
		}
		delete(mailboxMissingKeywordMessages, mailbox)
	}

	if zr != nil {
		for _, f := range zr.File {
			if canceled() {
				return
			}
			zf, err := f.Open()
			if err != nil {
				problemf("opening file %s in zip: %v", f.Name, err)
				continue
			}
			importFile(f.Name, zf)
			err = zf.Close()
			log.Check(err, "closing file from zip")
		}
	} else {
		for {
			if canceled() {
				return
			}
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			ximportcheckf(err, "reading next tar header")
			importFile(h.Name, tr)
		}
	}
	// For the last file.
	if canceled() {
		return
	}

	total := 0
	for _, count := range messages {
		total += count
	}
	log.Debug("messages imported", slog.Int("total", total))

	// Send final update for count of last-imported mailbox.
	if prevMailbox != "" {
		sendEvent("count", importCount{prevMailbox, messages[prevMailbox]})
	}

	// Match threads.
	if len(newIDs) > 0 {
		sendEvent("step", importStep{"matching messages with threads"})
		err = acc.AssignThreads(ctx, log, tx, newIDs[0], 0, io.Discard)
		ximportcheckf(err, "assigning messages to threads")
	}

	// Update mailboxes with counts and keywords.
	for _, mb := range mailboxIDs {
		err = tx.Update(mb)
		ximportcheckf(err, "updating mailbox count and keywords")

		changes = append(changes, mb.ChangeCounts())
		if len(mb.Keywords) != mailboxKeywordCounts[mb.ID] {
			changes = append(changes, mb.ChangeKeywords())
		}
	}

	err = acc.AddMessageSize(log, tx, addSize)
	ximportcheckf(err, "updating disk usage after import")

	err = tx.Commit()
	tx = nil
	ximportcheckf(err, "commit")
	newIDs = nil

	if jf != nil {
		if err := jf.Close(); err != nil {
			problemf("saving changes of training junk filter: %v (continuing)", err)
			log.Errorx("saving changes of training junk filter", err)
		}
		jf = nil
	}

	store.BroadcastChanges(acc, changes)
	acc.Unlock()
	err = acc.Close()
	log.Check(err, "closing account after import")
	acc = nil

	sendEvent("done", importDone{})
}
