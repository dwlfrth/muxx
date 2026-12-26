// Package webops implements shared functionality between webapisrv and webmail.
package webops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/junk"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/store"
)

// ErrMessageNotFound is passed to XOps.Checkuserf for a message ID that does not
// exist.
var ErrMessageNotFound = errors.New("no such message")

// XOps are the operations, with functions to run a transaction and to handle
// errors: Checkf for server errors, Checkuserf for errors of the user, both
// panicking for non-nil errors.
type XOps struct {
	DBWrite    func(ctx context.Context, acc *store.Account, fn func(tx *bstore.Tx))
	Checkf     func(ctx context.Context, err error, format string, args ...any)
	Checkuserf func(ctx context.Context, err error, format string, args ...any)
}

func (x XOps) MailboxID(ctx context.Context, tx *bstore.Tx, mailboxID int64) store.Mailbox {
	if mailboxID == 0 {
		x.Checkuserf(ctx, errors.New("invalid zero mailbox ID"), "getting mailbox")
	}
	mb, err := store.MailboxID(tx, mailboxID)
	if err == bstore.ErrAbsent || err == store.ErrMailboxExpunged {
		x.Checkuserf(ctx, err, "getting mailbox")
	}
	x.Checkf(ctx, err, "getting mailbox")
	return mb
}

// MessageID returns a non-expunged message or panics with a sherpa error.
func (x XOps) MessageID(ctx context.Context, tx *bstore.Tx, messageID int64) store.Message {
	if messageID == 0 {
		x.Checkuserf(ctx, errors.New("invalid zero message id"), "getting message")
	}
	m := store.Message{ID: messageID}
	err := tx.Get(&m)
	if err == bstore.ErrAbsent {
		x.Checkuserf(ctx, ErrMessageNotFound, "getting message")
	} else if err == nil && m.Expunged {
		x.Checkuserf(ctx, errors.New("message was removed"), "getting message")
	}
	x.Checkf(ctx, err, "getting message")
	return m
}

// MessageDelete removes messages permanently.
func (x XOps) MessageDelete(ctx context.Context, log mlog.Log, acc *store.Account, messageIDs []int64) {
	acc.WithWLock(func() {
		var changes []store.Change

		x.DBWrite(ctx, acc, func(tx *bstore.Tx) {
			var modseq store.ModSeq
			changes = x.MessageDeleteTx(ctx, log, tx, acc, messageIDs, &modseq)
		})

		store.BroadcastChanges(acc, changes)
	})
}

// MessageDeleteTx removes messages permanently, returning the changes to broadcast
// after committing.
func (x XOps) MessageDeleteTx(ctx context.Context, log mlog.Log, tx *bstore.Tx, acc *store.Account, messageIDs []int64, modseq *store.ModSeq) []store.Change {
	if len(messageIDs) == 0 {
		return nil
	}

	changes := make([]store.Change, 0, 1+1) // 1 remove, 1 mailbox counts, optimistic that all messages are in 1 mailbox.

	var jf *junk.Filter
	defer func() {
		if jf != nil {
			err := jf.CloseDiscard()
			log.Check(err, "close junk filter")
		}
	}()

	conf, _ := acc.Conf()

	var mb store.Mailbox
	var changeRemoveUIDs store.ChangeRemoveUIDs
	xflushMailbox := func() {
		err := tx.Update(&mb)
		x.Checkf(ctx, err, "updating mailbox counts")
		slices.Sort(changeRemoveUIDs.UIDs)
		changeRemoveUIDs.UIDNext = mb.UIDNext
		changeRemoveUIDs.MessageCountIMAP = mb.MessageCountIMAP()
		changeRemoveUIDs.Unseen = uint32(mb.MailboxCounts.Unseen)
		changes = append(changes, mb.ChangeCounts(), changeRemoveUIDs)
	}

	for _, id := range messageIDs {
		m := x.MessageID(ctx, tx, id)

		if *modseq == 0 {
			var err error
			*modseq, err = acc.NextModSeq(tx)
			x.Checkf(ctx, err, "assigning next modseq")
		}

		if m.MailboxID != mb.ID {
			if mb.ID != 0 {
				xflushMailbox()
			}
			mb = x.MailboxID(ctx, tx, m.MailboxID)
			mb.ModSeq = *modseq
			changeRemoveUIDs = store.ChangeRemoveUIDs{MailboxID: mb.ID, ModSeq: *modseq}
		}

		if m.Junk != m.Notjunk && jf == nil && conf.JunkFilter != nil {
			var err error
			jf, _, err = acc.OpenJunkFilter(ctx, log)
			x.Checkf(ctx, err, "open junk filter")
		}

		opts := store.RemoveOpts{JunkFilter: jf}
		_, _, err := acc.MessageRemove(log, tx, *modseq, &mb, opts, m)
		x.Checkf(ctx, err, "expunge message")

		changeRemoveUIDs.UIDs = append(changeRemoveUIDs.UIDs, m.UID)
		changeRemoveUIDs.MsgIDs = append(changeRemoveUIDs.MsgIDs, m.ID)
	}

	xflushMailbox()

	if jf != nil {
		err := jf.Close()
		jf = nil
		x.Checkf(ctx, err, "close junk filter")
	}

	return changes
}

// MessageFlagsAdd sets flags and keywords on messages.
func (x XOps) MessageFlagsAdd(ctx context.Context, log mlog.Log, acc *store.Account, messageIDs []int64, flaglist []string) {
	x.messageFlags(ctx, log, acc, messageIDs, flaglist, true)
}

// MessageFlagsClear removes flags and keywords from messages.
func (x XOps) MessageFlagsClear(ctx context.Context, log mlog.Log, acc *store.Account, messageIDs []int64, flaglist []string) {
	x.messageFlags(ctx, log, acc, messageIDs, flaglist, false)
}

// messageFlags sets or clears flags and keywords. Keywords are added to the
// messages' mailboxes too, but not removed: other messages can have them.
func (x XOps) messageFlags(ctx context.Context, log mlog.Log, acc *store.Account, messageIDs []int64, flaglist []string, add bool) {
	flags, keywords, err := store.ParseFlagsKeywords(flaglist)
	x.Checkuserf(ctx, err, "parsing flags")
	var values store.Flags
	changeKeywords := store.RemoveKeywords
	if add {
		values = flags
		changeKeywords = store.MergeKeywords
	}

	acc.WithRLock(func() {
		var changes []store.Change
		var rspamdLearns []store.RspamdLearn

		x.DBWrite(ctx, acc, func(tx *bstore.Tx) {
			var modseq store.ModSeq
			var retrain []store.Message
			var mb, origmb store.Mailbox

			xflushMailbox := func() {
				if mb.ID == 0 {
					return
				}
				mb.ModSeq = modseq
				err := tx.Update(&mb)
				x.Checkf(ctx, err, "updating mailbox")
				if mb.MailboxCounts != origmb.MailboxCounts {
					changes = append(changes, mb.ChangeCounts())
				}
				if mb.KeywordsChanged(origmb) {
					changes = append(changes, mb.ChangeKeywords())
				}
			}

			for _, mid := range messageIDs {
				m := x.MessageID(ctx, tx, mid)

				if modseq == 0 {
					modseq, err = acc.NextModSeq(tx)
					x.Checkf(ctx, err, "assigning next modseq")
				}

				if mb.ID != m.MailboxID {
					xflushMailbox()
					mb = x.MailboxID(ctx, tx, m.MailboxID)
					origmb = mb
				}
				if add {
					mb.Keywords, _ = store.MergeKeywords(mb.Keywords, keywords)
				}

				mb.Sub(m.MailboxCounts())
				oflags := m.Flags
				m.Flags = m.Flags.Set(flags, values)
				var kwChanged bool
				m.Keywords, kwChanged = changeKeywords(m.Keywords, keywords)
				mb.Add(m.MailboxCounts())

				if m.Flags == oflags && !kwChanged {
					continue
				}

				m.ModSeq = modseq
				err = tx.Update(&m)
				x.Checkf(ctx, err, "updating message")

				changes = append(changes, m.ChangeFlags(oflags, mb))
				retrain = append(retrain, m)
				if l, ok := store.RspamdLearnFlags(m, oflags, m.Flags); ok {
					rspamdLearns = append(rspamdLearns, l)
				}
			}
			xflushMailbox()

			err = acc.RetrainMessages(ctx, log, tx, retrain)
			x.Checkf(ctx, err, "retraining messages")
		})
		acc.RspamdQueue(log, rspamdLearns)

		store.BroadcastChanges(acc, changes)
	})
}

// MailboxesMarkRead updates all messages in the referenced mailboxes as seen when
// they aren't yet. The mailboxes are updated with their unread messages counts,
// and the changes are propagated.
func (x XOps) MailboxesMarkRead(ctx context.Context, log mlog.Log, acc *store.Account, mailboxIDs []int64) {
	acc.WithRLock(func() {
		var changes []store.Change

		x.DBWrite(ctx, acc, func(tx *bstore.Tx) {
			var modseq store.ModSeq

			// Note: we don't need to retrain, changing the "seen" flag is not relevant.

			for _, mbID := range mailboxIDs {
				mb := x.MailboxID(ctx, tx, mbID)

				// Find messages to update.
				q := bstore.QueryTx[store.Message](tx)
				q.FilterNonzero(store.Message{MailboxID: mb.ID})
				q.FilterEqual("Seen", false)
				q.FilterEqual("Expunged", false)
				q.SortAsc("UID")
				var have bool
				err := q.ForEach(func(m store.Message) error {
					have = true // We need to update mailbox.

					oflags := m.Flags
					mb.Sub(m.MailboxCounts())
					m.Seen = true
					mb.Add(m.MailboxCounts())

					if modseq == 0 {
						var err error
						modseq, err = acc.NextModSeq(tx)
						x.Checkf(ctx, err, "assigning next modseq")
					}
					m.ModSeq = modseq
					err := tx.Update(&m)
					x.Checkf(ctx, err, "updating message")

					changes = append(changes, m.ChangeFlags(oflags, mb))
					return nil
				})
				x.Checkf(ctx, err, "listing messages to mark as read")

				if have {
					mb.ModSeq = modseq
					err := tx.Update(&mb)
					x.Checkf(ctx, err, "updating mailbox")
					changes = append(changes, mb.ChangeCounts())
				}
			}
		})

		store.BroadcastChanges(acc, changes)
	})
}

// MessageMove moves messages to the mailbox represented by mailboxName, or to mailboxID if mailboxName is empty.
//
// If markSeen is true, the messages are marked as seen.
func (x XOps) MessageMove(ctx context.Context, log mlog.Log, acc *store.Account, messageIDs []int64, mailboxName string, mailboxID int64, markSeen bool) {
	acc.WithWLock(func() {
		var changes []store.Change
		var rspamdLearns []store.RspamdLearn

		var newIDs []int64
		defer func() {
			for _, id := range newIDs {
				p := acc.MessagePath(id)
				err := os.Remove(p)
				log.Check(err, "removing delivered message after failure", slog.String("path", p))
			}
		}()

		x.DBWrite(ctx, acc, func(tx *bstore.Tx) {
			if mailboxName != "" {
				mb, err := acc.MailboxFind(tx, mailboxName)
				x.Checkf(ctx, err, "looking up mailbox name")
				if mb == nil {
					x.Checkuserf(ctx, errors.New("not found"), "looking up mailbox name")
				} else {
					mailboxID = mb.ID
				}
			}

			mbDst := x.MailboxID(ctx, tx, mailboxID)

			if len(messageIDs) == 0 {
				return
			}

			var modseq store.ModSeq
			newIDs, changes, rspamdLearns = x.MessageMoveTx(ctx, log, acc, tx, messageIDs, mbDst, &modseq, markSeen)
		})
		newIDs = nil
		acc.RspamdQueue(log, rspamdLearns)

		store.BroadcastChanges(acc, changes)
	})
}

// MessageMoveTx moves messages to a new mailbox, which must be different than their
// current mailbox, see [store.Account.MessageMove].
//
// If markSeen is true, the messages are marked as seen. The caller queues the
// returned rspamd training after committing, and removes the files of the returned
// new message IDs if the transaction fails.
func (x XOps) MessageMoveTx(ctx context.Context, log mlog.Log, acc *store.Account, tx *bstore.Tx, messageIDs []int64, mbDst store.Mailbox, modseq *store.ModSeq, markSeen bool) ([]int64, []store.Change, []store.RspamdLearn) {
	var err error
	if *modseq == 0 {
		*modseq, err = acc.NextModSeq(tx)
		x.Checkf(ctx, err, "assigning next modseq")
	}

	l := make([]store.Message, len(messageIDs))
	for i, id := range messageIDs {
		l[i] = x.MessageID(ctx, tx, id)
		if l[i].MailboxID == mbDst.ID {
			// Client should filter out messages that are already in mailbox.
			x.Checkuserf(ctx, fmt.Errorf("message %d already in destination mailbox", l[i].ID), "moving message")
		}
	}

	newIDs, changes, rspamdLearns, err := acc.MessageMove(ctx, log, tx, *modseq, &mbDst, markSeen, l)
	x.Checkf(ctx, err, "moving messages")
	return newIDs, changes, rspamdLearns
}

func isText(p message.Part) bool {
	return p.MediaType == "" && p.MediaSubType == "" || p.MediaType == "TEXT" && p.MediaSubType == "PLAIN"
}

func isHTML(p message.Part) bool {
	return p.MediaType == "" && p.MediaSubType == "" || p.MediaType == "TEXT" && p.MediaSubType == "HTML"
}

func isAlternative(p message.Part) bool {
	return p.MediaType == "MULTIPART" && p.MediaSubType == "ALTERNATIVE"
}

func readPart(p message.Part, maxSize int64) (string, error) {
	buf, err := io.ReadAll(io.LimitReader(p.ReaderUTF8OrBinary(), maxSize))
	if err != nil {
		return "", fmt.Errorf("reading part contents: %v", err)
	}
	return string(buf), nil
}

// ReadableParts returns the contents of the first text and/or html parts,
// descending into multiparts, truncated to maxSize bytes if longer.
func ReadableParts(p message.Part, maxSize int64) (text string, html string, found bool, rerr error) {
	// todo: may want to merge this logic with webmail's message parsing.

	// For non-multipart messages, top-level part.
	if isText(p) {
		data, err := readPart(p, maxSize)
		return data, "", true, err
	} else if isHTML(p) {
		data, err := readPart(p, maxSize)
		return "", data, true, err
	}

	// Look in sub-parts. Stop when we have a readable part, don't continue with other
	// subparts unless we have a multipart/alternative.
	// todo: we may have to look at disposition "inline".
	var haveText, haveHTML bool
	var err error
	for _, pp := range p.Parts {
		if isText(pp) {
			haveText = true
			text, err = readPart(pp, maxSize)
			if !isAlternative(p) {
				break
			}
		} else if isHTML(pp) {
			haveHTML = true
			html, err = readPart(pp, maxSize)
			if !isAlternative(p) {
				break
			}
		}
	}
	if haveText || haveHTML {
		return text, html, true, err
	}

	// Descend into the subparts.
	for _, pp := range p.Parts {
		text, html, found, err = ReadableParts(pp, maxSize)
		if found {
			return text, html, found, err
		}
	}
	return "", "", false, err
}
