package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/moxvar"
	"github.com/dwlfrth/muxx/store"
)

// xeachaccount calls fn for the account named accountOpt, or for all accounts if
// empty, writing what is being done to xw.
func xeachaccount(xctl *ctl, xw io.Writer, accountOpt, doing string, fn func(acc *store.Account)) {
	do := func(name string) {
		acc, err := store.OpenAccount(xctl.log, name, false)
		xctl.xcheck(err, "open account")
		defer func() {
			err := acc.Close()
			xctl.log.Check(err, "closing account")
		}()
		fn(acc)
	}

	if accountOpt != "" {
		do(accountOpt)
		return
	}
	for i, name := range mox.Conf.Accounts() {
		if i > 0 {
			fmt.Fprintln(xw)
		}
		fmt.Fprintf(xw, "%s %s...\n", doing, name)
		do(name)
	}
}

// xretrainctl handles "retrain": it makes a new junk filter for one or all accounts, from the
// messages marked as junk or not junk.
func xretrainctl(ctx context.Context, xctl *ctl) {
	log := xctl.log

	/* protocol:
	> "retrain"
	> account or empty
	< "ok" or error
	*/
	account := xctl.xread()

	xretrain := func(name string) {
		acc, err := store.OpenAccount(log, name, false)
		xctl.xcheck(err, "open account")
		defer func() {
			if acc != nil {
				err := acc.Close()
				log.Check(err, "closing account after retraining")
			}
		}()

		// todo: can we retrain an account without holding a write lock? perhaps by writing a junkfilter to a new location, and staying informed of message changes while we go through all messages in the account?

		acc.WithWLock(func() {
			conf, _ := acc.Conf()
			if conf.JunkFilter == nil {
				xctl.xcheck(store.ErrNoJunkFilter, "looking for junk filter")
			}

			// Remove existing junk filter files.
			basePath := mox.DataDirPath("accounts")
			dbPath := filepath.Join(basePath, acc.Name, "junkfilter.db")
			bloomPath := filepath.Join(basePath, acc.Name, "junkfilter.bloom")
			err := os.Remove(dbPath)
			log.Check(err, "removing old junkfilter database file", slog.String("path", dbPath))
			err = os.Remove(bloomPath)
			log.Check(err, "removing old junkfilter bloom filter file", slog.String("path", bloomPath))

			// Open junk filter, this creates new files.
			jf, _, err := acc.OpenJunkFilter(ctx, log)
			xctl.xcheck(err, "open new junk filter")
			defer func() {
				if jf == nil {
					return
				}
				err := jf.CloseDiscard()
				log.Check(err, "closing junk filter during cleanup")
			}()

			// Read through messages with either junk or nonjunk flag set, and train them.
			var total, trained int
			err = acc.DB.Write(ctx, func(tx *bstore.Tx) error {
				q := bstore.QueryTx[store.Message](tx)
				q.FilterEqual("Expunged", false)
				return q.ForEach(func(m store.Message) error {
					total++
					if m.Junk == m.Notjunk {
						return nil
					}
					ok, err := acc.TrainMessage(ctx, log, jf, m.Notjunk, m)
					if ok {
						trained++
					}
					if m.TrainedJunk == nil || *m.TrainedJunk != m.Junk {
						m.TrainedJunk = &m.Junk
						if err := tx.Update(&m); err != nil {
							return fmt.Errorf("marking message as trained: %v", err)
						}
					}
					return err
				})
			})
			xctl.xcheck(err, "training messages")
			log.Info("retrained messages", slog.Int("total", total), slog.Int("trained", trained))

			// Close junk filter, marking success.
			err = jf.Close()
			jf = nil
			xctl.xcheck(err, "closing junk filter")
		})
	}

	if account == "" {
		for _, name := range mox.Conf.Accounts() {
			if conf, _ := mox.Conf.Account(name); conf.JunkFilter != nil {
				xretrain(name)
			}
		}
	} else {
		xretrain(account)
	}
	xctl.xwriteok()
}

// xrecalculatectl handles "recalculatemailboxcounts" for an account.
func xrecalculatectl(ctx context.Context, xctl *ctl) {
	log := xctl.log

	/* protocol:
	> "recalculatemailboxcounts"
	> account
	< "ok" or error
	< stream
	*/
	account := xctl.xread()
	acc, err := store.OpenAccount(log, account, false)
	xctl.xcheck(err, "open account")
	defer func() {
		if acc != nil {
			err := acc.Close()
			log.Check(err, "closing account after recalculating mailbox counts")
		}
	}()
	xctl.xwriteok()

	xw := xctl.writer()

	acc.WithWLock(func() {
		var changes []store.Change
		err = acc.DB.Write(ctx, func(tx *bstore.Tx) error {
			var totalSize int64
			err := bstore.QueryTx[store.Mailbox](tx).FilterEqual("Expunged", false).ForEach(func(mb store.Mailbox) error {
				mc, err := mb.CalculateCounts(tx)
				if err != nil {
					return fmt.Errorf("calculating counts for mailbox %q: %w", mb.Name, err)
				}
				totalSize += mc.Size

				if mc != mb.MailboxCounts {
					fmt.Fprintf(xw, "for %s setting new counts %s (was %s)\n", mb.Name, mc, mb.MailboxCounts)
					mb.HaveCounts = true
					mb.MailboxCounts = mc
					if err := tx.Update(&mb); err != nil {
						return fmt.Errorf("storing new counts for %q: %v", mb.Name, err)
					}
					changes = append(changes, mb.ChangeCounts())
				}
				return nil
			})
			if err != nil {
				return err
			}

			du := store.DiskUsage{ID: 1}
			if err := tx.Get(&du); err != nil {
				return fmt.Errorf("get disk usage: %v", err)
			}
			if du.MessageSize != totalSize {
				fmt.Fprintf(xw, "setting new total message size %d (was %d)\n", totalSize, du.MessageSize)
				du.MessageSize = totalSize
				if err := tx.Update(&du); err != nil {
					return fmt.Errorf("update disk usage: %v", err)
				}
			}
			return nil
		})
		xctl.xcheck(err, "write transaction for mailbox counts")

		store.BroadcastChanges(acc, changes)
	})
	xw.xclose()
}

// xfixmsgsizectl handles "fixmsgsize": it corrects message sizes that don't match the message
// file, for one or all accounts.
func xfixmsgsizectl(ctx context.Context, xctl *ctl) {
	log := xctl.log

	/* protocol:
	> "fixmsgsize"
	> account or empty
	< "ok" or error
	< stream
	*/

	accountOpt := xctl.xread()
	xctl.xwriteok()
	xw := xctl.writer()

	var foundProblem bool
	const batchSize = 10000

	xfixmsgsize := func(acc *store.Account) {
		total := 0
		var lastID int64
		for {
			var n int

			acc.WithRLock(func() {
				mailboxCounts := map[int64]store.Mailbox{} // For broadcasting.

				// Don't process all message in one transaction, we could block the account for too long.
				err := acc.DB.Write(ctx, func(tx *bstore.Tx) error {
					q := bstore.QueryTx[store.Message](tx)
					q.FilterEqual("Expunged", false)
					q.FilterGreater("ID", lastID)
					q.Limit(batchSize)
					q.SortAsc("ID")
					return q.ForEach(func(m store.Message) error {
						lastID = m.ID
						n++

						p := acc.MessagePath(m.ID)
						st, err := os.Stat(p)
						if err != nil {
							mb := store.Mailbox{ID: m.MailboxID}
							if xerr := tx.Get(&mb); xerr != nil {
								fmt.Fprintf(xw, "get mailbox id %d for message with file error: %v\n", mb.ID, xerr)
							}
							fmt.Fprintf(xw, "checking file %s for message %d in mailbox %q (id %d): %v (continuing)\n", p, m.ID, mb.Name, mb.ID, err)
							return nil
						}
						filesize := st.Size()
						correctSize := int64(len(m.MsgPrefix)) + filesize
						if m.Size == correctSize {
							return nil
						}

						foundProblem = true

						mb := store.Mailbox{ID: m.MailboxID}
						if err := tx.Get(&mb); err != nil {
							fmt.Fprintf(xw, "get mailbox id %d for message with file size mismatch: %v\n", mb.ID, err)
							return nil
						}
						if mb.Expunged {
							fmt.Fprintf(xw, "message %d is in expunged mailbox %q (id %d) (continuing)\n", m.ID, mb.Name, mb.ID)
						}
						fmt.Fprintf(xw, "fixing message %d in mailbox %q (id %d) with incorrect size %d, should be %d (len msg prefix %d + on-disk file %s size %d)\n", m.ID, mb.Name, mb.ID, m.Size, correctSize, len(m.MsgPrefix), p, filesize)

						// We assume that the original message size was accounted as stored in the mailbox
						// total size. If this isn't correct, the user can always run
						// recalculatemailboxcounts.
						mb.Size -= m.Size
						mb.Size += correctSize
						if err := tx.Update(&mb); err != nil {
							return fmt.Errorf("update mailbox counts: %v", err)
						}
						mailboxCounts[mb.ID] = mb
						if err := acc.AddMessageSize(log, tx, correctSize-m.Size); err != nil {
							return fmt.Errorf("update total message size: %v", err)
						}

						m.Size = correctSize

						mr := acc.MessageReader(m)
						part, err := message.EnsurePart(log.Logger, false, mr, m.Size)
						if err != nil {
							fmt.Fprintf(xw, "parsing message %d again: %v (continuing)\n", m.ID, err)
						}
						m.ParsedBuf, err = json.Marshal(part)
						if err != nil {
							return fmt.Errorf("marshal parsed message: %v", err)
						}
						total++
						if err := tx.Update(&m); err != nil {
							return fmt.Errorf("update message: %v", err)
						}
						return nil
					})
				})
				xctl.xcheck(err, "find and fix wrong message sizes")

				var changes []store.Change
				for _, mb := range mailboxCounts {
					changes = append(changes, mb.ChangeCounts())
				}
				store.BroadcastChanges(acc, changes)
			})
			if n < batchSize {
				break
			}
		}
		fmt.Fprintf(xw, "%d message size(s) fixed for account %s\n", total, acc.Name)
	}

	xeachaccount(xctl, xw, accountOpt, "Fixing message sizes in account", xfixmsgsize)
	if foundProblem {
		fmt.Fprint(xw, moxvar.Rename("\nProblems were found and fixed. You should invalidate messages stored at imap clients with the \"mox bumpuidvalidity account [mailbox]\" command.\n"))
	}

	xw.xclose()
}

// xreparsectl handles "reparse": it parses and stores the structure of all messages again, for
// one or all accounts.
func xreparsectl(ctx context.Context, xctl *ctl) {
	log := xctl.log

	/* protocol:
	> "reparse"
	> account or empty
	< "ok" or error
	< stream
	*/

	accountOpt := xctl.xread()
	xctl.xwriteok()
	xw := xctl.writer()

	xreparseAccount := func(acc *store.Account) {
		start := time.Now()
		total, err := acc.ReparseMessages(ctx, log)
		xctl.xcheck(err, "reparse messages")

		fmt.Fprintf(xw, "%d message(s) reparsed for account %s in %dms\n", total, acc.Name, time.Since(start)/time.Millisecond)
	}

	xeachaccount(xctl, xw, accountOpt, "Reparsing account", xreparseAccount)
	xw.xclose()
}

// xreassignthreadsctl handles "reassignthreads": it assigns threads again to all messages, for one or
// all accounts.
func xreassignthreadsctl(ctx context.Context, xctl *ctl) {
	log := xctl.log

	/* protocol:
	> "reassignthreads"
	> account or empty
	< "ok" or error
	< stream
	*/

	accountOpt := xctl.xread()
	xctl.xwriteok()
	xw := xctl.writer()

	xreassignThreads := func(acc *store.Account) {
		// We don't want to step on an existing upgrade process.
		err := acc.ThreadingWait(log)
		xctl.xcheck(err, "waiting for threading upgrade to finish")
		// todo: should we try to continue if the threading upgrade failed? only if there is a chance it will succeed this time...

		// todo: reassigning isn't atomic (in a single transaction), ideally it would be (bstore would need to be able to handle large updates).
		const batchSize = 50000
		total, err := acc.ResetThreading(ctx, log, batchSize, true)
		xctl.xcheck(err, "resetting threading fields")
		fmt.Fprintf(xw, "New thread base subject assigned to %d message(s), starting to reassign threads...\n", total)

		// Assign threads again. Ideally we would do this in a single transaction, but
		// bstore/boltdb cannot handle so many pending changes, so we set a high batchsize.
		err = acc.AssignThreads(ctx, log, nil, 0, 50000, xw)
		xctl.xcheck(err, "reassign threads")

		fmt.Fprint(xw, moxvar.Rename("Threads reassigned. You should invalidate messages stored at imap clients with the \"mox bumpuidvalidity account [mailbox]\" command.\n"))
	}

	xeachaccount(xctl, xw, accountOpt, "Reassigning threads for account", xreassignThreads)
	xw.xclose()
}
