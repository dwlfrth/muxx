package store

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime/debug"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxio"
)

// We process messages in database transactions in batches. Otherwise, for accounts
// with many messages, we would get slowdown with many unwritten blocks in memory.
var reparseMessageBatchSize = 1000

// ReparseMessages reparses all messages, updating the MIME structure in
// Message.ParsedBuf.
//
// Typically called during automatic account upgrade, or manually.
//
// Returns total number of messages, all of which were reparsed.
func (a *Account) ReparseMessages(ctx context.Context, log mlog.Log) (int, error) {
	// We'll have multiple goroutines that pick up messages to parse. The assumption is
	// that reads of messages from disk are the bottleneck.
	const nprog = 10

	parse := func(m Message) (buf []byte, rerr error) {
		defer func() {
			x := recover()
			if x != nil {
				rerr = fmt.Errorf("unhandled panic parsing message: %v", x)
				log.Error("reparsing message panic", slog.Any("err", x))
				debug.PrintStack()
				metrics.PanicInc(metrics.Store)
			}
		}()

		mr := a.MessageReader(m)
		defer func() {
			err := mr.Close()
			log.Check(err, "closing message after reparsing")
		}()
		p, err := message.EnsurePart(log.Logger, false, mr, m.Size)
		if err != nil {
			// note: p is still set to a usable part
			log.Debugx("reparsing message", err, slog.Int64("msgid", m.ID))
		}
		return json.Marshal(p)
	}
	prepare := func(in, out chan moxio.Work[Message, []byte]) {
		for w := range in {
			var err error
			w.Out, err = parse(w.In)
			if err != nil {
				// Not in w.Err, that would stop processing the other messages.
				log.Errorx("reparsing message, keeping existing parsed form", err, slog.Int64("msgid", w.In.ID))
			}
			out <- w
		}
	}

	total := 0
	var lastID int64 // Each db transaction starts after lastID.
	for {
		var n int
		err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
			wq := moxio.NewWorkQueue(nprog, 2*nprog, prepare, func(m Message, buf []byte) error {
				if buf == nil {
					return nil
				}
				m.ParsedBuf = buf
				if err := tx.Update(&m); err != nil {
					return fmt.Errorf("update message with id %d: %w", m.ID, err)
				}
				return nil
			})
			defer wq.Stop()

			q := bstore.QueryTx[Message](tx)
			q.FilterEqual("Expunged", false)
			q.FilterGreater("ID", lastID)
			q.Limit(reparseMessageBatchSize)
			q.SortAsc("ID")
			err := q.ForEach(func(m Message) error {
				lastID = m.ID
				n++
				return wq.Add(m)
			})
			if err == nil {
				err = wq.Finish()
			}
			return err
		})
		total += n
		if err != nil {
			return total, fmt.Errorf("update messages with parsed mime structure: %w", err)
		}
		log.Debug("reparse message progress", slog.Int("total", total))
		if n < reparseMessageBatchSize {
			break
		}
	}

	return total, nil
}
