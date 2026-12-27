package webmail

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	mathrand2 "math/rand/v2"
	"net/http"
	"time"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/store"
)

// eventWriteTimeout is how long writing one event can take. A client that stopped
// reading held the connection, and the database transaction of its query, open
// without limit.
const eventWriteTimeout = 5 * time.Minute

// eventWriter writes events to an SSE connection.
type eventWriter struct {
	out              writeFlusher
	rc               *http.ResponseController // For write deadlines.
	waitMin, waitMax time.Duration            // If set, events are delayed by a random duration in between.

	// Before writing an event, we check if session is still valid. If not, we send a
	// fatal error instead.
	accountName  string
	sessionToken store.SessionToken

	wrote bool // To be reset by user, set on write.
}

// write writes an event to the connection, e.g. "start" with value v, written as
// JSON. With an empty name, a comment is written, to keep the connection alive.
func (ew *eventWriter) write(name string, v any) error {
	// Not all response writers have deadlines, e.g. those of tests. Cleared after
	// writing: HTTP/2 also resets an idle stream at its write deadline.
	_ = ew.rc.SetWriteDeadline(time.Now().Add(eventWriteTimeout))
	defer func() { _ = ew.rc.SetWriteDeadline(time.Time{}) }()

	bw := bufio.NewWriter(ew.out)
	if name == "" {
		fmt.Fprint(bw, ": keepalive\n\n")
	} else {
		fmt.Fprintf(bw, "event: %s\ndata: ", name)
		if err := json.NewEncoder(bw).Encode(v); err != nil {
			return err
		}
		fmt.Fprint(bw, "\n")
	}
	// Also returns the error of an earlier write.
	if err := bw.Flush(); err != nil {
		return err
	}
	return ew.out.Flush()
}

// xsendEvent writes an event to the connection, after the delay if configured. It
// panics with an ioErr if that fails.
func (ew *eventWriter) xsendEvent(ctx context.Context, log mlog.Log, name string, v any) {
	if name != "fatalErr" && name != "serverShutdown" {
		if _, err := store.SessionUse(ctx, log, ew.accountName, ew.sessionToken, ""); err != nil {
			name, v = "fatalErr", "session no longer valid"
		}
	}

	if ew.waitMax > 0 {
		wait := ew.waitMin + time.Duration(mathrand2.IntN(1000))*(ew.waitMax-ew.waitMin)/1000
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			panic(ioErr{ctx.Err()})
		}
	}
	if err := ew.write(name, v); err != nil {
		panic(ioErr{err})
	}
	ew.wrote = true
}

// writeFlusher is a writer and flusher. We need to flush after writing an
// Event. Both to flush pending gzip data to the http response, and the http
// response to the client.
type writeFlusher interface {
	io.Writer
	Flush() error
}

// nopFlusher is a standin for writeFlusher if gzip is not used.
type nopFlusher struct {
	io.Writer
}

func (f nopFlusher) Flush() error {
	return nil
}

// httpFlusher wraps Flush for a writeFlusher with a call to an http.Flusher.
type httpFlusher struct {
	writeFlusher
	f http.Flusher
}

// Flush flushes the underlying writeFlusher, and calls Flush on the http.Flusher
// (which doesn't return an error).
func (f httpFlusher) Flush() error {
	err := f.writeFlusher.Flush()
	f.f.Flush()
	return err
}
