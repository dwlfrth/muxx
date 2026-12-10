package message

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// nestEmbedded wraps body in n embedded message/rfc822 parts (identity encoding).
// The result is itself a message/rfc822 whose body is the next level, etc.
func nestEmbedded(n int, body string) string {
	s := body
	for i := 0; i < n; i++ {
		s = "Content-Type: message/rfc822\r\n\r\n" + s
	}
	return s
}

// nestMultipart wraps a text/plain leaf in n multipart/mixed levels.
func nestMultipart(n int) string {
	s := "Content-Type: text/plain\r\n\r\nhi\r\n"
	for i := 0; i < n; i++ {
		b := fmt.Sprintf("b%d", i)
		s = "Content-Type: multipart/mixed; boundary=" + b + "\r\n\r\n--" + b + "\r\n" + s + "--" + b + "--\r\n"
	}
	return s
}

// b64Embed wraps child (raw message bytes) in a base64 message/rfc822 part.
func b64Embed(child string) string {
	enc := base64.StdEncoding.EncodeToString([]byte(child))
	// Keep lines short enough for the non-strict line limit.
	var sb strings.Builder
	for len(enc) > 0 {
		n := min(76, len(enc))
		sb.WriteString(enc[:n])
		sb.WriteString("\r\n")
		enc = enc[n:]
	}
	return "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n" + sb.String()
}

func parseWalk(s string) error {
	p, err := Parse(pkglog.Logger, false, strings.NewReader(s))
	if err != nil {
		return err
	}
	return p.Walk(pkglog.Logger, nil)
}

// TestNestingLimit checks that the combined multipart+embedded nesting depth is
// bounded. The pre-fix code had no limit, so these over-limit cases returned nil
// (the regression this locks).
func TestNestingLimit(t *testing.T) {
	// Embedded message/rfc822: exactly maxNestedParts levels is accepted, one more
	// is rejected with ErrMessageTooNested.
	if err := parseWalk(nestEmbedded(maxNestedParts, "Subject: inner\r\n\r\nhi\r\n")); err != nil {
		t.Fatalf("embedded depth %d: unexpected err %v", maxNestedParts, err)
	}
	tfail(t, parseWalk(nestEmbedded(maxNestedParts+1, "Subject: inner\r\n\r\nhi\r\n")), ErrMessageTooNested)

	// Same for message/global.
	global := nestEmbedded(maxNestedParts+1, "Subject: inner\r\n\r\nhi\r\n")
	global = strings.ReplaceAll(global, "message/rfc822", "message/global")
	tfail(t, parseWalk(global), ErrMessageTooNested)

	// Multipart: maxNestedParts levels accepted, one more rejected.
	if err := parseWalk(nestMultipart(maxNestedParts)); err != nil {
		t.Fatalf("multipart depth %d: unexpected err %v", maxNestedParts, err)
	}
	tfail(t, parseWalk(nestMultipart(maxNestedParts+1)), ErrMessageTooNested)

	// EnsurePart must still return a usable octet-stream part for an over-limit
	// message (accept-with-fallback), with the error reported.
	over := nestEmbedded(maxNestedParts+1, "Subject: inner\r\n\r\nhi\r\n")
	p, err := EnsurePart(pkglog.Logger, false, strings.NewReader(over), int64(len(over)))
	tfail(t, err, ErrMessageTooNested)
	tcompare(t, p.MediaType, "APPLICATION")
	tcompare(t, p.MediaSubType, "OCTET-STREAM")
}

// mixedNest wraps a text/plain leaf in `levels` layers that alternate
// multipart/mixed and embedded message/rfc822, so the combined depth counter is
// exercised across both the ParseNextPart (multipart) and Walk-embedded paths.
func mixedNest(levels int) string {
	s := "Content-Type: text/plain\r\n\r\nhi\r\n"
	for i := 0; i < levels; i++ {
		if i%2 == 0 {
			b := fmt.Sprintf("mb%d", i)
			s = "Content-Type: multipart/mixed; boundary=" + b + "\r\n\r\n--" + b + "\r\n" + s + "--" + b + "--\r\n"
		} else {
			s = "Content-Type: message/rfc822\r\n\r\n" + s
		}
	}
	return s
}

// TestMixedNestingLimit checks that multipart and embedded message nesting count
// against one combined limit: an alternating chain hits the same boundary
// (maxNestedParts accepted, one more rejected) as a pure chain of either kind.
func TestMixedNestingLimit(t *testing.T) {
	if err := parseWalk(mixedNest(maxNestedParts)); err != nil {
		t.Fatalf("mixed depth %d: unexpected err %v", maxNestedParts, err)
	}
	tfail(t, parseWalk(mixedNest(maxNestedParts+1)), ErrMessageTooNested)
}

// TestNestedDecodeLimit checks the cap on stacked decoded (base64/qp) embedded
// messages, and that siblings do not count against each other.
func TestNestedDecodeLimit(t *testing.T) {
	leaf := "Subject: inner\r\n\r\nhi\r\n"
	m1 := b64Embed(leaf)
	m2 := b64Embed(m1)
	m3 := b64Embed(m2)

	// maxNestedDecodes stacked encoded messages is accepted.
	if err := parseWalk(m2); err != nil {
		t.Fatalf("2 nested encoded: unexpected err %v", err)
	}
	// One more along the same path is rejected.
	tfail(t, parseWalk(m3), ErrTooManyEncodedParts)

	// Siblings: a multipart with several encoded children, each at the accepted
	// depth, must all parse — the cap is per nesting path, not global.
	var sb strings.Builder
	sb.WriteString("Content-Type: multipart/mixed; boundary=sib\r\n\r\n")
	for i := 0; i < 5; i++ {
		sb.WriteString("--sib\r\n")
		sb.WriteString(m2)
	}
	sb.WriteString("--sib--\r\n")
	if err := parseWalk(sb.String()); err != nil {
		t.Fatalf("sibling encoded messages: unexpected err %v", err)
	}
}

// TestEmbeddedIdentityNoCopy checks the SectionReader path for identity-encoded
// embedded messages produces the same structure and content as before, i.e. the
// embedded message is parsed correctly without the in-memory copy.
func TestEmbeddedIdentityNoCopy(t *testing.T) {
	const inner = "Subject: inner\r\nContent-Type: text/plain\r\n\r\nhello body\r\n"
	s := "Subject: outer\r\nContent-Type: message/rfc822\r\n\r\n" + inner
	p, err := Parse(pkglog.Logger, false, strings.NewReader(s))
	tcheck(t, err, "parse")
	err = p.Walk(pkglog.Logger, nil)
	tcheck(t, err, "walk")
	if p.Message == nil {
		t.Fatal("embedded message not parsed")
	}
	tcompare(t, p.Message.MediaType, "TEXT")
	tcompare(t, p.Message.MediaSubType, "PLAIN")
	buf, err := io.ReadAll(p.Message.Reader())
	tcheck(t, err, "read embedded body")
	tcompare(t, string(buf), "hello body\r\n")

	// SetMessageReaderAt (post-load path) must also yield the same body.
	p2, err := Parse(pkglog.Logger, false, strings.NewReader(s))
	tcheck(t, err, "parse2")
	tcheck(t, p2.Walk(pkglog.Logger, nil), "walk2")
	tcheck(t, p2.SetMessageReaderAt(), "setmessagereaderat")
	buf2, err := io.ReadAll(p2.Message.Reader())
	tcheck(t, err, "read embedded body 2")
	tcompare(t, string(buf2), "hello body\r\n")
}

// TestNestingMemory locks the memory fix: a deep but legal chain of identity
// embedded messages around a large body must not retain a copy per level. The
// pre-fix code kept every level's ReadAll buffer alive across recursion, using
// ~depth*bodysize; the fix uses SectionReaders and stays bounded.
func TestNestingMemory(t *testing.T) {
	const depth = maxNestedParts - 1
	const bodySize = 4 << 20 // 4 MiB
	// Many short lines, to stay under the per-line limit.
	line := strings.Repeat("x", 62) + "\r\n"
	body := "Subject: inner\r\nContent-Type: text/plain\r\n\r\n" + strings.Repeat(line, bodySize/len(line)) + "\r\n"
	s := nestEmbedded(depth, body)

	var stop atomic.Bool
	var maxHeap atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		var ms runtime.MemStats
		for !stop.Load() {
			runtime.ReadMemStats(&ms)
			for {
				cur := maxHeap.Load()
				if ms.HeapAlloc <= cur || maxHeap.CompareAndSwap(cur, ms.HeapAlloc) {
					break
				}
			}
			time.Sleep(200 * time.Microsecond)
		}
	}()

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	err := parseWalk(s)
	stop.Store(true)
	<-done
	tcheck(t, err, "parse+walk deep identity nesting")

	peakOver := int64(maxHeap.Load()) - int64(base.HeapAlloc)
	// Pre-fix would need ~depth*bodySize (~192 MiB). Bound well below that.
	const limit = 64 << 20
	t.Logf("input=%d B, depth=%d, bodySize=%d, peak-over-baseline=%d B", len(s), depth, bodySize, peakOver)
	if peakOver > limit {
		t.Fatalf("peak heap over baseline %d B exceeds %d B; per-level copies not eliminated", peakOver, limit)
	}
}

// FuzzEnsurePart exercises the parser, including the nesting limits, with small
// seeds at and over the limits.
func FuzzEnsurePart(f *testing.F) {
	f.Add("")
	f.Add("Subject: x\r\n\r\nbody\r\n")
	f.Add(nestEmbedded(3, "Subject: i\r\n\r\nhi\r\n"))
	f.Add(nestEmbedded(maxNestedParts+1, "Subject: i\r\n\r\nhi\r\n"))
	f.Add(nestMultipart(maxNestedParts + 1))
	f.Add(b64Embed(b64Embed(b64Embed("Subject: i\r\n\r\nhi\r\n"))))
	// A truncated multipart/report (DSN) third part must stay accepted.
	f.Add("Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/plain\r\n\r\nfailed\r\n" +
		"--b\r\nContent-Type: message/delivery-status\r\n\r\nFinal-Recipient: rfc822;x@y\r\n" +
		"--b\r\nContent-Type: message/rfc822\r\n\r\nSubject: truncated\r\n" +
		"--b--\r\n")
	f.Fuzz(func(t *testing.T, s string) {
		p, _ := EnsurePart(pkglog.Logger, false, bytes.NewReader([]byte(s)), int64(len(s)))
		// A usable part must always come back; reading it must not panic.
		_, _ = io.Copy(io.Discard, p.Reader())
	})
}
