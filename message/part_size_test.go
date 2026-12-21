package message

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestHeaderTooLarge checks that a header section larger than MaxHeaderSize is
// refused, for the message and for a part, and that one just below is parsed.
func TestHeaderTooLarge(t *testing.T) {
	// Folded lines, each within the line length limit.
	header := func(size int) string {
		var sb strings.Builder
		sb.WriteString("Subject: x")
		for sb.Len() < size {
			sb.WriteString("\r\n " + strings.Repeat("a", 998))
		}
		return sb.String()[:size] + "\r\n"
	}

	if _, err := Parse(pkglog.Logger, false, strings.NewReader(header(MaxHeaderSize-100)+"\r\nbody\r\n")); err != nil {
		t.Fatalf("header below limit: %v", err)
	}
	if _, err := Parse(pkglog.Logger, false, strings.NewReader(header(MaxHeaderSize+100)+"\r\nbody\r\n")); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("header above limit: got %v, want ErrHeaderTooLarge", err)
	}

	msg := "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" + header(MaxHeaderSize+100) + "\r\nbody\r\n--b--\r\n"
	if err := parseWalk(msg); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("part header above limit: got %v, want ErrHeaderTooLarge", err)
	}
	// Delivery stores such a message as a single part.
	p, err := EnsurePart(pkglog.Logger, false, strings.NewReader(msg), int64(len(msg)))
	if err == nil || p.MediaType != "APPLICATION" || len(p.Parts) != 0 {
		t.Fatalf("EnsurePart: got err %v, type %s, %d parts; want fallback", err, p.MediaType, len(p.Parts))
	}
}

// TestTooManyParts checks the limit on the number of parts of a message, over
// multiparts and embedded messages together.
func TestTooManyParts(t *testing.T) {
	multipart := func(n int) string {
		var sb strings.Builder
		sb.WriteString("Content-Type: multipart/mixed; boundary=b\r\n\r\n")
		for range n {
			sb.WriteString("--b\r\n\r\nx\r\n")
		}
		sb.WriteString("--b--\r\n")
		return sb.String()
	}

	if err := parseWalk(multipart(maxParts)); err != nil {
		t.Fatalf("%d parts: %v", maxParts, err)
	}
	if err := parseWalk(multipart(maxParts + 1)); !errors.Is(err, ErrTooManyParts) {
		t.Fatalf("%d parts: got %v, want ErrTooManyParts", maxParts+1, err)
	}

	// Two embedded messages of half the parts each: each counts toward the message's limit.
	half := multipart(maxParts / 2)
	msg := "Content-Type: multipart/mixed; boundary=outer\r\n\r\n" +
		"--outer\r\nContent-Type: message/rfc822\r\n\r\n" + half +
		"--outer\r\nContent-Type: message/rfc822\r\n\r\n" + half +
		"--outer--\r\n"
	if err := parseWalk(msg); !errors.Is(err, ErrTooManyParts) {
		t.Fatalf("parts in embedded messages: got %v, want ErrTooManyParts", err)
	}
}

// TestEncodedMessageTooLarge checks that an embedded message with a base64
// encoding is decoded into memory only up to maxDecodedMessage.
func TestEncodedMessageTooLarge(t *testing.T) {
	inner := func(size int) string {
		return "Subject: inner\r\n\r\n" + strings.Repeat(strings.Repeat("a", 76)+"\r\n", size/78+1)
	}
	if err := parseWalk(b64Embed(inner(1024))); err != nil {
		t.Fatalf("small encoded message: %v", err)
	}
	if err := parseWalk(b64Embed(inner(maxDecodedMessage + 1))); !errors.Is(err, ErrEncodedMessageTooLarge) {
		t.Fatalf("large encoded message: got %v, want ErrEncodedMessageTooLarge", err)
	}
}

// TestThreadSubjectLong checks that a long subject is normalized in linear time:
// it was built a character at a time, so a header of 2 MB took two minutes.
func TestThreadSubjectLong(t *testing.T) {
	s := strings.Repeat("a", MaxHeaderSize)
	t0 := time.Now()
	ThreadSubject(s, false)
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("ThreadSubject of %d bytes took %s", len(s), d)
	}
	if r, _ := ThreadSubject("Re:  a \t\r\n b", false); r != "a b" {
		t.Fatalf("whitespace not collapsed: got %q, want %q", r, "a b")
	}
}

// TestLongValuesLinear checks that long text in html previews is handled in
// linear time: it was built a character at a time, quadratic in its length.
func TestLongValuesLinear(t *testing.T) {
	if raceEnabled {
		t.Skip("html parsing of 1 MB takes seconds under the race detector")
	}
	html := "<p>" + strings.Repeat("a\t", 512*1024) + "</p>"
	t0 := time.Now()
	_, err := previewHTML(strings.NewReader(html))
	if d := time.Since(t0); d > time.Second || err != nil {
		t.Errorf("previewHTML of text of %d bytes took %s, err %v", len(html), d, err)
	}
}

// TestAuthResultsControlChars checks that values in an Authentication-Results
// header lose control characters: a reason quoting a sender's DKIM-Signature
// could have a CR, which breaks the header.
func TestAuthResultsControlChars(t *testing.T) {
	h := AuthResults{
		Hostname: "mox.example",
		Methods:  []AuthMethod{{Method: "dkim", Result: "permerror", Reason: "invalid character \r\n\x00\x7f (leftover)"}},
	}.Header()
	if strings.Count(h, "\r") != strings.Count(h, "\r\n") || strings.ContainsAny(h, "\x00\x7f") {
		t.Fatalf("control characters in header: %q", h)
	}
	if !strings.Contains(h, `reason="invalid character  (leftover)"`) {
		t.Fatalf("reason not kept: %q", h)
	}
}
