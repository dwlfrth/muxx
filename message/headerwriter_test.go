package message

import (
	"strings"
	"testing"
)

// TestHeaderWriterWrap checks folding: AddWrap did not count its last piece, so
// the next text made the line too long, and it panicked on a line already past the
// limit.
func TestHeaderWriterWrap(t *testing.T) {
	w := &HeaderWriter{}
	w.Add("", "bh=")
	w.AddWrap([]byte(strings.Repeat("y", 60)), false)
	w.Add(" ", "t=12345678901234567890")
	if s, exp := w.String(), "bh="+strings.Repeat("y", 60)+"\r\n\tt=12345678901234567890\r\n"; s != exp {
		t.Fatalf("got %q, expected %q", s, exp)
	}

	w = &HeaderWriter{}
	w.Add("", strings.Repeat("x", 90))
	w.AddWrap([]byte(strings.Repeat("y", 100)), false)
	if s, exp := w.String(), strings.Repeat("x", 90)+"\r\n\t"+strings.Repeat("y", 75)+"\r\n\t"+strings.Repeat("y", 25)+"\r\n"; s != exp {
		t.Fatalf("got %q, expected %q", s, exp)
	}

	w = &HeaderWriter{}
	w.Add("", "Subject:")
	w.AddWrap([]byte(strings.Repeat(" word", 30)), true)
	for _, line := range strings.Split(w.String(), "\r\n") {
		if len(line) > 78 {
			t.Fatalf("line of %d bytes", len(line))
		}
	}
}
