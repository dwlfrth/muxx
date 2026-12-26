package moxio

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestCharLimitReader(t *testing.T) {
	read := func(s string, limit int) (string, error) {
		// One byte at a time, the limit is for all reads together.
		buf, err := io.ReadAll(&CharLimitReader{R: iotest.OneByteReader(strings.NewReader(s)), Chars: "<=", Limit: limit})
		return string(buf), err
	}
	if s, err := read("<a b=c>", 2); s != "<a b=c>" || err != nil {
		t.Fatalf("at the limit: got %q, %v", s, err)
	}
	if _, err := read("<a b=c><", 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("over the limit: got err %v, expected ErrLimit", err)
	}
}
