package moxio

import (
	"bytes"
	"io"
)

// CharLimitReader passes on reads from R, and returns ErrLimit once more than Limit
// of the bytes in Chars were read.
//
// For parsing data from others with elements that take a few bytes, and hundreds
// in memory once parsed: a limit on size does not bound the memory.
type CharLimitReader struct {
	R     io.Reader
	Chars string // Bytes that each element needs, e.g. "," between JSON values.
	Limit int
}

// Read reads bytes from the underlying reader.
func (r *CharLimitReader) Read(buf []byte) (int, error) {
	n, err := r.R.Read(buf)
	for i := range len(r.Chars) {
		r.Limit -= bytes.Count(buf[:n], []byte{r.Chars[i]})
	}
	if r.Limit < 0 {
		return 0, ErrLimit
	}
	return n, err
}
