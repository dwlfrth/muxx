package message

import (
	"bytes"
	"fmt"
	"net/mail"
	"net/textproto"
	"slices"
)

// ParseHeaderFields parses only the header fields in "fields" from the complete
// header buffer "header". It uses "scratch" as temporary space, which can be
// reused across calls, potentially saving lots of unneeded allocations when only a
// few headers are needed and/or many messages are parsed.
func ParseHeaderFields(header []byte, scratch []byte, fields [][]byte) (textproto.MIMEHeader, error) {
	// todo: should not use mail.ReadMessage, it allocates a bufio.Reader. should implement header parsing ourselves.

	// Gather the raw lines for the fields, with continuations, without the other
	// headers. Put them in a byte slice and only parse those headers. For now, use
	// mail.ReadMessage without letting it do allocations for all headers.
	scratch = scratch[:0]
	var keep bool // Whether the current field, with its continuation lines, is kept.
	for len(header) > 0 {
		line := header
		if i := bytes.IndexByte(header, '\n'); i >= 0 {
			line = header[:i+1]
		}
		header = header[len(line):]
		if line[0] != ' ' && line[0] != '\t' {
			k, _, ok := bytes.Cut(line, []byte(":"))
			keep = ok && slices.ContainsFunc(fields, func(f []byte) bool { return bytes.EqualFold(k, f) })
		}
		if keep {
			scratch = append(scratch, line...)
		}
	}

	if len(scratch) == 0 {
		return nil, nil
	}

	if scratch[len(scratch)-1] != '\n' {
		// Message that ends in its header, without newline.
		scratch = append(scratch, "\r\n"...)
	}
	scratch = append(scratch, "\r\n"...)

	msg, err := mail.ReadMessage(bytes.NewReader(scratch))
	if err != nil {
		return nil, fmt.Errorf("reading message header")
	}
	return textproto.MIMEHeader(msg.Header), nil
}
