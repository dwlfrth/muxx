package imapserver

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"net/url"
	"strings"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/store"
)

type token interface {
	pack(c *conn) string
	xwriteTo(c *conn, xw io.Writer) // Writes to xw panic on error.
}

type bare string

func (t bare) pack(c *conn) string {
	return string(t)
}

func (t bare) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

type niltoken struct{}

var nilt niltoken

func (t niltoken) pack(c *conn) string {
	return "NIL"
}

func (t niltoken) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

func nilOrString(s *string) token {
	if s == nil {
		return nilt
	}
	return string0(*s)
}

type string0 string

// ../rfc/9051:7081
// ../rfc/9051:6856 ../rfc/6855:153
func (t string0) pack(c *conn) string {
	var r strings.Builder
	r.WriteString(`"`)
	for _, ch := range t {
		if ch == '\x00' || ch == '\r' || ch == '\n' || ch > 0x7f && !c.utf8strings() {
			return syncliteral(t).pack(c)
		}
		if ch == '\\' || ch == '"' {
			r.WriteString(`\`)
		}
		r.WriteString(string(ch))
	}
	r.WriteString(`"`)
	return r.String()
}

func (t string0) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

type dquote string

func (t dquote) pack(c *conn) string {
	var r strings.Builder
	r.WriteString(`"`)
	for _, c := range t {
		if c == '\\' || c == '"' {
			r.WriteString(`\`)
		}
		r.WriteString(string(c))
	}
	r.WriteString(`"`)
	return r.String()
}

func (t dquote) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

type syncliteral string

func (t syncliteral) pack(c *conn) string {
	return fmt.Sprintf("{%d}\r\n", len(t)) + string(t)
}

func (t syncliteral) xwriteTo(c *conn, xw io.Writer) {
	fmt.Fprintf(xw, "{%d}\r\n", len(t))
	xw.Write([]byte(t))
}

// data from reader with known size.
type readerSizeSyncliteral struct {
	r    io.Reader
	size int64
	lit8 bool
}

func (t readerSizeSyncliteral) pack(c *conn) string {
	buf, err := io.ReadAll(t.r)
	if err != nil {
		panic(err)
	}
	var lit string
	if t.lit8 {
		lit = "~"
	}
	return fmt.Sprintf("%s{%d}\r\n", lit, t.size) + string(buf)
}

func (t readerSizeSyncliteral) xwriteTo(c *conn, xw io.Writer) {
	var lit string
	if t.lit8 {
		lit = "~"
	}
	fmt.Fprintf(xw, "%s{%d}\r\n", lit, t.size)
	defer c.xtracewrite(mlog.LevelTracedata)()
	if _, err := io.Copy(xw, io.LimitReader(t.r, t.size)); err != nil {
		panic(err)
	}
}

// header text, e.g. a subject. Without UTF-8 enabled, clients expect non-ASCII text
// as in the message, as encoded-words. ../rfc/3501:905 ../rfc/2047
type headerText string

func (t headerText) pack(c *conn) string {
	if !c.utf8strings() {
		return string0(mime.QEncoding.Encode("utf-8", string(t))).pack(c)
	}
	return string0(t).pack(c)
}

func (t headerText) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

// name and value of a MIME parameter. Without UTF-8 enabled, a value with
// non-ASCII text is encoded as in a message. ../rfc/3501:905 ../rfc/2231:353
type mimeParam struct {
	name, value string
}

func (t mimeParam) pack(c *conn) string {
	isASCII := !strings.ContainsFunc(t.value, func(r rune) bool { return r > 0x7f })
	if !isASCII && !c.utf8strings() {
		t.name += "*"
		t.value = "utf-8''" + strings.ReplaceAll(url.QueryEscape(t.value), "+", "%20")
	}
	return string0(t.name).pack(c) + " " + string0(t.value).pack(c)
}

func (t mimeParam) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

// data from reader without known size.
type readerSyncliteral struct {
	r      io.Reader
	binary bool // Data with a NUL byte is sent as literal8. ../rfc/9051:5900 ../rfc/3516:153
}

// nulDetector is set when a NUL byte is written to it.
type nulDetector bool

func (d *nulDetector) Write(buf []byte) (int, error) {
	if bytes.IndexByte(buf, 0) >= 0 {
		*d = true
	}
	return len(buf), nil
}

func (t readerSyncliteral) pack(c *conn) string {
	buf, err := io.ReadAll(t.r)
	if err != nil {
		panic(err)
	}
	return readerSizeSyncliteral{bytes.NewReader(buf), int64(len(buf)), t.binary && bytes.IndexByte(buf, 0) >= 0}.pack(c)
}

func (t readerSyncliteral) xwriteTo(c *conn, xw io.Writer) {
	// We need the size before the data. A large part, up to the whole message, goes
	// through a file, a few connections fetching them could use all memory.
	var buf bytes.Buffer
	var nul nulDetector
	tr := io.TeeReader(t.r, &nul)
	size, err := io.Copy(&buf, io.LimitReader(tr, readerSyncliteralMemory))
	xcheckf(err, "reading data")
	r := io.Reader(&buf)
	if size == readerSyncliteralMemory {
		f, err := store.CreateMessageTemp(c.log, "imap-fetch")
		xcheckf(err, "creating temp file")
		defer store.CloseRemoveTempFile(c.log, f, "temporary file for fetch")
		n, err := io.Copy(f, tr)
		xcheckf(err, "writing data to temp file")
		_, err = f.Seek(0, io.SeekStart)
		xcheckf(err, "seek temp file")
		size += n
		r = io.MultiReader(&buf, f)
	}
	readerSizeSyncliteral{r, size, t.binary && bool(nul)}.xwriteTo(c, xw)
}

// How much data of unknown size is kept in memory. Changed during tests.
var readerSyncliteralMemory int64 = 1024 * 1024

// list with tokens space-separated
type listspace []token

func (t listspace) pack(c *conn) string {
	var s strings.Builder
	s.WriteString("(")
	for i, e := range t {
		if i > 0 {
			s.WriteString(" ")
		}
		s.WriteString(e.pack(c))
	}
	s.WriteString(")")
	return s.String()
}

func (t listspace) xwriteTo(c *conn, xw io.Writer) {
	fmt.Fprint(xw, "(")
	for i, e := range t {
		if i > 0 {
			fmt.Fprint(xw, " ")
		}
		e.xwriteTo(c, xw)
	}
	fmt.Fprint(xw, ")")
}

// concatenate tokens space-separated
type concatspace []token

func (t concatspace) pack(c *conn) string {
	var s strings.Builder
	for i, e := range t {
		if i > 0 {
			s.WriteString(" ")
		}
		s.WriteString(e.pack(c))
	}
	return s.String()
}

func (t concatspace) xwriteTo(c *conn, xw io.Writer) {
	for i, e := range t {
		if i > 0 {
			fmt.Fprint(xw, " ")
		}
		e.xwriteTo(c, xw)
	}
}

// Concatenated tokens, no spaces or list syntax.
type concat []token

func (t concat) pack(c *conn) string {
	var s strings.Builder
	for _, e := range t {
		s.WriteString(e.pack(c))
	}
	return s.String()
}

func (t concat) xwriteTo(c *conn, xw io.Writer) {
	for _, e := range t {
		e.xwriteTo(c, xw)
	}
}

type astring string

func (t astring) pack(c *conn) string {
	if len(t) == 0 {
		return string0(t).pack(c)
	}
next:
	for _, ch := range t {
		for _, x := range atomChar {
			if ch == x {
				continue next
			}
		}
		return string0(t).pack(c)
	}
	return string(t)
}

func (t astring) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

// mailbox with utf7 encoding if connection requires it, or utf8 otherwise.
type mailboxt string

func (t mailboxt) pack(c *conn) string {
	s := string(t)
	if !c.utf8strings() {
		s = utf7encode(s)
	}
	return astring(s).pack(c)
}

func (t mailboxt) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}

type number uint32

func (t number) pack(c *conn) string {
	return fmt.Sprintf("%d", t)
}

func (t number) xwriteTo(c *conn, xw io.Writer) {
	xw.Write([]byte(t.pack(c)))
}
