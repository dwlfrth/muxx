package message

import (
	"io"
	"strings"
	"testing"
)

// Spaces between encoded words are not displayed, so they must be in the words.
// ../rfc/2047:511
func TestSubjectEncodedSpaces(t *testing.T) {
	for _, s := range []string{
		"test", "a  b", "é", "é ü", "Café über alles", "x é  ü y ñ z",
		strings.Repeat("é", 100) + " " + strings.Repeat("ü ", 100) + "end",
		"=?utf-8?q?literal?=", "a =?x é b", strings.Repeat("x", 2000) + " end", // ../rfc/5322:363
	} {
		var sb strings.Builder
		xc := NewComposer(&sb, 0, false)
		xc.Subject(s)
		xc.Line()
		xc.Flush()
		for line := range strings.SplitSeq(sb.String(), "\r\n") {
			if len(line) > 90 || !isASCII(line) {
				t.Errorf("subject %q: bad line %q", s, line)
			}
		}
		p, err := Parse(pkglog.Logger, true, strings.NewReader(sb.String()))
		tcheck(t, err, "parse")
		tcompare(t, p.Envelope.Subject, s)
	}
}

// Comments in mime headers, and characters in base64 that are not base64, are
// ignored.
func TestMIMEIgnored(t *testing.T) {
	check := func(header, body, exp string) {
		t.Helper()
		msg := strings.ReplaceAll(header, "\n", "\r\n") + "\r\n\r\n" + body
		p, err := EnsurePart(pkglog.Logger, true, strings.NewReader(msg), int64(len(msg)))
		tcheck(t, err, "parse")
		buf, err := io.ReadAll(p.ReaderUTF8OrBinary())
		tcheck(t, err, "read body")
		tcompare(t, string(buf), exp)
		tcompare(t, p.MediaType+"/"+p.MediaSubType, "TEXT/PLAIN")
	}
	const text = "Content-Type: text/plain\n"
	// ../rfc/2045:1373
	check(text+"Content-Transfer-Encoding: base64", "aGVs\r\nbG8g!!\r\nd29y bGQ=\r\n", "hello world")
	check(text+"Content-Transfer-Encoding: base64", "aGVsbG8", "hello") // Missing padding.
	check(text+"Content-Transfer-Encoding: base64", "aGVsbG8=\r\nA list footer.\r\n", "hello")
	check(text+"Content-Transfer-Encoding: (a \\) (nested) comment) Base64 (other)", "aGVsbG8=", "hello")
	// ../rfc/2045:512
	check("Content-Type: text/plain (c); charset=iso-8859-1 (Latin)\nContent-Transfer-Encoding: 8bit", "\xe9", "é")
	check(`Content-Type: text/plain; name="a (1).txt"`, "x", "x")

	tcompare(t, removeComments(`a "(b)" (c "d) e`), `a "(b)"  e`)
	tcompare(t, removeComments("a (b"), "a (b")
}

// Parts of a digest are messages by default.
// ../rfc/2046:1449
func TestDigestDefaultType(t *testing.T) {
	msg := strings.ReplaceAll(`Content-Type: multipart/digest; boundary=x

--x

Subject: one

body
--x
Content-Type: text/plain

two
--x--
`, "\n", "\r\n")
	p, err := EnsurePart(pkglog.Logger, true, strings.NewReader(msg), int64(len(msg)))
	tcheck(t, err, "parse")
	tcompare(t, len(p.Parts), 2)
	tcompare(t, p.Parts[0].Message.Envelope.Subject, "one")
	tcompare(t, p.Parts[1].MediaType, "TEXT")
}

// An address we cannot send to is still shown. ../rfc/5322:959
func TestAddressLiteral(t *testing.T) {
	msg := "From: Name <a@[192.0.2.1]>\r\n\r\n"
	p, err := Parse(pkglog.Logger, false, strings.NewReader(msg))
	tcheck(t, err, "parse")
	tcompare(t, p.Envelope.From, []Address{{"Name", "a", "[192.0.2.1]"}})
	if _, _, _, err := From(pkglog.Logger, false, strings.NewReader(msg), nil); err == nil {
		t.Fatalf("address literal accepted as from address")
	}
}
