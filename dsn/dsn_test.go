package dsn

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/smtp"
)

var pkglog = mlog.New("dsn", nil)

func xparseDomain(s string) dns.Domain {
	d, err := dns.ParseDomain(s)
	if err != nil {
		panic(fmt.Sprintf("parsing domain %q: %v", s, err))
	}
	return d
}

func xparseIPDomain(s string) dns.IPDomain {
	return dns.IPDomain{Domain: xparseDomain(s)}
}

func tparseMessage(t *testing.T, data []byte, nparts int) (*Message, *message.Part) {
	t.Helper()
	p, err := message.Parse(pkglog.Logger, false, bytes.NewReader(data))
	if err == nil {
		err = p.Walk(pkglog.Logger, nil)
	}
	if err != nil {
		t.Fatalf("parsing dsn: %v", err)
	}
	if len(p.Parts) != nparts {
		t.Fatalf("got %d parts, expected %d", len(p.Parts), nparts)
	}
	m, err := Decode(p.Parts[1].Reader(), p.Parts[1].MediaSubType == "GLOBAL-DELIVERY-STATUS")
	if err != nil {
		t.Fatalf("decoding delivery-status part: %v", err)
	}
	return m, &p
}

func tcheckType(t *testing.T, p *message.Part, mt, mst, cte string) {
	t.Helper()
	if !strings.EqualFold(p.MediaType, mt) {
		t.Fatalf("got mediatype %q, expected %q", p.MediaType, mt)
	}
	if !strings.EqualFold(p.MediaSubType, mst) {
		t.Fatalf("got mediasubtype %q, expected %q", p.MediaSubType, mst)
	}
	if !(cte == "" && p.ContentTransferEncoding == nil || cte != "" && p.ContentTransferEncoding != nil && strings.EqualFold(cte, *p.ContentTransferEncoding)) {
		t.Fatalf("got content-transfer-encoding %v, expected %v", p.ContentTransferEncoding, cte)
	}
}

func tcompare(t *testing.T, got, exp any) {
	t.Helper()
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("got %#v, expected %#v", got, exp)
	}
}

func tcompareReader(t *testing.T, r io.Reader, exp []byte) {
	t.Helper()
	buf, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("data read, got %q, expected %q", buf, exp)
	}
}

func TestDSN(t *testing.T) {
	now := time.Now()

	// An ascii-only message.
	m := Message{
		SMTPUTF8: false,

		From:      smtp.Path{Localpart: "postmaster", IPDomain: xparseIPDomain("mox.example")},
		To:        smtp.Path{Localpart: "mjl", IPDomain: xparseIPDomain("remote.example")},
		Subject:   "dsn",
		MessageID: "test@localhost",
		TextBody:  "delivery failure\n",

		ReportingMTA:         "mox.example",
		ReceivedFromMTA:      smtp.Ehlo{Name: xparseIPDomain("relay.example"), ConnIP: net.ParseIP("10.10.10.10")},
		ArrivalDate:          now,
		FutureReleaseRequest: "for;123",

		Recipients: []Recipient{
			{
				FinalRecipient:  smtp.Path{Localpart: "mjl", IPDomain: xparseIPDomain("remote.example")},
				Action:          Failed,
				Status:          "5.0.0",
				LastAttemptDate: now,
			},
		},

		Original: []byte("Subject: test\r\n"),
	}
	msgbuf, err := m.Compose(false)
	if err != nil {
		t.Fatalf("composing dsn: %v", err)
	}

	pmsg, part := tparseMessage(t, msgbuf, 3)
	hdr, err := part.Header()
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	tcompare(t, hdr.Get("Auto-Submitted"), "auto-replied")
	tcheckType(t, part, "multipart", "report", "")
	tcheckType(t, &part.Parts[0], "text", "plain", "7bit")
	tcheckType(t, &part.Parts[1], "message", "delivery-status", "7bit")
	tcheckType(t, &part.Parts[2], "text", "rfc822-headers", "7bit")
	tcompare(t, part.Parts[2].ContentTypeParams["charset"], "")
	tcompareReader(t, part.Parts[2].Reader(), m.Original)
	tcompare(t, pmsg.Recipients[0].FinalRecipient, m.Recipients[0].FinalRecipient)
	// todo: test more fields

	msgbufutf8, err := m.Compose(true)
	if err != nil {
		t.Fatalf("composing dsn with utf-8: %v", err)
	}
	pmsg, part = tparseMessage(t, msgbufutf8, 3)
	tcheckType(t, part, "multipart", "report", "")
	tcheckType(t, &part.Parts[0], "text", "plain", "7bit")
	tcheckType(t, &part.Parts[1], "message", "delivery-status", "7bit")
	tcheckType(t, &part.Parts[2], "text", "rfc822-headers", "7bit")
	tcompare(t, part.Parts[2].ContentTypeParams["charset"], "")
	tcompareReader(t, part.Parts[2].Reader(), m.Original)
	tcompare(t, pmsg.Recipients[0].FinalRecipient, m.Recipients[0].FinalRecipient)

	// An utf-8 message.
	m = Message{
		SMTPUTF8: true,

		From:      smtp.Path{Localpart: "postmæster", IPDomain: xparseIPDomain("møx.example")},
		To:        smtp.Path{Localpart: "møx", IPDomain: xparseIPDomain("remøte.example")},
		Subject:   "dsn¡",
		MessageID: "test@localhost",
		TextBody:  "delivery failure¿\n",

		ReportingMTA:    "mox.example",
		ReceivedFromMTA: smtp.Ehlo{Name: xparseIPDomain("reläy.example"), ConnIP: net.ParseIP("10.10.10.10")},
		ArrivalDate:     now,

		Recipients: []Recipient{
			{
				Action:          Failed,
				FinalRecipient:  smtp.Path{Localpart: "møx", IPDomain: xparseIPDomain("remøte.example")},
				Status:          "5.0.0",
				LastAttemptDate: now,
			},
		},

		Original: []byte("Subject: tést\r\n"),
	}
	msgbuf, err = m.Compose(false)
	if err != nil {
		t.Fatalf("composing utf-8 dsn without utf-8 support: %v", err)
	}
	pmsg, part = tparseMessage(t, msgbuf, 3)
	tcheckType(t, part, "multipart", "report", "")
	tcheckType(t, &part.Parts[0], "text", "plain", "8bit")
	tcheckType(t, &part.Parts[1], "message", "delivery-status", "7bit")
	tcheckType(t, &part.Parts[2], "text", "rfc822-headers", "base64")
	tcompare(t, part.Parts[2].ContentTypeParams["charset"], "utf-8")
	tcompareReader(t, part.Parts[2].Reader(), m.Original)
	tcompare(t, pmsg.Recipients[0].FinalRecipient, m.Recipients[0].FinalRecipient)

	msgbufutf8, err = m.Compose(true)
	if err != nil {
		t.Fatalf("composing utf-8 dsn with utf-8 support: %v", err)
	}
	pmsg, part = tparseMessage(t, msgbufutf8, 3)
	tcheckType(t, part, "multipart", "report", "")
	tcheckType(t, &part.Parts[0], "text", "plain", "8bit")
	tcheckType(t, &part.Parts[1], "message", "global-delivery-status", "8bit")
	tcheckType(t, &part.Parts[2], "message", "global-headers", "8bit")
	tcompare(t, part.Parts[2].ContentTypeParams["charset"], "")
	tcompareReader(t, part.Parts[2].Reader(), m.Original)
	tcompare(t, pmsg.Recipients[0].FinalRecipient, m.Recipients[0].FinalRecipient)

	// Now a message without 3rd multipart.
	m.Original = nil
	msgbufutf8, err = m.Compose(true)
	if err != nil {
		t.Fatalf("composing utf-8 dsn with utf-8 support: %v", err)
	}
	pmsg, part = tparseMessage(t, msgbufutf8, 2)
	tcheckType(t, part, "multipart", "report", "")
	tcheckType(t, &part.Parts[0], "text", "plain", "8bit")
	tcheckType(t, &part.Parts[1], "message", "global-delivery-status", "8bit")
	tcompare(t, pmsg.Recipients[0].FinalRecipient, m.Recipients[0].FinalRecipient)
}

// TestDecodeTooLarge checks that a delivery-status part over MaxDecodeSize is
// refused: each recipient block was parsed and kept, 611 MB for one of 50 MB.
func TestDecodeTooLarge(t *testing.T) {
	rcpt := "Final-Recipient: rfc822;a@example.org\r\nAction: failed\r\nStatus: 5.1.1\r\n"
	small := "Reporting-MTA: dns;example.org\r\n\r\n" + rcpt
	if _, err := Decode(strings.NewReader(small), false); err != nil {
		t.Fatalf("decoding small dsn: %v", err)
	}
	large := small + strings.Repeat("\r\n"+rcpt, MaxDecodeSize/len(rcpt))
	if _, err := Decode(strings.NewReader(large), false); err == nil {
		t.Fatalf("decoding dsn of %d bytes, expected error", len(large))
	}
}

// Text of a remote server stays on the line of its field, and the parts are what
// their content-type says.
func TestRemoteText(t *testing.T) {
	m := Message{
		From:         smtp.Path{Localpart: "postmaster", IPDomain: xparseIPDomain("mox.example")},
		To:           smtp.Path{Localpart: "mjl", IPDomain: xparseIPDomain("remote.example")},
		Subject:      "dsn",
		MessageID:    "test@localhost",
		TextBody:     "refusé\n",
		ReportingMTA: "mox.example",
		ArrivalDate:  time.Now(),
		Recipients: []Recipient{{
			FinalRecipient:     smtp.Path{Localpart: "mjl", IPDomain: xparseIPDomain("remote.example")},
			Action:             Failed,
			Status:             "5.0.0",
			StatusComment:      "a\rb",
			DiagnosticCodeSMTP: "550 refusé\r\nFinal-Log-ID: injected",
		}},
	}
	buf, err := m.Compose(false)
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	pm, p := tparseMessage(t, buf, 2)
	tcheckType(t, &p.Parts[0], "text", "plain", "8bit")
	tcompare(t, p.Parts[0].ContentTypeParams["charset"], "utf-8")
	tcompare(t, pm.Recipients[0].StatusComment, "a b")
	tcompare(t, pm.Recipients[0].DiagnosticCodeSMTP, "550 refus?  Final-Log-ID: injected")
	tcompare(t, pm.Recipients[0].FinalLogID, "")
}

// Lines may have at most 998 bytes, comments have their parentheses escaped, and
// headers with 8-bit bytes are not sent as 7bit. ../rfc/5322:363
func TestLongLines(t *testing.T) {
	long := "550 (" + strings.Repeat("word ", 500) + strings.Repeat("x", 2000)
	m := Message{
		From:         smtp.Path{Localpart: "postmaster", IPDomain: xparseIPDomain("mox.example")},
		To:           smtp.Path{Localpart: "mjl", IPDomain: xparseIPDomain("remote.example")},
		Subject:      "dsn",
		MessageID:    "test@localhost",
		TextBody:     long + "\n",
		ReportingMTA: "mox.example",
		ArrivalDate:  time.Now(),
		Recipients: []Recipient{{
			FinalRecipient:     smtp.Path{Localpart: "mjl", IPDomain: xparseIPDomain("remote.example")},
			Action:             Failed,
			Status:             "5.0.0",
			StatusComment:      "a) (b",
			DiagnosticCodeSMTP: long,
		}},
		Original: []byte("Subject: caf\xe9\r\nX: " + long + "\r\n\r\n"),
	}
	buf, err := m.Compose(false)
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	if longLines(string(buf)) || !isASCII(string(buf)) {
		t.Fatalf("message has long lines or 8-bit bytes")
	}
	pm, p := tparseMessage(t, buf, 3)
	tcheckType(t, &p.Parts[0], "text", "plain", "quoted-printable")
	tcheckType(t, &p.Parts[2], "text", "rfc822-headers", "base64")
	orig, err := io.ReadAll(p.Parts[2].Reader())
	if err != nil {
		t.Fatalf("read headers: %v", err)
	}
	tcompare(t, string(orig)+"\r\n", string(m.Original))
	text, err := io.ReadAll(p.Parts[0].Reader())
	if err != nil {
		t.Fatalf("read text: %v", err)
	}
	tcompare(t, strings.TrimSpace(string(text)), strings.TrimSpace(long))
	tcompare(t, pm.Recipients[0].StatusComment, "a) (b")
	tcompare(t, pm.Recipients[0].DiagnosticCodeSMTP, long[:len(long)-2000+maxLine-1])

	// A character is not cut in half.
	m.Recipients[0].DiagnosticCodeSMTP = "550 " + strings.Repeat("é", 700)
	m.Original, m.SMTPUTF8 = nil, true
	buf, err = m.Compose(true)
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	if longLines(string(buf)) || !utf8.Valid(buf) {
		t.Fatalf("message has long lines or invalid utf-8")
	}
}

// TestAddresses checks the address types: an ASCII address is sent as is, with "+",
// and one that is not ASCII is of type utf-8, encoded if needed.
// ../rfc/3464:514 ../rfc/6533:250 ../rfc/6533:259
func TestAddresses(t *testing.T) {
	check := func(localpart smtp.Localpart, utf8 bool, exp string) {
		t.Helper()
		p := smtp.Path{Localpart: localpart, IPDomain: xparseIPDomain("remote.example")}
		m := Message{SMTPUTF8: utf8, MessageID: "x@localhost", ReportingMTA: "mox.example", Recipients: []Recipient{{FinalRecipient: p, OriginalRecipient: p, Action: Failed}}}
		buf, err := m.Compose(utf8)
		if err != nil {
			t.Fatalf("compose: %v", err)
		}
		pmsg, _ := tparseMessage(t, buf, 2)
		tcompare(t, pmsg.Recipients[0].Header.Get("Final-Recipient"), exp)
		tcompare(t, pmsg.Recipients[0].Header.Get("Original-Recipient"), exp)
		tcompare(t, pmsg.Recipients[0].FinalRecipient, p)
	}
	check("a+b=c", false, "rfc822;a+b=c@remote.example")
	check("møx", false, `utf-8;m\x{f8}x@remote.example`)
	check("møx", true, "utf-8;møx@remote.example")
}

// TestDecodeOtherTypes checks that a DSN with other types, or with an optional field
// that is not valid, is not refused as a whole. ../rfc/3464:518
func TestDecodeOtherTypes(t *testing.T) {
	const s = "Reporting-MTA: x-local-hostname; host1\r\nReceived-From-MTA: dns; [192.0.2.1]\r\nArrival-Date: Fri, 21 Nov 1997 09:55:06 -0600 (CST)\r\n" +
		"\r\nOriginal-Recipient: unknown; user\r\nFinal-Recipient: rfc822; user@remote.example\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: X-Postfix; unknown user: \"user\"\r\nLast-Attempt-Date: yesterday\r\n"
	m, err := Decode(strings.NewReader(s), false)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	tcompare(t, m.ReportingMTA, "host1")
	tcompare(t, m.ArrivalDate.IsZero(), false)
	r := m.Recipients[0]
	tcompare(t, r.FinalRecipient.String(), "user@remote.example")
	p, err := parseAddress(`rfc822; "a(b)c"@remote.example (comment)`, false)
	if err != nil {
		t.Fatalf("parse address: %v", err)
	}
	tcompare(t, p.Localpart, smtp.Localpart("a(b)c"))
	tcompare(t, r.Status, "5.1.1")
	tcompare(t, r.DiagnosticCodeSMTP, "")
	tcompare(t, r.Header.Get("Diagnostic-Code"), `X-Postfix; unknown user: "user"`)
}
