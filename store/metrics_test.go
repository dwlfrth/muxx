package store

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	dto "github.com/prometheus/client_model/go"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mox-"
)

func parseLimitCount(t *testing.T, label string) float64 {
	t.Helper()
	var m dto.Metric
	if err := metricParseLimitHit.WithLabelValues(label).Write(&m); err != nil {
		t.Fatalf("writing metric: %v", err)
	}
	return m.GetCounter().GetValue()
}

// TestRecordParseLimit checks that recordParseLimit counts the parse-limit
// errors (including when wrapped) under the right label, and ignores unrelated
// parse errors.
func TestRecordParseLimit(t *testing.T) {
	n0 := parseLimitCount(t, "nesting")
	e0 := parseLimitCount(t, "encoding")

	recordParseLimit(fmt.Errorf("parsing delivered message: %w", message.ErrMessageTooNested))
	recordParseLimit(message.ErrTooManyEncodedParts)
	recordParseLimit(message.ErrBadContentType) // unrelated: must not count
	recordParseLimit(nil)                       // must not panic or count

	if got := parseLimitCount(t, "nesting"); got != n0+1 {
		t.Fatalf("nesting counter: got %v, want %v", got, n0+1)
	}
	if got := parseLimitCount(t, "encoding"); got != e0+1 {
		t.Fatalf("encoding counter: got %v, want %v", got, e0+1)
	}

	for label, err := range map[string]error{
		"parts":       message.ErrTooManyParts,
		"header":      message.ErrHeaderTooLarge,
		"encodedsize": message.ErrEncodedMessageTooLarge,
	} {
		c0 := parseLimitCount(t, label)
		recordParseLimit(fmt.Errorf("parsing: %w", err))
		if got := parseLimitCount(t, label); got != c0+1 {
			t.Fatalf("%s counter: got %v, want %v", label, got, c0+1)
		}
	}
}

// TestDeliverParseLimit checks that delivering a message that hits a parse limit
// counts it once and still stores it, as application/octet-stream, and that a
// regular message is not counted.
func TestDeliverParseLimit(t *testing.T) {
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	defer Switchboard()()
	acc, err := OpenAccount(pkglog, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()

	deliver := func(msg, expType string, expNesting, expEncoding float64) {
		t.Helper()

		f, err := CreateMessageTemp(pkglog, "parse-limit-test")
		tcheck(t, err, "create temp message file")
		defer CloseRemoveTempFile(pkglog, f, "temp message file")
		_, err = f.Write([]byte(msg))
		tcheck(t, err, "write message")

		n0, e0 := parseLimitCount(t, "nesting"), parseLimitCount(t, "encoding")
		m := Message{Size: int64(len(msg))}
		acc.WithWLock(func() {
			err = acc.DeliverMailbox(pkglog, "Inbox", "", &m, f)
		})
		tcheck(t, err, "deliver")
		tcompare(t, parseLimitCount(t, "nesting")-n0, expNesting)
		tcompare(t, parseLimitCount(t, "encoding")-e0, expEncoding)

		// Read back from the database, for what was stored.
		sm := Message{ID: m.ID}
		err = acc.DB.Get(ctxbg, &sm)
		tcheck(t, err, "get stored message")
		p, err := sm.LoadPart(strings.NewReader(msg))
		tcheck(t, err, "load part")
		tcompare(t, p.MediaType+"/"+p.MediaSubType, expType)
	}

	const leaf = "Subject: test\r\nContent-Type: text/plain\r\n\r\ntest\r\n"
	deliver(leaf, "TEXT/PLAIN", 0, 0)

	// Well over the limits in package message: 50 nested parts, 2 nested decodes.
	deliver(strings.Repeat("Content-Type: message/rfc822\r\n\r\n", 60)+leaf, "APPLICATION/OCTET-STREAM", 1, 0)

	encoded := leaf
	for range 4 {
		encoded = "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte(encoded)) + "\r\n"
	}
	deliver(encoded, "APPLICATION/OCTET-STREAM", 0, 1)
}
