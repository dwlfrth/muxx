package reportmsg

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/smtp"
)

// TestCompose checks that a report is marked as automatic, so it gets no automatic
// replies, and does not tell the exact version.
func TestCompose(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "msg"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	addr := smtp.NewAddress("reports", dns.Domain{ASCII: "mox.example"})
	if _, err := Compose(f, Message{From: addr, Recipients: []message.NameAddress{{Address: addr}}, Subject: "report", Text: "text\n"}); err != nil {
		t.Fatalf("compose: %v", err)
	}
	p, err := message.Parse(mlog.New("reportmsg", nil).Logger, true, f)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	h, err := p.Header()
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	if v := h.Get("Auto-Submitted"); v != "auto-generated" {
		t.Errorf("auto-submitted %q", v)
	}
	if v := h.Get("User-Agent"); v != "muxx" {
		t.Errorf("user-agent %q", v)
	}
}
