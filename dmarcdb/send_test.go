package dmarcdb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dmarcrpt"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/moxio"
	"github.com/dwlfrth/muxx/queue"
)

// TestSendReportDomain checks who gets a report, and whether evaluations are kept
// for a next attempt.
func TestSendReportDomain(t *testing.T) {
	os.RemoveAll("../testdata/dmarcdb/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/dmarcdb/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init()
	tcheckf(t, err, "init")
	defer func() {
		err := Close()
		tcheckf(t, err, "close")
	}()
	origQueueAdd := queueAdd
	defer func() { queueAdd = origQueueAdd }()

	log := mlog.New("dmarcdb", nil)
	end := nextWholeHour(time.Now())

	// send makes a report for a domain, with queueing for failAddr failing, and returns
	// the recipients of the queued messages and whether evaluations were kept.
	send := func(domain string, resolver dns.MockResolver, failAddr string) (rcpts []string, texts []string, kept bool) {
		t.Helper()
		eval := Evaluation{
			PolicyDomain:    domain,
			Evaluated:       end.Add(-time.Hour / 2),
			IntervalHours:   1,
			PolicyPublished: dmarcrpt.PolicyPublished{Domain: domain},
			SourceIP:        "10.1.2.3",
		}
		err := EvalDB.Insert(ctxbg, &eval)
		tcheckf(t, err, "insert evaluation")
		queueAdd = func(ctx context.Context, log mlog.Log, senderAccount string, msgFile *os.File, qml ...queue.Msg) error {
			addr := qml[0].Recipient().XString(true)
			if addr == failAddr {
				return errors.New("queue error for test")
			}
			if qml[0].SMTPUTF8 != strings.Contains(addr, "☺") {
				t.Errorf("message to %s queued with smtputf8 %v", addr, qml[0].SMTPUTF8)
			}
			buf, err := io.ReadAll(&moxio.AtReader{R: msgFile})
			tcheckf(t, err, "read message")
			rcpts = append(rcpts, addr)
			texts = append(texts, string(buf))
			return nil
		}
		_, err = sendReportDomain(ctxbg, log, resolver, EvalDB, end, domain)
		t.Logf("send report: %v", err)
		n, err := bstore.QueryDB[Evaluation](ctxbg, EvalDB).Delete()
		tcheckf(t, err, "removing evaluations")
		slices.Sort(rcpts)
		return rcpts, texts, n > 0
	}
	check := func(what string, rcpts, expRcpts []string, kept, expKept bool) {
		t.Helper()
		if !slices.Equal(rcpts, expRcpts) || kept != expKept {
			t.Errorf("%s: got recipients %v, evaluations kept %v, expected %v, %v", what, rcpts, kept, expRcpts, expKept)
		}
	}

	// A localpart with unicode, needs smtputf8.
	resolver := dns.MockResolver{TXT: map[string][]string{"_dmarc.sender.example.": {"v=DMARC1; rua=mailto:☺@sender.example"}}}
	rcpts, _, kept := send("sender.example", resolver, "")
	check("unicode localpart", rcpts, []string{"☺@sender.example"}, kept, false)

	// Checking an external address fails temporarily, the other address gets the
	// report. Not kept: the next attempt would send it the same evaluations again.
	resolver = dns.MockResolver{
		TXT:  map[string][]string{"_dmarc.sender.example.": {"v=DMARC1; rua=mailto:a@sender.example,mailto:b@other.example"}},
		Fail: []string{"txt sender.example._report._dmarc.other.example."},
	}
	rcpts, _, kept = send("sender.example", resolver, "")
	check("temporary error for one address", rcpts, []string{"a@sender.example"}, kept, false)

	// With only the external address, we try again later.
	resolver.TXT["_dmarc.sender.example."] = []string{"v=DMARC1; rua=mailto:b@other.example"}
	rcpts, _, kept = send("sender.example", resolver, "")
	check("temporary error for only address", rcpts, nil, kept, true)

	// Queueing fails: try again later, without an error report about the size.
	resolver = dns.MockResolver{TXT: map[string][]string{"_dmarc.sender.example.": {"v=DMARC1; rua=mailto:a@sender.example"}}}
	rcpts, _, kept = send("sender.example", resolver, "a@sender.example")
	check("queue error", rcpts, nil, kept, true)

	resolver.TXT["_dmarc.sender.example."] = []string{"v=DMARC1; rua=mailto:a@sender.example,mailto:b@sender.example"}
	rcpts, _, kept = send("sender.example", resolver, "a@sender.example")
	check("queue error for one address", rcpts, []string{"b@sender.example"}, kept, false)

	// Special characters in the address are percent-encoded.
	resolver.TXT["_dmarc.sender.example."] = []string{"v=DMARC1; rua=mailto:a%2Bdmarc@sender.example"}
	rcpts, _, kept = send("sender.example", resolver, "")
	check("encoded address", rcpts, []string{"a+dmarc@sender.example"}, kept, false)

	// Same organization according to the public suffix list, but not to the DMARC
	// records: needs an opt-in.
	resolver.TXT["_dmarc.sender.example."] = []string{"v=DMARC1; psd=y; rua=mailto:a@sub.sender.example"}
	rcpts, _, kept = send("sender.example", resolver, "")
	check("other organization by record", rcpts, nil, kept, false)

	// An opt-in with a replacement at another host: neither address gets the report.
	resolver.TXT["_dmarc.sender.example."] = []string{"v=DMARC1; rua=mailto:a@other.example"}
	resolver.TXT["sender.example._report._dmarc.other.example."] = []string{"v=DMARC1; rua=mailto:b@third.example"}
	rcpts, _, kept = send("sender.example", resolver, "")
	check("replacement at other host", rcpts, nil, kept, false)

	// An error report has regular line endings.
	resolver.TXT["_dmarc.sender.example."] = []string{"v=DMARC1; rua=mailto:a@sender.example!1"}
	rcpts, texts, kept := send("sender.example", resolver, "")
	check("too large", rcpts, []string{"a@sender.example"}, kept, false)
	if len(texts) == 1 && (strings.Contains(texts[0], "\r\r\n") || !strings.Contains(texts[0], "\r\nReport-Size: ")) {
		t.Errorf("unexpected error report %q", texts[0])
	}

	// The external domain opts in for the domain with the policy, a subdomain here.
	resolver.TXT = map[string][]string{
		"_dmarc.sub.sender.example.":                       {"v=DMARC1; rua=mailto:b@other.example"},
		"sub.sender.example._report._dmarc.other.example.": {"v=DMARC1"},
	}
	rcpts, _, kept = send("sub.sender.example", resolver, "")
	check("external address for subdomain", rcpts, []string{"b@other.example"}, kept, false)

	// Anyone sending us a message chooses the addresses.
	var ruas []string
	for i := range 100 {
		ruas = append(ruas, fmt.Sprintf("mailto:a%d@sender.example", i))
	}
	resolver.TXT["_dmarc.sender.example."] = []string{"v=DMARC1; rua=" + strings.Join(ruas, ",")}
	rcpts, _, _ = send("sender.example", resolver, "")
	if len(rcpts) != maxReportAddresses {
		t.Errorf("record with 100 addresses: got %d reports, expected %d", len(rcpts), maxReportAddresses)
	}
}
