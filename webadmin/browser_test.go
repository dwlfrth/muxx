package webadmin

import (
	_ "embed"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/browsertest"
	"github.com/dwlfrth/muxx/dmarcdb"
	"github.com/dwlfrth/muxx/dmarcrpt"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/mtastsdb"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/tlsrptdb"
)

//go:embed browser_test.js
var browserTestJS string

// TestBrowser tests admin.ts, in a browser: see browser_test.js.
func TestBrowser(t *testing.T) {
	loadTestConfig(t)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer store.Close()
	err = queue.Init()
	tcheck(t, err, "queue init")
	defer queue.Shutdown()
	err = dmarcdb.Init()
	tcheck(t, err, "dmarcdb init")
	defer dmarcdb.Close()
	err = tlsrptdb.Init()
	tcheck(t, err, "tlsrptdb init")
	defer tlsrptdb.Close()
	err = mtastsdb.Init(false)
	tcheck(t, err, "mtastsdb init")
	defer mtastsdb.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("moxtest123"), bcrypt.MinCost)
	tcheck(t, err, "hash password")
	err = os.WriteFile(mox.ConfigDirPath(mox.Conf.Static.AdminPasswordFile), hash, 0660)
	tcheck(t, err, "write password file")

	// Characters with a meaning in the hash of the URL.
	err = admin.AccountAdd(ctxbg, "100%?#", "odd@mox.example")
	tcheck(t, err, "add account")

	for _, ip := range []string{"2001:db8::1", "::1", "1::", "2001:db8:0:1:1:1:1:1", "2001:0:0:1::1", "1:2:3:4:5:6:7:8", "10.0.0.1"} {
		m := queue.Msg{
			SenderAccount: "mjl", SenderLocalpart: "mjl", SenderDomain: dns.IPDomain{Domain: dns.Domain{ASCII: "mox.example"}},
			RecipientLocalpart: "x", RecipientDomain: dns.IPDomain{IP: net.ParseIP(ip)}, RecipientDomainStr: "[" + ip + "]",
			Hold: true, Subject: "to " + ip, NextAttempt: time.Now().Add(time.Hour),
		}
		err := queue.DB.Insert(ctxbg, &m)
		tcheck(t, err, "insert message")
	}

	// The newest by activity is the oldest by submission.
	now := time.Now()
	yes := true
	for i, name := range []string{"first", "second"} {
		submitted := now.Add(time.Duration(i) * time.Minute)
		activity := now.Add(-time.Duration(i) * time.Minute)
		hr := queue.HookRetired{
			Account: "mjl", URL: "http://" + name + ".example", OutgoingEvent: "delivered", Payload: "{}",
			Submitted: submitted, LastActivity: activity, KeepUntil: now.Add(time.Hour), SupersededByID: int64(i),
		}
		err := queue.DB.Insert(ctxbg, &hr)
		tcheck(t, err, "insert retired webhook")
	}
	h := queue.Hook{Account: "mjl", URL: "http://hook.example", IsIncoming: true, Payload: `{"a": 1}`, NextAttempt: now.Add(time.Hour)}
	err = queue.DB.Insert(ctxbg, &h)
	tcheck(t, err, "insert webhook")
	mr := queue.MsgRetired{
		ID: 100, SenderAccount: "mjl", SenderLocalpart: "mjl", SenderDomainStr: "mox.example", RecipientLocalpart: "x",
		RecipientDomainStr: "other.example", RecipientAddress: "x@other.example", Transport: "direct", RequireTLS: &yes,
		LastActivity: now, KeepUntil: now.Add(time.Hour),
	}
	err = queue.DB.Insert(ctxbg, &mr)
	tcheck(t, err, "insert retired message")

	// Two reports, of which only one fits in the list.
	defer func(n int) { reportsSizeMax = n }(reportsSizeMax)
	reportsSizeMax = 1
	for i, org := range []string{"older.example", "newer.example"} {
		err := dmarcdb.AddReport(ctxbg, testDMARCReport(org, now.Add(time.Duration(i-3)*time.Hour)), dns.Domain{ASCII: org})
		tcheck(t, err, "add dmarc report")
	}

	handler := http.HandlerFunc(Handler("/admin/", false))
	browsertest.Run(t, "/admin/", handler, browserTestJS, nil)
}

func testDMARCReport(org string, end time.Time) *dmarcrpt.Feedback {
	return &dmarcrpt.Feedback{
		ReportMetadata: dmarcrpt.ReportMetadata{
			OrgName:   org,
			ReportID:  org,
			DateRange: dmarcrpt.DateRange{Begin: end.Add(-24 * time.Hour).Unix(), End: end.Unix()},
		},
		PolicyPublished: dmarcrpt.PolicyPublished{Domain: "mox.example", Policy: "reject", Percentage: 100},
		Records: []dmarcrpt.ReportRecord{{
			Row: dmarcrpt.Row{
				SourceIP:        "10.0.0.1",
				Count:           1,
				PolicyEvaluated: dmarcrpt.PolicyEvaluated{Disposition: dmarcrpt.DispositionNone, DKIM: dmarcrpt.DMARCPass, SPF: dmarcrpt.DMARCPass},
			},
			Identifiers: dmarcrpt.Identifiers{HeaderFrom: "mox.example"},
		}},
	}
}
