package webadmin

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/dmarcdb"
	"github.com/dwlfrth/muxx/dns"
	mox "github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/tlsrptdb"
)

// TestReportsLimit checks that a list of reports has the most recent ones, and at
// least one, up to the maximum size.
func TestReportsLimit(t *testing.T) {
	loadTestConfig(t)
	err := dmarcdb.Init()
	tcheck(t, err, "dmarcdb init")
	defer dmarcdb.Close()

	now := time.Now()
	for i, org := range []string{"a.example", "b.example", "c.example"} {
		err := dmarcdb.AddReport(ctxbg, testDMARCReport(org, now.Add(time.Duration(i-3)*time.Hour)), dns.Domain{ASCII: org})
		tcheck(t, err, "add report")
	}
	check := func(size int, expMore bool, exp ...string) {
		t.Helper()
		defer func(n int) { reportsSizeMax = n }(reportsSizeMax)
		reportsSizeMax = size
		reports, more := Admin{}.DMARCReports(ctxbg, now.Add(-48*time.Hour), now, "mox.example")
		var orgs []string
		for _, r := range reports {
			orgs = append(orgs, r.ReportMetadata.OrgName)
		}
		tcompare(t, orgs, exp)
		tcompare(t, more, expMore)
	}
	check(reportsSizeMax, false, "c.example", "b.example", "a.example")
	check(1, true, "c.example")
}

// TestWebserverConfigConflict checks that a save based on an old configuration is
// refused, and changes nothing.
func TestWebserverConfigConflict(t *testing.T) {
	loadTestConfig(t)
	api := Admin{}
	old := api.WebserverConfig(ctxbg)
	conf := api.WebserverConfig(ctxbg)
	conf.WebDomainRedirects = [][2]string{{"a.example", "mox.example"}}
	saved := api.WebserverConfigSave(ctxbg, old, conf)
	tcompare(t, len(saved.WebDNSDomainRedirects), 1)

	conf.WebDomainRedirects = [][2]string{{"b.example", "mox.example"}}
	tneedErrorCode(t, "user:error", func() { api.WebserverConfigSave(ctxbg, old, conf) })
	tcompare(t, api.WebserverConfig(ctxbg), saved)
}

// TestResultsRemove checks that removing evaluations and TLS results for a domain
// leaves those of other domains and days.
func TestResultsRemove(t *testing.T) {
	loadTestConfig(t)
	tcheck(t, dmarcdb.Init(), "dmarcdb init")
	defer dmarcdb.Close()
	tcheck(t, tlsrptdb.Init(), "tlsrptdb init")
	defer tlsrptdb.Close()
	api := Admin{}

	for _, domain := range []string{"a.example", "b.example"} {
		err := dmarcdb.AddEvaluation(ctxbg, 3600, &dmarcdb.Evaluation{PolicyDomain: domain, Evaluated: time.Now()})
		tcheck(t, err, "add evaluation")
	}
	api.DMARCRemoveEvaluations(ctxbg, "a.example")
	stats := api.DMARCEvaluationStats(ctxbg)
	tcompare(t, slices.Collect(maps.Keys(stats)), []string{"b.example"})

	// A recipient domain with a result for itself and for its MX host.
	err := tlsrptdb.AddTLSResults(ctxbg, []tlsrptdb.TLSResult{
		{PolicyDomain: "rcpt.example", RecipientDomain: "rcpt.example", DayUTC: "20260101"},
		{PolicyDomain: "mx.example", RecipientDomain: "rcpt.example", DayUTC: "20260101", IsHost: true},
		{PolicyDomain: "mx.example", RecipientDomain: "rcpt.example", DayUTC: "20260102", IsHost: true},
		{PolicyDomain: "mx.example", RecipientDomain: "other.example", DayUTC: "20260101", IsHost: true},
	})
	tcheck(t, err, "add tls results")
	check := func(isRcptDom bool, domain string, exp ...string) {
		t.Helper()
		dom, results := api.TLSRPTResultsDomain(ctxbg, isRcptDom, domain)
		tcompare(t, dom, dns.Domain{ASCII: domain})
		var l []string
		for _, r := range results {
			l = append(l, r.PolicyDomain+" "+r.RecipientDomain+" "+r.DayUTC)
		}
		slices.Sort(l)
		tcompare(t, l, exp)
	}
	check(true, "rcpt.example", "mx.example rcpt.example 20260101", "mx.example rcpt.example 20260102", "rcpt.example rcpt.example 20260101")
	check(false, "mx.example", "mx.example other.example 20260101", "mx.example rcpt.example 20260101", "mx.example rcpt.example 20260102")
	api.TLSRPTRemoveResults(ctxbg, false, "mx.example", "20260101")
	check(false, "mx.example", "mx.example rcpt.example 20260102")
	check(true, "rcpt.example", "mx.example rcpt.example 20260102", "rcpt.example rcpt.example 20260101")
	api.TLSRPTRemoveResults(ctxbg, true, "rcpt.example", "20260101")
	check(true, "rcpt.example", "mx.example rcpt.example 20260102")
}

// TestReportDomain checks that a TLS report is only found with its own domain, and
// that a wrong ID is the user's error, not one of the server.
func TestReportDomain(t *testing.T) {
	loadTestConfig(t)
	tcheck(t, tlsrptdb.Init(), "tlsrptdb init")
	defer tlsrptdb.Close()
	api := Admin{}

	record := tlsrptdb.Record{Domain: "mox.example", FromDomain: "a.example"}
	tcheck(t, tlsrptdb.ReportDB.Insert(ctxbg, &record), "insert report")
	tcompare(t, api.TLSReportID(ctxbg, "mox.example", record.ID).FromDomain, "a.example")
	tneedErrorCode(t, "user:error", func() { api.TLSReportID(ctxbg, "other.example", record.ID) })
	tneedErrorCode(t, "user:error", func() { api.TLSReportID(ctxbg, "mox.example", record.ID+1) })

	tcompare(t, api.LookupCid(ctxbg, mox.ReceivedID(0x1234)), "1234")
	for _, id := range []string{"", "bad", "%", mox.ReceivedID(1) + "AAAA"} {
		tneedErrorCode(t, "user:error", func() { api.LookupCid(ctxbg, id) })
	}
}
