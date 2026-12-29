package dmarcdb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dwlfrth/muxx/dmarcrpt"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/reportday"
)

var ctxbg = context.Background()

// setupReportsDB loads the test configuration and opens an empty reports
// database, closed when the test ends.
func setupReportsDB(t *testing.T) {
	mox.Shutdown = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/dmarcdb/mox.conf")
	mox.MustLoadConfig(true, false)

	os.Remove(mox.DataDirPath("dmarcrpt.db"))
	err := Init()
	tcheckf(t, err, "init")
	t.Cleanup(func() {
		err := Close()
		tcheckf(t, err, "close")
	})
}

func TestDMARCDB(t *testing.T) {
	setupReportsDB(t)

	feedback := &dmarcrpt.Feedback{
		ReportMetadata: dmarcrpt.ReportMetadata{
			OrgName:          "google.com",
			Email:            "noreply-dmarc-support@google.com",
			ExtraContactInfo: "https://support.google.com/a/answer/2466580",
			ReportID:         "10051505501689795560",
			DateRange: dmarcrpt.DateRange{
				Begin: 1596412800,
				End:   1596499199,
			},
		},
		PolicyPublished: dmarcrpt.PolicyPublished{
			Domain:          "example.org",
			ADKIM:           "r",
			ASPF:            "r",
			Policy:          "reject",
			SubdomainPolicy: "reject",
			Percentage:      100,
		},
		Records: []dmarcrpt.ReportRecord{
			{
				Row: dmarcrpt.Row{
					SourceIP: "127.0.0.1",
					Count:    1,
					PolicyEvaluated: dmarcrpt.PolicyEvaluated{
						Disposition: dmarcrpt.DispositionNone,
						DKIM:        dmarcrpt.DMARCPass,
						SPF:         dmarcrpt.DMARCPass,
					},
				},
				Identifiers: dmarcrpt.Identifiers{
					HeaderFrom: "example.org",
				},
				AuthResults: dmarcrpt.AuthResults{
					DKIM: []dmarcrpt.DKIMAuthResult{
						{
							Domain:   "example.org",
							Result:   dmarcrpt.DKIMPass,
							Selector: "example",
						},
					},
					SPF: []dmarcrpt.SPFAuthResult{
						{
							Domain: "example.org",
							Result: dmarcrpt.SPFPass,
						},
					},
				},
			},
		},
	}
	if err := AddReport(ctxbg, feedback, dns.Domain{ASCII: "google.com"}); err != nil {
		t.Fatalf("adding report: %s", err)
	}

	records, err := Records(ctxbg)
	if err != nil || len(records) != 1 || !reflect.DeepEqual(&records[0].Feedback, feedback) {
		t.Fatalf("records: got err %v, records %#v, expected no error, single record with feedback %#v", err, records, feedback)
	}

	record, err := RecordID(ctxbg, records[0].ID)
	if err != nil || !reflect.DeepEqual(&record.Feedback, feedback) {
		t.Fatalf("record id: got err %v, record %#v, expected feedback %#v", err, record, feedback)
	}

	start := time.Unix(1596412800, 0)
	end := time.Unix(1596499199, 0)
	records, err = recordsPeriod(start, end, "example.org")
	if err != nil || len(records) != 1 || !reflect.DeepEqual(&records[0].Feedback, feedback) {
		t.Fatalf("records: got err %v, records %#v, expected no error, single record with feedback %#v", err, records, feedback)
	}

	records, err = recordsPeriod(end, end, "example.org")
	if err != nil || len(records) != 0 {
		t.Fatalf("records: got err %v, records %#v, expected no error and no records", err, records)
	}
	records, err = recordsPeriod(start, end, "other.example")
	if err != nil || len(records) != 0 {
		t.Fatalf("records: got err %v, records %#v, expected no error and no records", err, records)
	}
}

// TestReportMetricLabels checks that metric labels from a report only take known
// values: each new value from the report's sender would be another metric series
// kept in memory.
func TestReportMetricLabels(t *testing.T) {
	setupReportsDB(t)

	series := func() (n int) {
		mfs, err := prometheus.DefaultGatherer.Gather()
		tcheckf(t, err, "gather metrics")
		for _, mf := range mfs {
			switch mf.GetName() {
			case "muxx_dmarcdb_policy_evaluated_total", "muxx_dmarcdb_dkim_result_total", "muxx_dmarcdb_spf_result_total":
				n += len(mf.Metric)
			}
		}
		return n
	}

	record := func(i int) dmarcrpt.ReportRecord {
		return dmarcrpt.ReportRecord{
			Row: dmarcrpt.Row{
				SourceIP: "127.0.0.1",
				Count:    1,
				PolicyEvaluated: dmarcrpt.PolicyEvaluated{
					Disposition: dmarcrpt.Disposition(fmt.Sprintf("d%d", i)),
					DKIM:        dmarcrpt.DMARCResult(fmt.Sprintf("k%d", i)),
					SPF:         dmarcrpt.DMARCResult(fmt.Sprintf("s%d", i)),
				},
			},
			AuthResults: dmarcrpt.AuthResults{
				DKIM: []dmarcrpt.DKIMAuthResult{{Domain: "example.org", Result: dmarcrpt.DKIMResult(fmt.Sprintf("r%d", i))}},
				SPF:  []dmarcrpt.SPFAuthResult{{Domain: "example.org", Result: dmarcrpt.SPFResult(fmt.Sprintf("r%d", i))}},
			},
		}
	}
	feedback := &dmarcrpt.Feedback{PolicyPublished: dmarcrpt.PolicyPublished{Domain: "Example.ORG"}}
	for i := range 100 {
		feedback.Records = append(feedback.Records, record(i))
	}

	n0 := series()
	err := AddReport(ctxbg, feedback, dns.Domain{ASCII: "sender.example"})
	tcheckf(t, err, "add report")
	// At most one "other" series for each metric.
	if n := series() - n0; n > 3 {
		t.Fatalf("report with 100 records of unknown values added %d metric series, want at most 3", n)
	}
}

// TestReportLimits checks the limits on records per report and reports per day
// from a sending organization: reports are stored outside any account's quota.
func TestReportLimits(t *testing.T) {
	setupReportsDB(t)

	report := func(nrecords int) *dmarcrpt.Feedback {
		return &dmarcrpt.Feedback{
			PolicyPublished: dmarcrpt.PolicyPublished{Domain: "example.org"},
			Records:         make([]dmarcrpt.ReportRecord, nrecords),
		}
	}

	big := report(1)
	big.Records[0].Identifiers.EnvelopeTo = strings.Repeat("x", reportday.MaxReportSize)
	if err := AddReport(ctxbg, big, dns.Domain{ASCII: "sender.example"}); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report over reportday.MaxReportSize: got err %v, expected ErrReportLimit", err)
	}
	err := AddReport(ctxbg, report(dmarcrpt.MaxRecords), dns.Domain{ASCII: "sender.example"})
	tcheckf(t, err, "report with maximum records")

	// Subdomains count for their organizational domain.
	for i := 1; i < maxReportsPerDay; i++ {
		err := AddReport(ctxbg, report(1), dns.Domain{ASCII: fmt.Sprintf("s%d.sender.example", i)})
		tcheckf(t, err, "report within daily limit")
	}
	if err := AddReport(ctxbg, report(1), dns.Domain{ASCII: "other.sender.example"}); err == nil {
		t.Fatalf("report over daily limit stored, want error")
	}
	err = AddReport(ctxbg, report(1), dns.Domain{ASCII: "another.example"})
	tcheckf(t, err, "report from other sender")

	// All senders together store at most maxRecordsPerDay records a day, each sender
	// within its own limits. 10,100 are stored above.
	stored := dmarcrpt.MaxRecords + maxReportsPerDay
	for i := 0; stored < maxRecordsPerDay; i++ {
		n := min(dmarcrpt.MaxRecords, maxRecordsPerDay-stored)
		err := AddReport(ctxbg, report(n), dns.Domain{ASCII: fmt.Sprintf("sender%d.example", i)})
		tcheckf(t, err, "report within limit for all senders")
		stored += n
	}
	if err := AddReport(ctxbg, report(1), dns.Domain{ASCII: "new.example"}); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report over limit for all senders: got %v, want ErrReportLimit", err)
	}
}

// The limit per sender reads only the past day's reports of that sender: reports
// are kept forever, and reading all of a sender's would take longer every year.
func TestReportLimitIndex(t *testing.T) {
	setupReportsDB(t)

	const nold = 50
	for range nold {
		df := DomainFeedback{Domain: "example.org", FromDomain: "sender.example", FromOrgDomain: "sender.example", Added: time.Now().Add(-48 * time.Hour)}
		err := ReportsDB.Insert(ctxbg, &df)
		tcheckf(t, err, "insert old report")
	}
	before := ReportsDB.Stats()
	f := &dmarcrpt.Feedback{PolicyPublished: dmarcrpt.PolicyPublished{Domain: "example.org"}}
	err := AddReport(ctxbg, f, dns.Domain{ASCII: "sender.example"})
	tcheckf(t, err, "add report")
	after := ReportsDB.Stats()
	if n := after.Records.Get - before.Records.Get; n >= nold {
		t.Fatalf("adding a report read %d records, expected fewer than the %d old reports", n, nold)
	}
}

func recordsPeriod(start, end time.Time, domain string) (l []DomainFeedback, err error) {
	err = RecordsPeriodDomain(ctxbg, start, end, domain, func(r DomainFeedback) error {
		l = append(l, r)
		return nil
	})
	return
}
