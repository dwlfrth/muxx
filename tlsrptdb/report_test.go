package tlsrptdb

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

	dto "github.com/prometheus/client_model/go"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/reportday"
	"github.com/dwlfrth/muxx/tlsrpt"
)

var ctxbg = context.Background()
var pkglog = mlog.New("tlsrptdb", nil)

const reportJSON = `{
     "organization-name": "Company-X",
     "date-range": {
       "start-datetime": "2016-04-01T00:00:00Z",
       "end-datetime": "2016-04-01T23:59:59Z"
     },
     "contact-info": "sts-reporting@company-x.example",
     "report-id": "5065427c-23d3-47ca-b6e0-946ea0e8c4be",
     "policies": [{
       "policy": {
         "policy-type": "sts",
         "policy-string": ["version: STSv1","mode: testing",
               "mx: *.mail.company-y.example","max_age: 86400"],
         "policy-domain": "test.xmox.nl",
         "mx-host": ["*.mail.company-y.example"]
       },
       "summary": {
         "total-successful-session-count": 5326,
         "total-failure-session-count": 303
       },
       "failure-details": [{
         "result-type": "certificate-expired",
         "sending-mta-ip": "2001:db8:abcd:0012::1",
         "receiving-mx-hostname": "mx1.mail.company-y.example",
         "failed-session-count": 100
       }, {
         "result-type": "starttls-not-supported",
         "sending-mta-ip": "2001:db8:abcd:0013::1",
         "receiving-mx-hostname": "mx2.mail.company-y.example",
         "receiving-ip": "203.0.113.56",
         "failed-session-count": 200,
         "additional-information": "https://reports.company-x.example/report_info ? id = 5065427 c - 23 d3# StarttlsNotSupported "
       }, {
         "result-type": "validation-failure",
         "sending-mta-ip": "198.51.100.62",
         "receiving-ip": "203.0.113.58",
         "receiving-mx-hostname": "mx-backup.mail.company-y.example",
         "failed-session-count": 3,
         "failure-reason-code": "X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED"
       }]
     }]
   }`

const reportMultipleJSON = `{
	"organization-name": "remote.example",
	"date-range": {
		"start-datetime": "2024-02-25T00:00:00Z",
		"end-datetime": "2024-02-25T23:59:59Z"
	},
	"contact-info": "postmaster@remote.example",
	"report-id": "20240225.mail.mox.example@remote.example",
	"policies": [
		{
			"policy": {
				"policy-type": "tlsa",
				"policy-string": [
					"3 1 1 206d5f55ecb9f8389bc57b5ba14716dd5b23d0834fd2c99fd402f0bda32e9523",
					"3 1 1 4201e4b741c746b62ff806c142158c35ecbbbd9ac56b6d791f760e272736f8d0"
				],
				"policy-domain": "test2.xmox.nl",
				"mx-host": [
					"mail.mox.example"
				]
			},
			"summary": {
				"total-successful-session-count": 1,
				"total-failure-session-count": 0
			},
			"failure-details": []
		},
		{
			"policy": {
				"policy-type": "tlsa",
				"policy-string": [
					"3 1 1 206d5f55ecb9f8389bc57b5ba14716dd5b23d0834fd2c99fd402f0bda32e9523",
					"3 1 1 4201e4b741c746b62ff806c142158c35ecbbbd9ac56b6d791f760e272736f8d0"
				],
				"policy-domain": "test.xmox.nl",
				"mx-host": [
					"mail.mox.example"
				]
			},
			"summary": {
				"total-successful-session-count": 1,
				"total-failure-session-count": 0
			},
			"failure-details": []
		}
	]
}
`

const reportMixedJSON = `{
	"organization-name": "remote.example",
	"date-range": {
		"start-datetime": "2024-02-25T00:00:00Z",
		"end-datetime": "2024-02-25T23:59:59Z"
	},
	"contact-info": "postmaster@remote.example",
	"report-id": "20240225.test.xmox.nl@remote.example",
	"policies": [
		{
			"policy": {
				"policy-type": "tlsa",
				"policy-string": [
					"3 1 1 206d5f55ecb9f8389bc57b5ba14716dd5b23d0834fd2c99fd402f0bda32e9523",
					"3 1 1 4201e4b741c746b62ff806c142158c35ecbbbd9ac56b6d791f760e272736f8d0"
				],
				"policy-domain": "mail.mox.example",
				"mx-host": []
			},
			"summary": {
				"total-successful-session-count": 1,
				"total-failure-session-count": 0
			},
			"failure-details": []
		},
		{
			"policy": {
				"policy-type": "sts",
				"policy-string": [
					"version: STSv1",
					"mode: enforce",
					"max_age: 86400",
					"mx: mail.mox.example"
				],
				"policy-domain": "unknown.xmox.nl",
				"mx-host": [
					"mail.mox.example"
				]
			},
			"summary": {
				"total-successful-session-count": 1,
				"total-failure-session-count": 0
			},
			"failure-details": []
		},
		{
			"policy": {
				"policy-type": "sts",
				"policy-string": [
					"version: STSv1",
					"mode: enforce",
					"max_age: 86400",
					"mx: mail.mox.example"
				],
				"policy-domain": "test.xmox.nl",
				"mx-host": [
					"mail.mox.example"
				]
			},
			"summary": {
				"total-successful-session-count": 1,
				"total-failure-session-count": 0
			},
			"failure-details": []
		}
	]
}
`

const reportUnknownJSON = `{
        "organization-name": "remote.example",
        "date-range": {
                "start-datetime": "2024-02-25T00:00:00Z",
                "end-datetime": "2024-02-25T23:59:59Z"
        },
        "contact-info": "postmaster@remote.example",
        "report-id": "20240225.test.xmox.nl@remote.example",
        "policies": [
                {
                        "policy": {
                                "policy-type": "tlsa",
                                "policy-string": [
                                        "3 1 1 206d5f55ecb9f8389bc57b5ba14716dd5b23d0834fd2c99fd402f0bda32e9523",
                                        "3 1 1 4201e4b741c746b62ff806c142158c35ecbbbd9ac56b6d791f760e272736f8d0"
                                ],
                                "policy-domain": "unknown.mox.example",
                                "mx-host": []
                        },
                        "summary": {
                                "total-successful-session-count": 1,
                                "total-failure-session-count": 0
                        },
                        "failure-details": []
                },
                {
                        "policy": {
                                "policy-type": "sts",
                                "policy-string": [
                                        "version: STSv1",
                                        "mode: enforce",
                                        "max_age: 86400",
                                        "mx: mail.mox.example"
                                ],
                                "policy-domain": "unknown.xmox.nl",
                                "mx-host": [
                                        "unknown.mox.example"
                                ]
                        },
                        "summary": {
                                "total-successful-session-count": 1,
                                "total-failure-session-count": 0
                        },
                        "failure-details": []
                }
        ]
}
`

func TestReport(t *testing.T) {
	setupDB(t)
	// Recognize as configured domain, with test.xmox.nl.
	mox.Conf.Dynamic.Domains["test2.xmox.nl"] = config.Domain{}

	files, err := os.ReadDir("../testdata/tlsreports")
	if err != nil {
		t.Fatalf("listing reports: %s", err)
	}
	for _, file := range files {
		f, err := os.Open("../testdata/tlsreports/" + file.Name())
		if err != nil {
			t.Fatalf("open %q: %s", file, err)
		}
		reportJSON, err := tlsrpt.ParseMessage(pkglog.Logger, f)
		f.Close()
		if err != nil {
			t.Fatalf("parsing TLSRPT from message %q: %s", file.Name(), err)
		}
		report := reportJSON.Convert()
		if err := AddReport(ctxbg, pkglog, dns.Domain{ASCII: "mox.example"}, "tlsrpt@mox.example", &report); err != nil {
			t.Fatalf("adding report to database: %s", err)
		}
	}

	reportJSON, err := tlsrpt.Parse(strings.NewReader(reportJSON))
	if err != nil {
		t.Fatalf("parsing report: %v", err)
	}
	report := reportJSON.Convert()
	if err := AddReport(ctxbg, pkglog, dns.Domain{ASCII: "company-y.example"}, "tlsrpt@company-y.example", &report); err != nil {
		t.Fatalf("adding report to database: %s", err)
	}

	// Counts from the sender can be negative: they must not make the metrics panic.
	negJSON, err := tlsrpt.Parse(strings.NewReader(`{"organization-name":"Example","date-range":{"start-datetime":"2015-04-01T00:00:00Z","end-datetime":"2015-04-01T23:59:59Z"},"contact-info":"tlsrpt@negative.example","report-id":"neg","policies":[{"policy":{"policy-type":"no-policy-found","policy-domain":"test.xmox.nl"},"summary":{"total-successful-session-count":-1,"total-failure-session-count":-1},"failure-details":[{"result-type":"starttls-not-supported","failed-session-count":-1}]}]}`))
	if err != nil {
		t.Fatalf("parsing report with negative counts: %v", err)
	}
	negReport := negJSON.Convert()
	if err := AddReport(ctxbg, pkglog, dns.Domain{ASCII: "negative.example"}, "tlsrpt@negative.example", &negReport); err != nil {
		t.Fatalf("adding report with negative counts: %v", err)
	}

	records, err := Records(ctxbg)
	if err != nil {
		t.Fatalf("fetching records: %s", err)
	}
	for _, r := range records {
		if r.FromDomain != "company-y.example" {
			continue
		}
		if !reflect.DeepEqual(r.Report, report) {
			t.Fatalf("report, got %#v, expected %#v", r.Report, report)
		}
		if _, err := RecordID(ctxbg, r.ID); err != nil {
			t.Fatalf("get record by id: %v", err)
		}
	}

	start, _ := time.Parse(time.RFC3339, "2016-04-01T00:00:00Z")
	end, _ := time.Parse(time.RFC3339, "2016-04-01T23:59:59Z")
	records = nil
	err = RecordsPeriodDomain(ctxbg, start, end, dns.Domain{ASCII: "test.xmox.nl"}, func(r Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil || len(records) != 1 {
		t.Fatalf("got err %v, records %#v, expected no error with 1 record", err, records)
	}

	// Add report with multiple recipient domains.
	reportJSON, err = tlsrpt.Parse(strings.NewReader(reportMultipleJSON))
	if err != nil {
		t.Fatalf("parsing report: %v", err)
	}
	report = reportJSON.Convert()
	if err := AddReport(ctxbg, pkglog, dns.Domain{ASCII: "remote.example"}, "postmaster@remote.example", &report); err != nil {
		t.Errorf("adding report to database: %s", err)
	}

	// Add report with mixed host and domain policies. The unknown domain is ignored.
	reportJSON, err = tlsrpt.Parse(strings.NewReader(reportMixedJSON))
	if err != nil {
		t.Fatalf("parsing report: %v", err)
	}
	report = reportJSON.Convert()
	if err := AddReport(ctxbg, pkglog, dns.Domain{ASCII: "remote.example"}, "postmaster@remote.example", &report); err != nil {
		t.Errorf("adding report to database: %s", err)
	}

	// All unknown domains in report should cause error.
	reportJSON, err = tlsrpt.Parse(strings.NewReader(reportUnknownJSON))
	if err != nil {
		t.Fatalf("parsing report: %v", err)
	}
	report = reportJSON.Convert()
	if err := AddReport(ctxbg, pkglog, dns.Domain{ASCII: "remote.example"}, "postmaster@remote.example", &report); err == nil {
		t.Errorf("adding report with all unknown domains, expected error")
	}
}

// setupDB configures one domain, test.xmox.nl, and opens empty databases,
// removed when the test ends.
func setupDB(t *testing.T) {
	mox.Context = ctxbg
	mox.Shutdown, mox.ShutdownCancel = context.WithCancel(ctxbg)
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/tlsrpt/fake.conf")
	mox.Conf.Static.HostnameDomain = dns.Domain{ASCII: "mail.mox.example"}
	mox.Conf.Static.DataDir = "."
	mox.Conf.Dynamic.Domains = map[string]config.Domain{"test.xmox.nl": {}}

	dbpath := mox.DataDirPath("tlsrpt.db")
	os.MkdirAll(filepath.Dir(dbpath), 0770)
	os.Remove(dbpath)
	t.Cleanup(func() {
		Close()
		os.Remove(dbpath)
		os.Remove(mox.DataDirPath("tlsrptresult.db"))
	})
	if err := Init(); err != nil {
		t.Fatalf("init database: %s", err)
	}
}

// TestReportLimits checks the limits on reports from senders, which are stored
// outside any account's quota, and that a report is stored once per domain.
func TestReportLimits(t *testing.T) {
	setupDB(t)

	report := func(npolicies, nfailures int) *tlsrpt.Report {
		r := &tlsrpt.Report{}
		for range npolicies {
			r.Policies = append(r.Policies, tlsrpt.Result{Policy: tlsrpt.ResultPolicy{Type: tlsrpt.NoPolicyFound, Domain: "test.xmox.nl"}})
		}
		r.Policies[0].FailureDetails = make([]tlsrpt.FailureDetails, nfailures)
		return r
	}
	from := dns.Domain{ASCII: "sender.example"}
	add := func(r *tlsrpt.Report, from dns.Domain) error {
		return AddReport(ctxbg, pkglog, from, "tlsrpt@"+from.ASCII, r)
	}

	if err := add(report(maxReportPolicies+1, 0), from); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report with too many policies: got err %v, expected ErrReportLimit", err)
	}
	if err := add(report(1, maxReportFailureDetails+1), from); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report with too many failure details: got err %v, expected ErrReportLimit", err)
	}
	big := report(1, 0)
	big.Policies[0].Policy.String = []string{strings.Repeat("x", reportday.MaxReportSize)}
	if err := add(big, from); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report over reportday.MaxReportSize: got err %v, expected ErrReportLimit", err)
	}
	// Three policies for one domain: stored once. A copy of the whole report per
	// policy made a report of N policies take N times its size.
	if err := add(report(3, 0), from); err != nil {
		t.Fatalf("add report: %v", err)
	}
	if records, err := Records(ctxbg); err != nil || len(records) != 1 {
		t.Fatalf("report with 3 policies for one domain: got %d records, err %v, expected 1", len(records), err)
	}
	// Subdomains count for their organizational domain.
	for i := 1; i < maxReportsPerDay; i++ {
		if err := add(report(1, 0), dns.Domain{ASCII: fmt.Sprintf("s%d.sender.example", i)}); err != nil {
			t.Fatalf("report within daily limit: %v", err)
		}
	}
	if err := add(report(1, 0), from); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report over daily limit: got err %v, expected ErrReportLimit", err)
	}
	if err := add(report(1, 0), dns.Domain{ASCII: "other.example"}); err != nil {
		t.Fatalf("report from other sender: %v", err)
	}

	// All senders together store at most maxRecordsPerDay reports a day, each sender
	// within its own limits. 101 are stored above.
	for i := maxReportsPerDay + 1; i < maxRecordsPerDay-1; i++ {
		if err := add(report(1, 0), dns.Domain{ASCII: fmt.Sprintf("sender%d.example", i)}); err != nil {
			t.Fatalf("report within limit for all senders: %v", err)
		}
	}
	// One left: a report stored for two of our domains would pass the limit.
	two := report(2, 0)
	two.Policies[1].Policy.Domain = mox.Conf.Static.HostnameDomain.ASCII
	if err := add(two, dns.Domain{ASCII: "two.example"}); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report for two domains with one left: got err %v, expected ErrReportLimit", err)
	}
	if err := add(report(1, 0), dns.Domain{ASCII: "last.example"}); err != nil {
		t.Fatalf("last report within limit for all senders: %v", err)
	}
	// Not counted in the metrics: the limits would not bound those counts.
	refused := report(1, 1)
	refused.Policies[0].FailureDetails[0] = tlsrpt.FailureDetails{ResultType: tlsrpt.ResultDANERequired, FailedSessionCount: 1 << 40}
	if err := add(refused, dns.Domain{ASCII: "new.example"}); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("report over limit for all senders: got err %v, expected ErrReportLimit", err)
	}
	var m dto.Metric
	if err := metricSession.WithLabelValues(string(tlsrpt.ResultDANERequired)).Write(&m); err != nil {
		t.Fatalf("reading metric: %v", err)
	} else if n := m.Counter.GetValue(); n >= 1<<40 {
		t.Fatalf("refused report counted in metrics, got %v", n)
	}
}

// The limit per sender reads only the past day's reports of that sender: reports
// are kept forever, and reading all of a sender's would take longer every year.
func TestReportLimitIndex(t *testing.T) {
	setupDB(t)

	const nold = 50
	for range nold {
		r := Record{Domain: "test.xmox.nl", FromDomain: "sender.example", FromOrgDomain: "sender.example", Added: time.Now().Add(-48 * time.Hour)}
		if err := ReportDB.Insert(ctxbg, &r); err != nil {
			t.Fatalf("insert old report: %v", err)
		}
	}
	before := ReportDB.Stats()
	r := &tlsrpt.Report{Policies: []tlsrpt.Result{{Policy: tlsrpt.ResultPolicy{Type: tlsrpt.NoPolicyFound, Domain: "test.xmox.nl"}}}}
	if err := AddReport(ctxbg, pkglog, dns.Domain{ASCII: "sender.example"}, "tlsrpt@sender.example", r); err != nil {
		t.Fatalf("add report: %v", err)
	}
	after := ReportDB.Stats()
	if n := after.Records.Get - before.Records.Get; n >= nold {
		t.Fatalf("adding a report read %d records, expected fewer than the %d old reports", n, nold)
	}
}
