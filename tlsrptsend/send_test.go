package tlsrptsend

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/moxio"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/tlsrpt"
	"github.com/dwlfrth/muxx/tlsrptdb"
	"slices"
)

var ctxbg = context.Background()

func tcheckf(t *testing.T, err error, format string, args ...any) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", fmt.Sprintf(format, args...), err)
	}
}

func tcompare(t *testing.T, got, expect any) {
	t.Helper()
	if !reflect.DeepEqual(got, expect) {
		t.Fatalf("got:\n%v\nexpected:\n%v", got, expect)
	}
}

func TestSendReports(t *testing.T) {
	os.RemoveAll("../testdata/tlsrptsend/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/tlsrptsend/mox.conf")
	mox.MustLoadConfig(true, false)

	err := tlsrptdb.Init()
	tcheckf(t, err, "init database")
	defer tlsrptdb.Close()

	db := tlsrptdb.ResultDB

	resolver := dns.MockResolver{
		TXT: map[string][]string{
			"_smtp._tls.xn--74h.example.": {
				"v=TLSRPTv1; rua=mailto:tlsreports@xn--74h.example,https://ignored.example/",
			},
			"_smtp._tls.mailhost.xn--74h.example.": {
				"v=TLSRPTv1; rua=mailto:tlsreports1@mailhost.xn--74h.example,mailto:tlsreports2@mailhost.xn--74h.example; rua=mailto:tlsreports3@mailhost.xn--74h.example",
			},
			"_smtp._tls.noreport.example.": {
				"v=TLSRPTv1; rua=mailto:tlsreports@noreport.example",
			},
			"_smtp._tls.mailhost.norua.example.": {
				"v=TLSRPTv1;",
			},
		},
	}

	endUTC := midnightUTC(time.Now())
	dayUTC := endUTC.Add(-12 * time.Hour).Format("20060102")

	tlsResults := []tlsrptdb.TLSResult{
		// For report1 below.
		{
			PolicyDomain:    "☺.example",
			DayUTC:          dayUTC,
			RecipientDomain: "☺.example",
			IsHost:          false,
			SendReport:      true,
			Results: []tlsrpt.Result{
				{
					Policy: tlsrpt.ResultPolicy{
						Type:   tlsrpt.STS,
						Domain: "xn--74h.example",
						String: []string{"... mtasts policy ..."},
						MXHost: []string{"*.xn--74h.example"},
					},
					Summary: tlsrpt.Summary{
						TotalSuccessfulSessionCount: 10,
						TotalFailureSessionCount:    3,
					},
					FailureDetails: []tlsrpt.FailureDetails{
						{
							ResultType:          tlsrpt.ResultCertificateExpired,
							SendingMTAIP:        "1.2.3.4",
							ReceivingMXHostname: "mailhost.xn--74h.example",
							ReceivingMXHelo:     "mailhost.xn--74h.example",
							ReceivingIP:         "4.3.2.1",
							FailedSessionCount:  3,
						},
					},
				},
			},
		},

		// For report2 below.
		{
			PolicyDomain:    "mailhost.☺.example",
			DayUTC:          dayUTC,
			RecipientDomain: "☺.example",
			IsHost:          true,
			SendReport:      false, // Would be ignored if on its own, but we have another result for this policy domain.
			Results: []tlsrpt.Result{
				{
					Policy: tlsrpt.ResultPolicy{
						Type:   tlsrpt.TLSA,
						Domain: "mailhost.xn--74h.example",
						String: []string{"... tlsa record ..."},
					},
					Summary: tlsrpt.Summary{
						TotalSuccessfulSessionCount: 10,
						TotalFailureSessionCount:    1,
					},
					FailureDetails: []tlsrpt.FailureDetails{
						{
							ResultType:          tlsrpt.ResultValidationFailure,
							SendingMTAIP:        "1.2.3.4",
							ReceivingMXHostname: "mailhost.xn--74h.example",
							ReceivingMXHelo:     "mailhost.xn--74h.example",
							ReceivingIP:         "4.3.2.1",
							FailedSessionCount:  1,
							FailureReasonCode:   "dns-extended-error-7-signature-expired",
						},
					},
				},
			},
		},
		{
			PolicyDomain:    "mailhost.☺.example",
			DayUTC:          dayUTC,
			RecipientDomain: "sharedsender.example",
			IsHost:          true,
			SendReport:      true, // Causes previous result to be included in this report.
			Results: []tlsrpt.Result{
				{
					Policy: tlsrpt.ResultPolicy{
						Type:   tlsrpt.TLSA,
						Domain: "mailhost.xn--74h.example",
						String: []string{"... tlsa record ..."},
					},
					Summary: tlsrpt.Summary{
						TotalSuccessfulSessionCount: 10,
						TotalFailureSessionCount:    1,
					},
					FailureDetails: []tlsrpt.FailureDetails{
						{
							ResultType:          tlsrpt.ResultValidationFailure,
							SendingMTAIP:        "1.2.3.4",
							ReceivingMXHostname: "mailhost.xn--74h.example",
							ReceivingMXHelo:     "mailhost.xn--74h.example",
							ReceivingIP:         "4.3.2.1",
							FailedSessionCount:  1,
							FailureReasonCode:   "dns-extended-error-7-signature-expired",
						},
					},
				},
			},
		},

		// No report due to SendReport false.
		{
			PolicyDomain:    "mailhost.noreport.example",
			DayUTC:          dayUTC,
			RecipientDomain: "noreport.example",
			IsHost:          true,
			SendReport:      false, // No report.
			Results: []tlsrpt.Result{
				{
					Policy: tlsrpt.ResultPolicy{
						Type:   tlsrpt.NoPolicyFound,
						Domain: "mailhost.noreport.example",
					},
					Summary: tlsrpt.Summary{
						TotalSuccessfulSessionCount: 2,
						TotalFailureSessionCount:    1,
					},
				},
			},
		},

		// No report due to no mailto rua.
		{
			PolicyDomain:    "mailhost.norua.example",
			DayUTC:          dayUTC,
			RecipientDomain: "norua.example",
			IsHost:          true,
			SendReport:      false, // No report.
			Results: []tlsrpt.Result{
				{
					Policy: tlsrpt.ResultPolicy{
						Type:   tlsrpt.NoPolicyFound,
						Domain: "mailhost.norua.example",
					},
					Summary: tlsrpt.Summary{
						TotalSuccessfulSessionCount: 2,
						TotalFailureSessionCount:    1,
					},
				},
			},
		},

		// No report due to no TLSRPT record.
		{
			PolicyDomain:    "mailhost.notlsrpt.example",
			DayUTC:          dayUTC,
			RecipientDomain: "notlsrpt.example",
			IsHost:          true,
			SendReport:      true,
			Results: []tlsrpt.Result{
				{
					Policy: tlsrpt.ResultPolicy{
						Type:   tlsrpt.NoPolicyFound,
						Domain: "mailhost.notlsrpt.example",
					},
					Summary: tlsrpt.Summary{
						TotalSuccessfulSessionCount: 2,
						TotalFailureSessionCount:    1,
					},
				},
			},
		},
	}

	report1 := tlsrpt.Report{
		OrganizationName: "mox.example",
		DateRange: tlsrpt.TLSRPTDateRange{
			Start: endUTC.Add(-24 * time.Hour),
			End:   endUTC.Add(-time.Second),
		},
		ContactInfo: "postmaster@mox.example",
		ReportID:    endUTC.Add(-12*time.Hour).Format("20060102") + ".xn--74h.example@mox.example",
		Policies: []tlsrpt.Result{
			{
				Policy: tlsrpt.ResultPolicy{
					Type:   tlsrpt.STS,
					Domain: "xn--74h.example",
					String: []string{"... mtasts policy ..."},
					MXHost: []string{"*.xn--74h.example"},
				},
				Summary: tlsrpt.Summary{
					TotalSuccessfulSessionCount: 10,
					TotalFailureSessionCount:    3,
				},
				FailureDetails: []tlsrpt.FailureDetails{
					{
						ResultType:          tlsrpt.ResultCertificateExpired,
						SendingMTAIP:        "1.2.3.4",
						ReceivingMXHostname: "mailhost.xn--74h.example",
						ReceivingMXHelo:     "mailhost.xn--74h.example",
						ReceivingIP:         "4.3.2.1",
						FailedSessionCount:  3,
					},
				},
			},
			// Includes reports about MX target, for DANE policies.
			{
				Policy: tlsrpt.ResultPolicy{
					Type:   tlsrpt.TLSA,
					Domain: "mailhost.xn--74h.example",
					String: []string{"... tlsa record ..."},
				},
				Summary: tlsrpt.Summary{
					TotalSuccessfulSessionCount: 10,
					TotalFailureSessionCount:    1,
				},
				FailureDetails: []tlsrpt.FailureDetails{
					{
						ResultType:          tlsrpt.ResultValidationFailure,
						SendingMTAIP:        "1.2.3.4",
						ReceivingMXHostname: "mailhost.xn--74h.example",
						ReceivingMXHelo:     "mailhost.xn--74h.example",
						ReceivingIP:         "4.3.2.1",
						FailedSessionCount:  1,
						FailureReasonCode:   "dns-extended-error-7-signature-expired",
					},
				},
			},
		},
	}
	report2 := tlsrpt.Report{
		OrganizationName: "mox.example",
		DateRange: tlsrpt.TLSRPTDateRange{
			Start: endUTC.Add(-24 * time.Hour),
			End:   endUTC.Add(-time.Second),
		},
		ContactInfo: "postmaster@mox.example",
		ReportID:    endUTC.Add(-12*time.Hour).Format("20060102") + ".mailhost.xn--74h.example@mox.example",
		Policies: []tlsrpt.Result{
			// The MX target policies are per-recipient domain, so the MX operator can see the
			// affected recipient domains.
			{
				Policy: tlsrpt.ResultPolicy{
					Type:   tlsrpt.TLSA,
					Domain: "sharedsender.example", // Recipient domain.
					String: []string{"... tlsa record ..."},
					MXHost: []string{"mailhost.xn--74h.example"}, // Original policy domain.
				},
				Summary: tlsrpt.Summary{
					TotalSuccessfulSessionCount: 10,
					TotalFailureSessionCount:    1,
				},
				FailureDetails: []tlsrpt.FailureDetails{
					{
						ResultType:          tlsrpt.ResultValidationFailure,
						SendingMTAIP:        "1.2.3.4",
						ReceivingMXHostname: "mailhost.xn--74h.example",
						ReceivingMXHelo:     "mailhost.xn--74h.example",
						ReceivingIP:         "4.3.2.1",
						FailedSessionCount:  1,
						FailureReasonCode:   "dns-extended-error-7-signature-expired",
					},
				},
			},
			{
				Policy: tlsrpt.ResultPolicy{
					Type:   tlsrpt.TLSA,
					Domain: "xn--74h.example", // Recipient domain.
					String: []string{"... tlsa record ..."},
					MXHost: []string{"mailhost.xn--74h.example"}, // Original policy domain.
				},
				Summary: tlsrpt.Summary{
					TotalSuccessfulSessionCount: 10,
					TotalFailureSessionCount:    1,
				},
				FailureDetails: []tlsrpt.FailureDetails{
					{
						ResultType:          tlsrpt.ResultValidationFailure,
						SendingMTAIP:        "1.2.3.4",
						ReceivingMXHostname: "mailhost.xn--74h.example",
						ReceivingMXHelo:     "mailhost.xn--74h.example",
						ReceivingIP:         "4.3.2.1",
						FailedSessionCount:  1,
						FailureReasonCode:   "dns-extended-error-7-signature-expired",
					},
				},
			},
		},
	}
	report3 := tlsrpt.Report{
		OrganizationName: "mox.example",
		DateRange: tlsrpt.TLSRPTDateRange{
			Start: endUTC.Add(-24 * time.Hour),
			End:   endUTC.Add(-time.Second),
		},
		ContactInfo: "postmaster@mox.example",
		ReportID:    endUTC.Add(-12*time.Hour).Format("20060102") + ".mailhost.xn--74h.example@mox.example",
		Policies: []tlsrpt.Result{
			// The MX target policies are per-recipient domain, so the MX operator can see the
			// affected recipient domains.
			{
				Policy: tlsrpt.ResultPolicy{
					Type:   tlsrpt.TLSA,
					Domain: "sharedsender.example", // Recipient domain.
					String: []string{"... tlsa record ..."},
					MXHost: []string{"mailhost.xn--74h.example"}, // Original policy domain.
				},
				Summary: tlsrpt.Summary{
					TotalSuccessfulSessionCount: 10,
					TotalFailureSessionCount:    1,
				},
				FailureDetails: []tlsrpt.FailureDetails{
					{
						ResultType:          tlsrpt.ResultValidationFailure,
						SendingMTAIP:        "1.2.3.4",
						ReceivingMXHostname: "mailhost.xn--74h.example",
						ReceivingMXHelo:     "mailhost.xn--74h.example",
						ReceivingIP:         "4.3.2.1",
						FailedSessionCount:  1,
						FailureReasonCode:   "dns-extended-error-7-signature-expired",
					},
				},
			},
		},
	}

	// Set a timeUntil that we steplock and that causes the actual sleep to return
	// immediately when we want to.
	wait := make(chan struct{})
	step := make(chan time.Duration)
	jitteredTimeUntil = func(_ time.Time) time.Duration {
		wait <- struct{}{}
		return <-step
	}

	sleepBetween = func(ctx context.Context, d time.Duration) (ctxDone bool) { return false }

	test := func(results []tlsrptdb.TLSResult, expReports map[string][]tlsrpt.Report) {
		t.Helper()

		mox.Shutdown, mox.ShutdownCancel = context.WithCancel(ctxbg)

		for _, r := range results {
			err := db.Insert(ctxbg, &r)
			tcheckf(t, err, "inserting tlsresult")
		}

		haveReports := map[string][]tlsrpt.Report{}

		var mutex sync.Mutex

		var index int
		queueAdd = func(ctx context.Context, log mlog.Log, senderAccount string, msgFile *os.File, qml ...queue.Msg) error {
			if len(qml) != 1 {
				return fmt.Errorf("queued %d messages, expect 1", len(qml))
			}

			mutex.Lock()
			defer mutex.Unlock()

			// Read message file. Also write copy to disk for inspection.
			buf, err := io.ReadAll(&moxio.AtReader{R: msgFile})
			tcheckf(t, err, "read report message")
			p := fmt.Sprintf("../testdata/tlsrptsend/data/report%d.eml", index)
			index++
			err = os.WriteFile(p, slices.Concat(qml[0].MsgPrefix, buf), 0600)
			tcheckf(t, err, "write report message")

			reportJSON, err := tlsrpt.ParseMessage(log.Logger, msgFile)
			tcheckf(t, err, "parsing generated report message")

			addr := qml[0].Recipient().String()
			haveReports[addr] = append(haveReports[addr], reportJSON.Convert())

			return nil
		}

		Start(resolver)
		// Run first loop.
		<-wait
		step <- 0
		<-wait

		tcompare(t, haveReports, expReports)

		// Second loop. Evaluations cleaned, should not result in report messages.
		haveReports = map[string][]tlsrpt.Report{}
		step <- 0
		<-wait
		tcompare(t, haveReports, map[string][]tlsrpt.Report{})

		// Caus Start to stop.
		mox.ShutdownCancel()
		step <- time.Minute

		leftover, err := bstore.QueryDB[tlsrptdb.TLSResult](ctxbg, db).List()
		tcheckf(t, err, "querying database")
		if len(leftover) != 0 {
			t.Fatalf("leftover results in database after sending reports: %v", leftover)
		}
		_, err = bstore.QueryDB[tlsrptdb.TLSResult](ctxbg, db).Delete()
		tcheckf(t, err, "cleaning from database")
	}

	// Multiple results, some are combined into a single report, another result
	// generates a separate report to multiple rua's, and the last don't send a report.
	test(tlsResults, map[string][]tlsrpt.Report{
		"tlsreports@xn--74h.example":           {report1},
		"tlsreports1@mailhost.xn--74h.example": {report2},
		"tlsreports2@mailhost.xn--74h.example": {report2},
		"tlsreports3@mailhost.xn--74h.example": {report2},
	})

	// If MX target has same reporting addresses as recipient domain, only recipient
	// domain should get a report.
	resolver.TXT["_smtp._tls.mailhost.xn--74h.example."] = []string{"v=TLSRPTv1; rua=mailto:tlsreports@xn--74h.example"}
	test(tlsResults[:2], map[string][]tlsrpt.Report{
		"tlsreports@xn--74h.example": {report1},
	})

	resolver.TXT["_smtp._tls.sharedsender.example."] = []string{"v=TLSRPTv1; rua=mailto:tlsreports@xn--74h.example"}
	test(tlsResults, map[string][]tlsrpt.Report{
		"tlsreports@xn--74h.example": {report1, report3},
	})

	// Suppressed addresses don't get a report.
	resolver.TXT["_smtp._tls.mailhost.xn--74h.example."] = []string{"v=TLSRPTv1; rua=mailto:tlsreports1@mailhost.xn--74h.example,mailto:tlsreports2@mailhost.xn--74h.example; rua=mailto:tlsreports3@mailhost.xn--74h.example"}
	db.Insert(ctxbg,
		&tlsrptdb.SuppressAddress{ReportingAddress: "tlsreports@xn--74h.example", Until: time.Now().Add(-time.Minute)},                  // Expired, so ignored.
		&tlsrptdb.SuppressAddress{ReportingAddress: "tlsreports1@mailhost.xn--74h.example", Until: time.Now().Add(time.Minute)},         // Still valid.
		&tlsrptdb.SuppressAddress{ReportingAddress: "tlsreports3@mailhost.xn--74h.example", Until: time.Now().Add(31 * 24 * time.Hour)}, // Still valid.
	)
	test(tlsResults, map[string][]tlsrpt.Report{
		"tlsreports@xn--74h.example":           {report1},
		"tlsreports2@mailhost.xn--74h.example": {report2},
	})

	// Make reports success-only, ensuring we don't get a report anymore.
	for i := range tlsResults {
		for j := range tlsResults[i].Results {
			tlsResults[i].Results[j].Summary.TotalFailureSessionCount = 0
			tlsResults[i].Results[j].FailureDetails = nil
		}
	}
	test(tlsResults, map[string][]tlsrpt.Report{})

	// But when we want to send report for all-successful connections, we get reports again.
	mox.Conf.Static.OutgoingTLSReportsForAllSuccess = true
	for _, report := range []*tlsrpt.Report{&report1, &report2} {
		for i := range report.Policies {
			report.Policies[i].Summary.TotalFailureSessionCount = 0
			report.Policies[i].FailureDetails = nil
		}
	}
	test(tlsResults, map[string][]tlsrpt.Report{
		"tlsreports@xn--74h.example":           {report1},
		"tlsreports2@mailhost.xn--74h.example": {report2},
	})

	// The domain the mail host is in has an external MX: its postmaster address
	// receives email elsewhere, and no other domain is configured, so no reports.
	dom := mox.Conf.Dynamic.Domains["mox.example"]
	dom.ExternalMX = true
	mox.Conf.Dynamic.Domains["mox.example"] = dom
	test(tlsResults, map[string][]tlsrpt.Report{})
}

// After a temporary DNS error the results are kept, and sent the next day in a
// report about their own day.
func TestSendReportsRetry(t *testing.T) {
	os.RemoveAll("../testdata/tlsrptsend/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/tlsrptsend/mox.conf")
	mox.MustLoadConfig(true, false)
	err := tlsrptdb.Init()
	tcheckf(t, err, "init database")
	defer tlsrptdb.Close()
	origQueueAdd, origSleep := queueAdd, sleepBetween
	defer func() { queueAdd, sleepBetween = origQueueAdd, origSleep }()
	sleepBetween = func(ctx context.Context, between time.Duration) (ctxDone bool) { return false }

	add := func(dayUTC string) {
		t.Helper()
		err := tlsrptdb.ResultDB.Insert(ctxbg, &tlsrptdb.TLSResult{
			PolicyDomain:    "remote.example",
			DayUTC:          dayUTC,
			RecipientDomain: "remote.example",
			SendReport:      true,
			Results: []tlsrpt.Result{{
				Policy:  tlsrpt.ResultPolicy{Type: tlsrpt.NoPolicyFound, Domain: "remote.example"},
				Summary: tlsrpt.Summary{TotalFailureSessionCount: 1},
			}},
		})
		tcheckf(t, err, "insert result")
	}
	var mutex sync.Mutex
	days := map[string]string{}
	queueAdd = func(ctx context.Context, log mlog.Log, senderAccount string, msgFile *os.File, qml ...queue.Msg) error {
		mutex.Lock()
		defer mutex.Unlock()
		r, err := tlsrpt.ParseMessage(log.Logger, msgFile)
		if err != nil {
			return err
		}
		days[r.DateRange.Start.UTC().Format(time.RFC3339)] = r.ReportID
		return nil
	}

	resolver := dns.MockResolver{
		TXT:  map[string][]string{"_smtp._tls.remote.example.": {"v=TLSRPTv1; rua=mailto:☺@remote.example"}},
		Fail: []string{"txt _smtp._tls.remote.example."},
	}
	log := mlog.New("tlsrptsend", nil)
	add("20240101")
	err = sendReports(ctxbg, log, resolver, tlsrptdb.ResultDB, "20240101")
	tcheckf(t, err, "send reports")
	tcompare(t, days, map[string]string{})

	resolver.Fail = nil
	add("20240102")
	err = sendReports(ctxbg, log, resolver, tlsrptdb.ResultDB, "20240102")
	tcheckf(t, err, "send reports")
	tcompare(t, days, map[string]string{
		"2024-01-01T00:00:00Z": "20240101.remote.example@mox.example",
		"2024-01-02T00:00:00Z": "20240102.remote.example@mox.example",
	})
	n, err := bstore.QueryDB[tlsrptdb.TLSResult](ctxbg, tlsrptdb.ResultDB).Count()
	tcheckf(t, err, "count results")
	tcompare(t, n, 0)
}

// After a stop during the nightly run the results stay, and the run is done again
// after the start: a report that was queued is not sent again, to a recipient
// domain or to an MX host with its own policy.
func TestSendReportsShutdown(t *testing.T) {
	os.RemoveAll("../testdata/tlsrptsend/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/tlsrptsend/mox.conf")
	mox.MustLoadConfig(true, false)
	err := tlsrptdb.Init()
	tcheckf(t, err, "init database")
	defer tlsrptdb.Close()
	origQueueAdd, origSleep := queueAdd, sleepBetween
	defer func() { queueAdd, sleepBetween = origQueueAdd, origSleep }()
	sleepBetween = func(ctx context.Context, between time.Duration) (ctxDone bool) { return ctx.Err() != nil }

	resolver := dns.MockResolver{
		TXT: map[string][]string{
			"_smtp._tls.remote.example.":    {"v=TLSRPTv1; rua=mailto:rcptdom@remote.example"},
			"_smtp._tls.mx.remote.example.": {"v=TLSRPTv1; rua=mailto:host@mx.remote.example"},
		},
	}
	log := mlog.New("tlsrptsend", nil)

	// The stop comes right after the report to stopAfter is queued.
	for _, stopAfter := range []string{"rcptdom@remote.example", "host@mx.remote.example"} {
		for _, r := range []tlsrptdb.TLSResult{
			{
				PolicyDomain: "remote.example", DayUTC: "20240101", RecipientDomain: "remote.example", SendReport: true,
				Results: []tlsrpt.Result{{
					Policy:  tlsrpt.ResultPolicy{Type: tlsrpt.NoPolicyFound, Domain: "remote.example"},
					Summary: tlsrpt.Summary{TotalFailureSessionCount: 1},
				}},
			},
			{
				PolicyDomain: "mx.remote.example", DayUTC: "20240101", RecipientDomain: "remote.example", IsHost: true, SendReport: true,
				Results: []tlsrpt.Result{{
					Policy:  tlsrpt.ResultPolicy{Type: tlsrpt.TLSA, Domain: "mx.remote.example"},
					Summary: tlsrpt.Summary{TotalFailureSessionCount: 1},
				}},
			},
		} {
			err := tlsrptdb.ResultDB.Insert(ctxbg, &r)
			tcheckf(t, err, "insert result")
		}

		ctx, cancel := context.WithCancel(ctxbg)
		var mutex sync.Mutex
		counts := map[string]int{}
		queueAdd = func(ctx context.Context, log mlog.Log, senderAccount string, msgFile *os.File, qml ...queue.Msg) error {
			if err := ctx.Err(); err != nil {
				return err // As queue.Add.
			}
			mutex.Lock()
			defer mutex.Unlock()
			rcpt := qml[0].Recipient().XString(true)
			counts[rcpt]++
			if rcpt == stopAfter {
				cancel()
			}
			return nil
		}
		err := sendReports(ctx, log, resolver, tlsrptdb.ResultDB, "20240101")
		tcheckf(t, err, "send reports with stop")
		tcompare(t, counts[stopAfter], 1)

		err = sendReports(ctxbg, log, resolver, tlsrptdb.ResultDB, "20240101")
		tcheckf(t, err, "send reports after start")
		tcompare(t, counts, map[string]int{"rcptdom@remote.example": 1, "host@mx.remote.example": 1})
		n, err := bstore.QueryDB[tlsrptdb.TLSResult](ctxbg, tlsrptdb.ResultDB).Count()
		tcheckf(t, err, "count results")
		tcompare(t, n, 0)
	}
}
