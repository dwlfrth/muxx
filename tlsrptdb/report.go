// Package tlsrptdb stores reports from "SMTP TLS Reporting" in its database.
package tlsrptdb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/publicsuffix"
	"github.com/dwlfrth/muxx/reportday"
	"github.com/dwlfrth/muxx/tlsrpt"
)

var (
	metricSession = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "muxx_tlsrptdb_session_total",
			Help: "Number of sessions, both success and known result types.",
		},
		[]string{"type"}, // Known result types, and "success"
	)

	knownResultTypes = map[tlsrpt.ResultType]struct{}{
		tlsrpt.ResultSTARTTLSNotSupported:    {},
		tlsrpt.ResultCertificateHostMismatch: {},
		tlsrpt.ResultCertificateExpired:      {},
		tlsrpt.ResultTLSAInvalid:             {},
		tlsrpt.ResultDNSSECInvalid:           {},
		tlsrpt.ResultDANERequired:            {},
		tlsrpt.ResultCertificateNotTrusted:   {},
		tlsrpt.ResultSTSPolicyInvalid:        {},
		tlsrpt.ResultSTSWebPKIInvalid:        {},
		tlsrpt.ResultValidationFailure:       {},
		tlsrpt.ResultSTSPolicyFetch:          {},
	}
)

// Record is a TLS report as a database record, including information
// about the sender.
type Record struct {
	ID         int64
	Domain     string `bstore:"index"` // Policy domain to which the TLS report applies. Unicode.
	FromDomain string
	// Organizational domain of FromDomain, for the limit on reports per sender.
	// Empty for reports added before the limit.
	FromOrgDomain string `bstore:"index FromOrgDomain+Added"`
	// When the report was added. Zero for reports added before the limit.
	Added      time.Time `bstore:"default now"`
	MailFrom   string
	HostReport bool // Report for host TLSRPT record, as opposed to domain TLSRPT record.
	Report     tlsrpt.Report
}

// ErrReportLimit is returned by AddReport for a report over one of the limits on
// reports from senders.
var ErrReportLimit = errors.New("tls report over limit")

// Limits on reports from senders: anyone with a DKIM-signed domain can send
// reports about our domains, and they are stored outside any account's quota.
// Their size is limited by reportday.
const (
	// Reporters send a policy per policy domain and MX host, and a failure detail
	// per kind of failure and sending address.
	maxReportPolicies       = 100
	maxReportFailureDetails = 1000
	// Per organizational domain of the sender. Reporters send a report per day for
	// each of our domains.
	maxReportsPerDay = 100
	// For all senders together, per UTC day: anyone can register domains, so the
	// limits per sender do not bound the total.
	maxRecordsPerDay = 1000
)

// AddReport adds a TLS report to the database.
//
// The report should have come in over SMTP, with a DKIM-validated
// verifiedFromDomain. Using HTTPS for reports is not recommended as there is no
// authentication on the reports origin.
//
// Only reports for known domains are added to the database. Unknown domains are
// ignored without causing an error, unless no known domain was found in the report
// at all.
//
// Prometheus metrics are updated only for configured domains, once the report is
// stored.
func AddReport(ctx context.Context, log mlog.Log, verifiedFromDomain dns.Domain, mailFrom string, r *tlsrpt.Report) error {
	if len(r.Policies) == 0 {
		return fmt.Errorf("no policies in report")
	}
	if len(r.Policies) > maxReportPolicies {
		return fmt.Errorf("%w: %d policies, more than %d", ErrReportLimit, len(r.Policies), maxReportPolicies)
	}
	var nfailures int
	for _, p := range r.Policies {
		nfailures += len(p.FailureDetails)
	}
	if nfailures > maxReportFailureDetails {
		return fmt.Errorf("%w: %d failure details, more than %d", ErrReportLimit, nfailures, maxReportFailureDetails)
	}

	size, err := reportday.Size(r, ErrReportLimit)
	if err != nil {
		return err
	}

	// The whole report is stored for each of our domains in it, once.
	var domains []dns.Domain
	var known []tlsrpt.Result // Policies for our domains, for metrics.
	for _, p := range r.Policies {
		d, err := dns.ParseDomain(p.Policy.Domain)
		if err != nil {
			return fmt.Errorf("invalid domain %q in tls report: %v", p.Policy.Domain, err)
		}

		if _, ok := mox.Conf.Domain(d); !ok && d != mox.Conf.Static.HostnameDomain {
			log.Info("unknown host/recipient policy domain in tls report, not storing", slog.Any("domain", d), slog.String("mailfrom", mailFrom))
			continue
		}
		known = append(known, p)
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return fmt.Errorf("no domains in report recognized")
	}

	org := publicsuffix.Lookup(ctx, log.Logger, verifiedFromDomain).Name()
	err = ReportDB.Write(ctx, func(tx *bstore.Tx) error {
		q := bstore.QueryTx[Record](tx)
		q.FilterNonzero(Record{FromOrgDomain: org})
		q.FilterGreater("Added", time.Now().Add(-24*time.Hour))
		if n, err := q.Count(); err != nil {
			return fmt.Errorf("counting recent reports from sender: %v", err)
		} else if n >= maxReportsPerDay {
			return fmt.Errorf("%w: more than %d reports from %s in past day", ErrReportLimit, maxReportsPerDay, org)
		}
		for _, d := range domains {
			record := Record{Domain: d.Name(), FromDomain: verifiedFromDomain.Name(), FromOrgDomain: org, MailFrom: mailFrom, HostReport: d == mox.Conf.Static.HostnameDomain, Report: *r}
			if err := tx.Insert(&record); err != nil {
				return fmt.Errorf("inserting report for domain: %w", err)
			}
		}
		// Counted once per domain the report is stored for.
		return reportday.Add(tx, len(domains), maxRecordsPerDay, int64(len(domains))*size, ErrReportLimit)
	})
	if err != nil {
		return err
	}

	for _, p := range known {
		// Counts come from the sender: a negative one would make the counter panic.
		if n := p.Summary.TotalSuccessfulSessionCount; n > 0 {
			metricSession.WithLabelValues("success").Add(float64(n))
		}
		for _, f := range p.FailureDetails {
			result := "other"
			if _, ok := knownResultTypes[f.ResultType]; ok {
				result = string(f.ResultType)
			}
			if f.FailedSessionCount > 0 {
				metricSession.WithLabelValues(result).Add(float64(f.FailedSessionCount))
			}
		}
	}
	return nil
}

// Records returns all TLS reports in the database.
func Records(ctx context.Context) ([]Record, error) {
	return bstore.QueryDB[Record](ctx, ReportDB).List()
}

// RecordID returns the report for the ID.
func RecordID(ctx context.Context, id int64) (Record, error) {
	e := Record{ID: id}
	err := ReportDB.Get(ctx, &e)
	return e, err
}

// RecordsPeriodDomain calls fn for each report starting or ending between start and
// end, most recently added first, for the given policy domain, or all domains if
// zero. It stops without error when fn returns bstore.StopForEach. Reports are not
// returned as a list: a month of them can take gigabytes of memory.
func RecordsPeriodDomain(ctx context.Context, start, end time.Time, policyDomain dns.Domain, fn func(r Record) error) error {
	q := bstore.QueryDB[Record](ctx, ReportDB)
	var zerodom dns.Domain
	if policyDomain != zerodom {
		q.FilterNonzero(Record{Domain: policyDomain.Name()})
	}
	q.FilterFn(func(r Record) bool {
		dr := r.Report.DateRange
		return !dr.Start.Before(start) && dr.Start.Before(end) || dr.End.After(start) && !dr.End.After(end)
	})
	q.SortDesc("ID")
	return q.ForEach(fn)
}
