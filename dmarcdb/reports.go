package dmarcdb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dmarcrpt"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/publicsuffix"
	"github.com/dwlfrth/muxx/reportday"
)

var (
	ReportsDBTypes = []any{DomainFeedback{}, reportday.ReportDay{}} // Types stored in DB.
	ReportsDB      *bstore.DB                                       // Exported for backups.
)

var (
	metricEvaluated = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "mox_dmarcdb_policy_evaluated_total",
			Help: "Number of policy evaluations.",
		},
		// We only register validated domains for which we have a config.
		[]string{"domain", "disposition", "dkim", "spf"},
	)
	metricDKIM = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "mox_dmarcdb_dkim_result_total",
			Help: "Number of DKIM results.",
		},
		[]string{"result"},
	)
	metricSPF = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "mox_dmarcdb_spf_result_total",
			Help: "Number of SPF results.",
		},
		[]string{"result"},
	)
)

// DomainFeedback is a single report stored in the database.
type DomainFeedback struct {
	ID int64
	// Domain where DMARC DNS record was found, could be organizational domain.
	Domain string `bstore:"index"`
	// Domain in From-header.
	FromDomain string `bstore:"index"`
	// Organizational domain of FromDomain, for the limit on reports per sender.
	// Empty for reports added before the limit.
	FromOrgDomain string `bstore:"index FromOrgDomain+Added"`
	// When the report was added. Zero for reports added before the limit.
	Added time.Time `bstore:"default now"`
	dmarcrpt.Feedback
}

// ErrReportLimit is returned by AddReport for a report over one of the limits on
// reports from senders.
var ErrReportLimit = errors.New("dmarc report over limit")

// Limits on reports from senders: anyone with a domain passing DMARC can send
// reports about our domains, and they are stored outside any account's quota.
// Their size is limited by reportday.
const (
	// One report of 40,000 records, a message of 479 KB, took 4 MB in the database.
	// Large senders' reports list one record per source IP.
	maxReportRecords = 10000
	// Per organizational domain of the sender. Reporters send a report per day for
	// each of our domains.
	maxReportsPerDay = 100
	// For all senders together, per UTC day, about 10 MB: anyone can register
	// domains, so the limits per sender do not bound the total.
	maxRecordsPerDay = 100000
)

// AddReport adds a DMARC aggregate feedback report from an email to the database,
// and updates prometheus metrics.
//
// fromDomain is the domain in the report message From header.
func AddReport(ctx context.Context, f *dmarcrpt.Feedback, fromDomain dns.Domain) error {
	d, err := dns.ParseDomain(f.PolicyPublished.Domain)
	if err != nil {
		return fmt.Errorf("parsing domain in report: %v", err)
	}

	if len(f.Records) > maxReportRecords {
		return fmt.Errorf("%w: %d records, more than %d", ErrReportLimit, len(f.Records), maxReportRecords)
	}
	size, err := reportday.Size(f, ErrReportLimit)
	if err != nil {
		return err
	}

	org := publicsuffix.Lookup(ctx, mlog.New("dmarcdb", nil).Logger, fromDomain).Name()
	df := DomainFeedback{FromDomain: fromDomain.Name(), FromOrgDomain: org, Domain: d.Name(), Feedback: *f}
	err = ReportsDB.Write(ctx, func(tx *bstore.Tx) error {
		q := bstore.QueryTx[DomainFeedback](tx)
		q.FilterNonzero(DomainFeedback{FromOrgDomain: org})
		q.FilterGreater("Added", time.Now().Add(-24*time.Hour))
		if n, err := q.Count(); err != nil {
			return fmt.Errorf("counting recent reports from sender: %v", err)
		} else if n >= maxReportsPerDay {
			return fmt.Errorf("%w: more than %d reports from %s in past day", ErrReportLimit, maxReportsPerDay, org)
		}
		if err := reportday.Add(tx, len(f.Records), maxRecordsPerDay, size, ErrReportLimit); err != nil {
			return err
		}
		return tx.Insert(&df)
	})
	if err != nil {
		return err
	}

	for _, r := range f.Records {
		for _, dkim := range r.AuthResults.DKIM {
			count := r.Row.Count
			if count > 0 {
				metricDKIM.With(prometheus.Labels{
					"result": knownLabel(dkim.Result, dmarcrpt.DKIMAbsent, dmarcrpt.DKIMNone, dmarcrpt.DKIMPass, dmarcrpt.DKIMFail, dmarcrpt.DKIMPolicy, dmarcrpt.DKIMNeutral, dmarcrpt.DKIMTemperror, dmarcrpt.DKIMPermerror),
				}).Add(float64(count))
			}
		}

		for _, spf := range r.AuthResults.SPF {
			count := r.Row.Count
			if count > 0 {
				metricSPF.With(prometheus.Labels{
					"result": knownLabel(spf.Result, dmarcrpt.SPFAbsent, dmarcrpt.SPFNone, dmarcrpt.SPFNeutral, dmarcrpt.SPFPass, dmarcrpt.SPFFail, dmarcrpt.SPFSoftfail, dmarcrpt.SPFTemperror, dmarcrpt.SPFPermerror),
				}).Add(float64(count))
			}
		}

		count := r.Row.Count
		if count > 0 {
			pe := r.Row.PolicyEvaluated
			metricEvaluated.With(prometheus.Labels{
				"domain":      d.Name(),
				"disposition": knownLabel(pe.Disposition, dmarcrpt.DispositionAbsent, dmarcrpt.DispositionNone, dmarcrpt.DispositionQuarantine, dmarcrpt.DispositionReject),
				"dkim":        knownLabel(pe.DKIM, dmarcrpt.DMARCAbsent, dmarcrpt.DMARCPass, dmarcrpt.DMARCFail),
				"spf":         knownLabel(pe.SPF, dmarcrpt.DMARCAbsent, dmarcrpt.DMARCPass, dmarcrpt.DMARCFail),
			}).Add(float64(count))
		}
	}
	return nil
}

// knownLabel returns v if it is one of the known values, and "other" otherwise:
// the values come from the report's sender, and each new label value is another
// metric series kept in memory.
func knownLabel[T ~string](v T, known ...T) string {
	if slices.Contains(known, v) {
		return string(v)
	}
	return "other"
}

// Records returns all reports in the database.
func Records(ctx context.Context) ([]DomainFeedback, error) {
	return bstore.QueryDB[DomainFeedback](ctx, ReportsDB).List()
}

// RecordID returns the report for the ID.
func RecordID(ctx context.Context, id int64) (DomainFeedback, error) {
	e := DomainFeedback{ID: id}
	err := ReportsDB.Get(ctx, &e)
	return e, err
}

// RecordsPeriodDomain returns the reports overlapping start and end, for the given
// domain. If domain is empty, all records match for domain.
func RecordsPeriodDomain(ctx context.Context, start, end time.Time, domain string) ([]DomainFeedback, error) {
	s := start.Unix()
	e := end.Unix()

	q := bstore.QueryDB[DomainFeedback](ctx, ReportsDB)
	if domain != "" {
		q.FilterNonzero(DomainFeedback{Domain: domain})
	}
	q.FilterFn(func(d DomainFeedback) bool {
		m := d.Feedback.ReportMetadata.DateRange
		return m.Begin >= s && m.Begin < e || m.End > s && m.End <= e
	})
	return q.List()
}
