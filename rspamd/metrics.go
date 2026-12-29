package rspamd

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// The metrics are created at startup but only registered by Register, called
// when rspamd is configured, so they don't appear on /metrics otherwise.
var (
	metricCheck = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "muxx_rspamd_check_total",
			Help: "Incoming messages checked with rspamd, by result: the rspamd action applied; fallback when muxx's own checks decided because rspamd could not be used; or reused when the result for an earlier recipient of the message was applied because the time limit for checks was reached.",
		},
		[]string{"result"},
	)
	metricCheckDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "muxx_rspamd_check_duration_seconds",
			Help:    "Duration of checks with rspamd, including failed checks.",
			Buckets: []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 4, 8, 16, 32},
		},
	)
	metricCheckFailed = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "muxx_rspamd_check_failed_total",
			Help: "Checks with rspamd that failed, so muxx's own checks decided (each also counted as fallback in the total of checks), by reason: timeout (the configured Timeout was reached), shutdown (muxx was stopping), unreachable (rspamd could not be reached, e.g. a DNS or connection error), http (rspamd answered with an error status or a redirect), tooold (rspamd does not serve /checkv3), noverdict (rspamd skipped the message without verdict, or gave an unknown action), error (any other error, e.g. an unreadable response).",
		},
		[]string{"reason"},
	)
	metricLearn = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "muxx_rspamd_learn_total",
			Help: "Messages for training rspamd, by result: ok, already (learned before), refused (by rspamd's conditions), failed, dropped (queue full, or message removed before sending).",
		},
		[]string{"result"},
	)
	metricLearnQueue = prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "muxx_rspamd_learn_queue_length",
			Help: "Messages waiting to be sent to rspamd for training.",
		},
		func() float64 { return float64(LearnQueueLength()) },
	)
	metricLearnFailed = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "muxx_rspamd_learn_failed_total",
			Help: "Messages for training rspamd that failed (each also counted as failed in the total of training), by reason: timeout (the configured Timeout was reached), unreachable (rspamd could not be reached, e.g. a DNS or connection error), http (rspamd answered with an error status or a redirect), error (any other error, e.g. an unreadable response, or the message could not be read).",
		},
		[]string{"reason"},
	)
)

var registerOnce sync.Once

// Register registers the metrics. Called at startup when rspamd is configured.
// Each known label value starts at 0, so it is listed before it is first counted
// and an alert on its increase sees the first one.
func Register() {
	registerOnce.Do(func() {
		prometheus.MustRegister(metricCheck, metricCheckDuration, metricCheckFailed, metricLearn, metricLearnQueue, metricLearnFailed)
		for _, a := range []Action{ActionNoAction, ActionGreylist, ActionAddHeader, ActionRewriteSubject, ActionSoftReject, ActionReject} {
			metricCheck.WithLabelValues(string(a))
		}
		for _, r := range []string{ResultFallback, ResultReused} {
			metricCheck.WithLabelValues(r)
		}
		for _, r := range []string{ReasonTimeout, ReasonShutdown, ReasonUnreachable, ReasonHTTP, ReasonTooOld, ReasonNoVerdict, ReasonError} {
			metricCheckFailed.WithLabelValues(r)
		}
		for _, r := range []string{learnOK, learnAlready, learnRefused, learnFailed, learnDropped} {
			metricLearn.WithLabelValues(r)
		}
		for _, r := range []string{ReasonTimeout, ReasonUnreachable, ReasonHTTP, ReasonError} {
			metricLearnFailed.WithLabelValues(r)
		}
	})
}

// CheckResult counts a check by its result: the rspamd action applied,
// ResultFallback or ResultReused.
func CheckResult(result string) {
	metricCheck.WithLabelValues(result).Inc()
}

// Check results other than rspamd actions.
const (
	// ResultFallback is when mox's own checks decided because rspamd could not be used.
	ResultFallback = "fallback"
	// ResultReused is when the result for an earlier recipient of the message was
	// applied, because the time limit for checks was reached.
	ResultReused = "reused"
)

// CheckFailed counts a check that failed, so mox's own checks decided, by its
// reason: FailureReason of the error, or ReasonNoVerdict.
func CheckFailed(reason string) {
	metricCheckFailed.WithLabelValues(reason).Inc()
}

// Reasons a check or training failed, as counted in metrics.
const (
	ReasonTimeout     = "timeout"     // The configured Timeout was reached.
	ReasonShutdown    = "shutdown"    // mox was stopping. Only for checks: training does not stop.
	ReasonUnreachable = "unreachable" // rspamd could not be reached, e.g. a DNS or connection error.
	ReasonHTTP        = "http"        // rspamd answered with an error status, or a redirect.
	ReasonTooOld      = "tooold"      // rspamd does not serve /checkv3.
	ReasonNoVerdict   = "noverdict"   // rspamd skipped the message without verdict, or gave an unknown action.
	ReasonError       = "error"       // Any other error.
)

// FailureReason returns the reason for an error of Check or Learn, as counted in
// metrics, or the empty string for a nil error.
func FailureReason(err error) string {
	var netErr net.Error
	var opErr *net.OpError
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return ReasonShutdown
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return ReasonTimeout
	case errors.Is(err, ErrTooOld):
		return ReasonTooOld
	case errors.As(err, new(statusError)):
		return ReasonHTTP
	case errors.As(err, &opErr), errors.As(err, &dnsErr):
		return ReasonUnreachable
	}
	return ReasonError
}
