package store

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/dwlfrth/muxx/message"
)

// metricParseLimitHit counts message deliveries (each message stored for an
// account) whose MIME parse hit a safety limit: the
// maximum nesting depth (label "nesting") or the maximum number of nested
// encoded messages (label "encoding"). Such a message is still stored, parsed
// as application/octet-stream. A rising rate can indicate a parser-bomb /
// resource-exhaustion attempt.
var metricParseLimitHit = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "mox_store_parse_limit_hit_total",
		Help: "Message deliveries whose MIME parse hit a safety limit (nesting depth or nested encoded messages); stored as application/octet-stream.",
	},
	[]string{"limit"},
)

func init() {
	// Instantiate known label values at 0 so they are exported from the start.
	metricParseLimitHit.WithLabelValues("nesting")
	metricParseLimitHit.WithLabelValues("encoding")
}

// recordParseLimit increments metricParseLimitHit when err reports that the
// parser's nesting safety limits were hit. Other errors are ignored.
func recordParseLimit(err error) {
	switch {
	case errors.Is(err, message.ErrMessageTooNested):
		metricParseLimitHit.WithLabelValues("nesting").Inc()
	case errors.Is(err, message.ErrTooManyEncodedParts):
		metricParseLimitHit.WithLabelValues("encoding").Inc()
	}
}
