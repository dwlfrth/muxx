package store

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/dwlfrth/muxx/message"
)

// metricParseLimitHit counts message deliveries (each message stored for an
// account) whose MIME parse hit a safety limit: the
// maximum nesting depth (label "nesting"), the maximum number of nested
// encoded messages (label "encoding"), the maximum number of parts ("parts"),
// the maximum header size of a part ("header", the message's own header is
// refused by SMTP) or the maximum size of an encoded embedded message
// ("encodedsize"). Such a message is still stored, parsed as
// application/octet-stream. A rising rate can indicate a parser-bomb /
// resource-exhaustion attempt.
var metricParseLimitHit = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "muxx_store_parse_limit_hit_total",
		Help: "Message deliveries whose MIME parse hit a safety limit (nesting depth, nested encoded messages, number of parts, header size or encoded embedded message size); stored as application/octet-stream.",
	},
	[]string{"limit"},
)

// parseLimits are the parser's safety limits, with their metric label.
var parseLimits = []struct {
	err   error
	label string
}{
	{message.ErrMessageTooNested, "nesting"},
	{message.ErrTooManyEncodedParts, "encoding"},
	{message.ErrTooManyParts, "parts"},
	{message.ErrHeaderTooLarge, "header"},
	{message.ErrEncodedMessageTooLarge, "encodedsize"},
}

func init() {
	// Instantiate known label values at 0 so they are exported from the start.
	for _, l := range parseLimits {
		metricParseLimitHit.WithLabelValues(l.label)
	}
}

// recordParseLimit increments metricParseLimitHit when err reports that the
// parser's safety limits were hit. Other errors are ignored.
func recordParseLimit(err error) {
	for _, l := range parseLimits {
		if errors.Is(err, l.err) {
			metricParseLimitHit.WithLabelValues(l.label).Inc()
			return
		}
	}
}
