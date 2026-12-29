package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Handler returns the HTTP handler serving the prometheus metrics.
func Handler() http.Handler {
	return promhttp.Handler()
}
