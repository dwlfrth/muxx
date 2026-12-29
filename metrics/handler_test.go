package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler(t *testing.T) {
	// Ensure at least one muxx metric has a value.
	PanicInc(Ctl)

	get := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		buf, err := io.ReadAll(rec.Result().Body)
		if err != nil {
			t.Fatalf("reading metrics: %v", err)
		}
		return string(buf)
	}

	out := get()
	if !strings.Contains(out, "\nmuxx_panic_total{") || !strings.Contains(out, "# TYPE muxx_panic_total counter") {
		t.Fatalf("missing muxx_panic_total, got:\n%s", out)
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "mox_") || strings.Contains(line, " mox_") {
			t.Fatalf("metric named mox: %q", line)
		}
	}
	// Metrics of the Go runtime keep their names.
	if !strings.Contains(out, "\ngo_goroutines ") {
		t.Fatalf("missing go_goroutines metric")
	}
}
