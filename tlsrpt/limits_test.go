package tlsrpt

import (
	"errors"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/moxio"
)

// TestParseLimits checks that reports that take a lot of memory once parsed are
// refused: 20 MB of empty policies, a few KB compressed, took 3.7 GB.
func TestParseLimits(t *testing.T) {
	for _, s := range []string{"{}", "null", "0"} {
		if _, err := Parse(strings.NewReader(`{"policies":[{}` + strings.Repeat(","+s, 100_001) + `]}`)); !errors.Is(err, moxio.ErrLimit) {
			t.Errorf("report with too many policies %q: got err %v, expected moxio.ErrLimit", s, err)
		}
	}
	fd := `{"result-type":"validation-failure","sending-mta-ip":"10.0.0.1","receiving-mx-hostname":"a","receiving-mx-helo":"a","receiving-ip":"10.0.0.2","failed-session-count":1,"additional-information":"a","failure-reason-code":"b"}`
	r, err := Parse(strings.NewReader(`{"policies":[{"failure-details":[` + fd + strings.Repeat(","+fd, 999) + `]}]}`))
	if err != nil || len(r.Policies[0].FailureDetails) != 1000 {
		t.Fatalf("report with 1000 failure details: got err %v", err)
	}
}
