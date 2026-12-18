package webauth

import (
	"net/http/httptest"
	"testing"

	"github.com/dwlfrth/muxx/mlog"
)

// The client's address is the last in X-Forwarded-For: the reverse proxy in
// front of muxx adds it after whatever the client sent.
func TestForwardedIP(t *testing.T) {
	cases := []struct {
		lines []string
		want  string
	}{
		{nil, ""},
		{[]string{"192.0.2.1"}, "192.0.2.1"},
		{[]string{"198.51.100.7, 192.0.2.1"}, "192.0.2.1"}, // First one made up by the client.
		{[]string{"198.51.100.7,192.0.2.1 "}, "192.0.2.1"},
		{[]string{"198.51.100.7", "192.0.2.1"}, "192.0.2.1"}, // Added as a separate header line.
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		for _, l := range c.lines {
			r.Header.Add("X-Forwarded-For", l)
		}
		if got := ForwardedIP(r); got != c.want {
			t.Errorf("X-Forwarded-For %q: got %q, want %q", c.lines, got, c.want)
		}
		if ip := ClientIP(mlog.New("webauth", nil), true, r); c.want != "" && ip.String() != c.want {
			t.Errorf("ClientIP for %q: got %v, want %s", c.lines, ip, c.want)
		}
	}
}
