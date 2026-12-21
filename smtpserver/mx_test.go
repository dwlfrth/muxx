package smtpserver

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/dwlfrth/muxx/dns"
)

// TestCheckMXRecordsLimit checks that at most 10 MX hosts of a MAIL FROM domain
// are looked up: the sender's MX records can name hundreds.
func TestCheckMXRecordsLimit(t *testing.T) {
	var mx []*net.MX
	for i := range 11 {
		mx = append(mx, &net.MX{Host: fmt.Sprintf("mx%d.example.", i), Pref: uint16(i)})
	}
	resolver := dns.MockResolver{
		MX: map[string][]*net.MX{"example.": mx},
		A:  map[string][]string{"mx0.example.": {"10.0.0.1"}, "mx10.example.": {"10.0.0.1"}},
	}
	if ok, err := checkMXRecords(context.Background(), resolver, dns.Domain{ASCII: "example"}); !ok || err != nil {
		t.Fatalf("first mx host resolves: got %v, %v, expected true", ok, err)
	}

	delete(resolver.A, "mx0.example.")
	if ok, err := checkMXRecords(context.Background(), resolver, dns.Domain{ASCII: "example"}); ok || err != nil {
		t.Fatalf("only 11th mx host resolves: got %v, %v, expected false", ok, err)
	}
}
