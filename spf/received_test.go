package spf

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/dns"
)

func TestReceived(t *testing.T) {
	test := func(r Received, exp string) {
		t.Helper()
		s := r.Header()
		if s != exp {
			t.Fatalf("got %q, expected %q", s, exp)
		}
	}

	test(Received{
		Result:       StatusPass,
		Comment:      "c",
		ClientIP:     net.ParseIP("0.0.0.0"),
		EnvelopeFrom: "x@x",
		Helo:         dns.IPDomain{Domain: dns.Domain{ASCII: "y"}},
		Problem:      `a b"\`,
		Receiver:     "z",
		Identity:     ReceivedMailFrom,
		Mechanism:    "+ip4:0.0.0.0/0",
	}, "Received-SPF: pass (c) client-ip=0.0.0.0; envelope-from=\"x@x\"; helo=y;\r\n\tproblem=\"a b\\\"\\\\\"; mechanism=\"+ip4:0.0.0.0/0\"; receiver=z;\r\n\tidentity=mailfrom\r\n")

	test(Received{
		Result:       StatusPass,
		ClientIP:     net.ParseIP("0.0.0.0"),
		EnvelopeFrom: "x@x",
		Helo:         dns.IPDomain{IP: net.ParseIP("2001:db8::1")},
		Receiver:     "z",
		Identity:     ReceivedMailFrom,
	}, "Received-SPF: pass client-ip=0.0.0.0; envelope-from=\"x@x\";\r\n\thelo=\"2001:db8::1\"; receiver=z; identity=mailfrom\r\n")
}

// TestReceivedLongMechanism checks that the header stays small: the mechanism is
// from the sender's DNS record, and one of 60 KB can still match and pass.
func TestReceivedLongMechanism(t *testing.T) {
	spec := "%{l" + strings.Repeat(".", 60000) + "}.example"
	resolver := dns.MockResolver{
		TXT: map[string][]string{"mox.example.": {"v=spf1 exists:" + spec + " -all"}},
		A:   map[string][]string{"x.example.": {"127.0.0.1"}},
	}
	domain := dns.Domain{ASCII: "mox.example"}
	args := Args{RemoteIP: net.ParseIP("10.0.0.1"), MailFromLocalpart: "x", MailFromDomain: domain, HelloDomain: dns.IPDomain{Domain: domain}}
	r, _, _, _, err := Verify(context.Background(), slog.New(slog.DiscardHandler), resolver, args)
	if err != nil || r.Result != StatusPass {
		t.Fatalf("got %v, err %v, expected pass", r.Result, err)
	}
	if h := r.Header(); len(h) > 500 {
		t.Fatalf("header is %d bytes", len(h))
	}
}
