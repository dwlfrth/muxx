package smtpserver

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/smtp"
)

func tcompare(t *testing.T, got, exp any) {
	t.Helper()
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("got %v, expected %v", got, exp)
	}
}

func TestParse(t *testing.T) {
	tcompare(t, newParser("<@hosta.int,@jkl.org:userc@d.bar.org>", false, nil).xpath(), smtp.Path{Localpart: "userc", IPDomain: dns.IPDomain{Domain: dns.Domain{ASCII: "d.bar.org"}}})

	tcompare(t, newParser("e+3Dmc2@example.com", false, nil).xtext(), "e=mc2@example.com")
	tcompare(t, newParser("", false, nil).xtext(), "")
}

func TestParsePath(t *testing.T) {
	path := func(s string, submission, ehlo bool) (r smtp.Path, err error) {
		defer func() {
			if x := recover(); x != nil {
				err = x.(smtpError)
			}
		}()
		p := newParser(s, false, &conn{submission: submission})
		if ehlo {
			r.IPDomain = p.xipdomain(true)
		} else {
			r = p.xforwardPath()
		}
		p.xempty()
		return r, nil
	}
	good := func(s string, submission, ehlo bool, exp smtp.Path) {
		t.Helper()
		r, err := path(s, submission, ehlo)
		if err != nil {
			t.Fatalf("parsing %q: %v", s, err)
		}
		tcompare(t, r, exp)
	}
	bad := func(s string, ehlo bool) {
		t.Helper()
		if r, err := path(s, false, ehlo); err == nil {
			t.Fatalf("parsing %q: got %v, expected error", s, r)
		}
	}
	example := dns.IPDomain{Domain: dns.Domain{ASCII: "example.org"}}
	ip4 := dns.IPDomain{IP: net.ParseIP("10.0.0.1")}
	ip6 := dns.IPDomain{IP: net.ParseIP("2001:db8::1")}

	good(`<a.b+c@example.org>`, false, false, smtp.Path{Localpart: "a.b+c", IPDomain: example})
	good(`<"a \"b\\"@example.org>`, false, false, smtp.Path{Localpart: `a "b\`, IPDomain: example})
	good(`<a@[10.0.0.1]>`, false, false, smtp.Path{Localpart: "a", IPDomain: ip4})
	good(`<a@[IPv6:2001:db8::1]>`, false, false, smtp.Path{Localpart: "a", IPDomain: ip6})
	good(`[2001:db8::1]`, true, true, smtp.Path{IPDomain: ip6}) // Only for submission.

	bad(`a@example.org`, false)
	bad(`<a@example.org`, false)
	bad(`<a..b@example.org>`, false)
	bad(`<"a@example.org>`, false)
	bad("<\"a\\\x01\"@example.org>", false)
	bad("<\"\x01\"@example.org>", false)
	bad("<é@example.org>", false)
	bad("<\"é\"@example.org>", false)
	bad(`<`+strings.Repeat("a", 129)+`@example.org>`, false)
	bad(`<a@`+strings.Repeat("abcdefg.", 32)+`org>`, false)
	bad(`<a@-example.org>`, false)
	bad(`<a@example-.org>`, false)
	bad(`[10.0.0.1`, true)
	bad(`[IPv6:10.0.0.1]`, true)
	bad(`[IPv4:10.0.0.1]`, true)
	bad(`[2001:db8::1]`, true)
	bad(`[10.0.0.256]`, true)
}
