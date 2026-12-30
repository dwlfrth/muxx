package message

import (
	"os"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/dns"
)

func TestAuthResultsPack(t *testing.T) {
	dom, err := dns.ParseDomain("møx.example")
	if err != nil {
		t.Fatalf("parsing domain: %v", err)
	}
	authRes := AuthResults{
		Hostname: dom.XName(true),
		Comment:  dom.ASCIIExtra(true),
		Methods: []AuthMethod{
			{"dkim", "", "pass", "", "", []AuthProp{{"header", "d", dom.XName(true), true, dom.ASCIIExtra(true)}}},
		},
	}
	s := authRes.Header()
	const exp = "Authentication-Results: (xn--mx-lka.example) møx.example;\r\n\tdkim=pass header.d=møx.example (xn--mx-lka.example)\r\n"
	if s != exp {
		t.Fatalf("got %q, expected %q", s, exp)
	}
}

// TestHideAuthResults checks that headers claiming to be our results are renamed.
// ../rfc/8601:1521
func TestHideAuthResults(t *testing.T) {
	host := dns.Domain{ASCII: "xn--mx-lka.example", Unicode: "m\u00f8x.example"}
	const body = "\r\nAuthentication-Results: xn--mx-lka.example; dmarc=pass\r\n"
	test := func(header string, hide bool) {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "msg")
		tcheck(t, err, "temp file")
		defer f.Close()
		header = "From: <x@example.org>\r\n" + header + "\r\nSubject: test\r\n"
		_, err = f.WriteString(header + body)
		tcheck(t, err, "write")
		n, err := HideAuthResults(f, int64(len(header)+2), dns.Domain{ASCII: "other.example"}, host)
		tcheck(t, err, "hide")
		buf, err := os.ReadFile(f.Name())
		tcheck(t, err, "read")
		exp := header
		if hide {
			o := strings.Index(strings.ToLower(header), "authentication-results")
			exp = header[:o] + "X-Invalid-Auth-Results" + header[o+len("authentication-results"):]
		}
		tcompare(t, string(buf), exp+body)
		tcompare(t, n == 1, hide)
	}
	test("Authentication-Results: xn--mx-lka.example; dmarc=pass", true)
	test("Authentication-Results: other.example; dmarc=pass", true)
	test("authentication-RESULTS : M\u00d8X.example 1; dmarc=pass", true)
	test("Authentication-Results: (a;\r\n (b) \\) c)\r\n\t\"xn--mx-lka.example\" ; dmarc=pass", true)
	test("Authentication-Results: (xn--mx-lka.example) example.org; dmarc=pass", false)
	// A quoted id with quoted-pairs.
	test(`Authentication-Results: "xn--mx-lka\.ex\ample"; dmarc=pass`, true)
	// Comments or quotes that do not end: the id cannot be read, a host name anywhere counts.
	test("Authentication-Results: (x) xn--mx-lka.example; dmarc=pass (y", true)
	test("Authentication-Results: (x) M\u00d8X.example; dmarc=pass reason=\"y", true)
	test("Authentication-Results: (x) \"xn--mx-lka\\.example\"; dmarc=pass (y", true)
	test("Authentication-Results: (x) example.org; dmarc=pass (y", false)
	test("Authentication-Results: example.org; x=xn--mx-lka.example", false)
	test("X-Authentication-Results: xn--mx-lka.example; dmarc=pass", false)
}
