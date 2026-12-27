package webadmin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/adns"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/mtasts"
)

type roundTripper func(r *http.Request) (*http.Response, error)

func (rt roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }

// checkMsgs checks that each of the expected texts is in one of the messages, and
// that there are no other messages.
func checkMsgs(t *testing.T, name string, msgs []string, exp ...string) {
	t.Helper()
	ok := len(msgs) == len(exp)
	for _, e := range exp {
		ok = ok && slices.ContainsFunc(msgs, func(s string) bool { return strings.Contains(s, e) })
	}
	if !ok {
		t.Errorf("%s: got %q, expected messages with %q", name, msgs, exp)
	}
}

func TestCheckDomain(t *testing.T) {
	hostKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	tcheck(t, err, "generate key")
	tlsaStr, err := admin.TLSARecord(hostKey)
	tcheck(t, err, "tlsa record")
	dkimKey := ed25519.NewKeyFromSeed(make([]byte, 32)) // warning: fake zero key, do not copy this code.
	sel := func(name string) config.Selector {
		return config.Selector{HashEffective: "sha256", HeadersEffective: []string{"From"}, Key: dkimKey, Domain: dns.Domain{ASCII: name}}
	}
	dkimTXT, err := admin.DKIMRecord(sel("test"))
	tcheck(t, err, "dkim record")

	listener := config.Listener{
		IPs: []string{"127.0.0.2"},
		TLS: &config.TLS{HostPrivateECDSAP256Keys: []crypto.Signer{hostKey}},
	}
	listener.SMTP.Enabled = true
	listener.IMAPS.Enabled = true
	listener.Submissions.Enabled = true

	origConf, origHTTP := mox.Conf.Static, mtasts.HTTPClient
	defer func() { mox.Conf.Static, mtasts.HTTPClient = origConf, origHTTP }()
	mtasts.HTTPClient = &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("no network in test")
	})}
	host := dns.Domain{ASCII: "mail.mox.example"}
	mox.Conf.Static = config.Static{
		HostnameDomain:         host,
		Listeners:              map[string]config.Listener{"public": listener},
		SpecifiedSMTPListenIPs: []net.IP{net.ParseIP("127.0.0.2")},
	}
	mox.Conf.Static.HostTLSRPT.Localpart = "tlsrpt"
	mox.Conf.Static.HostTLSRPT.ParsedLocalpart = "tlsrpt"
	dom := dns.Domain{ASCII: "mox.example"}
	mox.Conf.Dynamic.Domains = map[string]config.Domain{
		"mox.example": {
			Domain: dom,
			DKIM:   config.DKIM{Selectors: map[string]config.Selector{"test": sel("test"), "missing": sel("missing")}},
			DMARC:  &config.DMARC{ParsedLocalpart: "dmarc", DNSDomain: dom},
			// Reports to an address at another domain.
			TLSRPT: &config.TLSRPT{ParsedLocalpart: "tls", DNSDomain: dns.Domain{ASCII: "reports.example"}},
			MTASTS: &config.MTASTS{PolicyID: "policy1", Mode: mtasts.ModeEnforce},
		},
	}

	good := dns.MockResolver{
		AllAuthentic: true,
		MX:           map[string][]*net.MX{"mox.example.": {{Host: "mail.mox.example.", Pref: 10}}},
		A: map[string][]string{
			"mail.mox.example.":       {"127.0.0.2"},
			"autoconfig.mox.example.": {"127.0.0.2"},
		},
		PTR: map[string][]string{"127.0.0.2": {"mail.mox.example."}},
		TXT: map[string][]string{
			"mox.example.":                 {"v=spf1 mx -all"},
			"mail.mox.example.":            {"v=spf1 a -all"},
			"test._domainkey.mox.example.": {dkimTXT},
			"_dmarc.mox.example.":          {"v=DMARC1; p=reject; rua=mailto:dmarc@mox.example!10m"},
			"_smtp._tls.mox.example.":      {"v=TLSRPTv1; rua=mailto:tls@reports.example;"},
			"_smtp._tls.mail.mox.example.": {"v=TLSRPTv1; rua=mailto:tlsrpt@mail.mox.example;"},
			"_mta-sts.mox.example.":        {"v=STSv1; id=policy1;"},
		},
		TLSA: map[string][]adns.TLSA{},
		SRV: map[string][]*net.SRV{
			"_imaps._tcp.mox.example.":        {{Target: "mail.mox.example.", Port: 993, Weight: 1}},
			"_submissions._tcp.mox.example.":  {{Target: "mail.mox.example.", Port: 465, Weight: 1}},
			"_imap._tcp.mox.example.":         {{Target: "."}},
			"_submission._tcp.mox.example.":   {{Target: "."}},
			"_pop3._tcp.mox.example.":         {{Target: "."}},
			"_pop3s._tcp.mox.example.":        {{Target: "."}},
			"_autodiscover._tcp.mox.example.": {{Target: "mail.mox.example.", Port: 443}},
		},
	}
	tlsa, err := tlsaFromKey(hostKey)
	tcheck(t, err, "tlsa")
	if tlsa.Record() != tlsaStr {
		t.Fatalf("tlsa record %q, expected %q", tlsa.Record(), tlsaStr)
	}
	good.TLSA["_25._tcp.mail.mox.example."] = []adns.TLSA{tlsa}

	// Connections fail immediately.
	dialer := &net.Dialer{Deadline: time.Now().Add(-time.Second)}
	check := func(r dns.Resolver) CheckResult {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		return checkDomain(ctx, r, dialer, "mox.example")
	}

	r := check(good)
	checkMsgs(t, "dnssec", r.DNSSEC.Errors, "Looking up NS") // Not in mock resolver.
	checkMsgs(t, "iprev", append(r.IPRev.Errors, r.IPRev.Warnings...), "resolves to loopback IP")
	checkMsgs(t, "mx", r.MX.Errors)
	checkMsgs(t, "tls", r.TLS.Errors, "SMTP connection with STARTTLS")
	checkMsgs(t, "dane", append(r.DANE.Errors, r.DANE.Warnings...))
	checkMsgs(t, "spf", append(r.SPF.Errors, r.SPF.Warnings...))
	checkMsgs(t, "dkim", r.DKIM.Errors, `No DKIM DNS record for selector "missing"`)
	checkMsgs(t, "dkim instructions", r.DKIM.Instructions, "missing._domainkey.mox.example. TXT ")
	checkMsgs(t, "dmarc", append(r.DMARC.Errors, r.DMARC.Warnings...))
	checkMsgs(t, "host tlsrpt", r.HostTLSRPT.Errors)
	checkMsgs(t, "domain tlsrpt", r.DomainTLSRPT.Errors)
	checkMsgs(t, "mta-sts", r.MTASTS.Errors, "Fetching MTA-STS policy")
	if !strings.Contains(strings.Join(r.MTASTS.Instructions, ""), "id=policy1") {
		t.Errorf("mta-sts instructions without configured policy id: %q", r.MTASTS.Instructions)
	}
	checkMsgs(t, "srv", append(r.SRVConf.Errors, r.SRVConf.Warnings...))
	checkMsgs(t, "autoconf", r.Autoconf.Errors, "TLS connection to hostname")
	checkMsgs(t, "autodiscover", r.Autodiscover.Errors, "TLS connection to hostname")

	// No records.
	r = check(dns.MockResolver{})
	checkMsgs(t, "dnssec", r.DNSSEC.Errors, "Looking up NS")
	checkMsgs(t, "mx", r.MX.Errors, "Looking up MX records")
	checkMsgs(t, "tls", r.TLS.Errors)
	checkMsgs(t, "dane", r.DANE.Errors, "Looking up MX hosts")
	checkMsgs(t, "spf", r.SPF.Errors, "domain SPF record", "host SPF record")
	checkMsgs(t, "dkim", r.DKIM.Errors, `"missing"`, `"test"`)
	checkMsgs(t, "dmarc", r.DMARC.Errors, "Looking up DMARC record")
	checkMsgs(t, "domain tlsrpt", r.DomainTLSRPT.Errors, "Looking up TLSRPT record")
	checkMsgs(t, "mta-sts", r.MTASTS.Errors, "Looking up MTA-STS record", "Fetching MTA-STS policy")
	if len(r.SRVConf.Errors) != 6 {
		t.Errorf("srv: got %q, expected 6 errors", r.SRVConf.Errors)
	}
	checkMsgs(t, "autoconf", r.Autoconf.Errors, "Looking up autoconfig host")
	checkMsgs(t, "autodiscover", r.Autodiscover.Errors, "Looking up SRV record")

	// Records of another server.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	tcheck(t, err, "generate key")
	other := good
	other.A = map[string][]string{"mail.mox.example.": {"127.0.0.99"}, "autoconfig.mox.example.": {"127.0.0.99"}}
	tlsa, err = tlsaFromKey(otherKey)
	tcheck(t, err, "tlsa")
	other.TLSA = map[string][]adns.TLSA{"_25._tcp.mail.mox.example.": {tlsa}}
	other.TXT = map[string][]string{
		"mox.example.":            {"v=spf1 mx -all"},
		"_dmarc.mox.example.":     {"v=DMARC1; p=none; rua=mailto:other@mox.example"},
		"_smtp._tls.mox.example.": {"v=TLSRPTv1; rua=mailto:tls@mox.example;"},
	}
	r = check(other)
	checkMsgs(t, "mx", r.MX.Errors, "None of the IPs")
	checkMsgs(t, "dane", r.DANE.Errors, "Missing DANE records", "Unexpected DANE records")
	checkMsgs(t, "dmarc", r.DMARC.Errors, "reporting address is not present")
	checkMsgs(t, "dmarc warnings", r.DMARC.Warnings, "test mode")
	checkMsgs(t, "domain tlsrpt", r.DomainTLSRPT.Errors, "reporting address is not present")

	// Null MX record: the domain does not accept email.
	null := good
	null.MX = map[string][]*net.MX{"mox.example.": {{Host: "."}}}
	r = check(null)
	checkMsgs(t, "mx", r.MX.Errors, "explicit null mx record")
	checkMsgs(t, "tls", r.TLS.Errors)
	checkMsgs(t, "dane", r.DANE.Errors)

	if l := (Admin{}).Domains(ctxbg); len(l) != 1 || l[0].Domain != dom {
		t.Errorf("domains: %v", l)
	}

	// 127.0.0.2 is not checked.
	results, using, monitoring := dnsblsStatus(ctxbg, mlog.New("webadmin", nil), good)
	if len(results) != 0 || len(using) != 0 || len(monitoring) != 0 {
		t.Errorf("dnsbls: %v, %v, %v", results, using, monitoring)
	}
}

func tlsaFromKey(k crypto.Signer) (adns.TLSA, error) {
	buf, err := x509.MarshalPKIXPublicKey(k.Public())
	sum := sha256.Sum256(buf)
	return adns.TLSA{Usage: adns.TLSAUsageDANEEE, Selector: adns.TLSASelectorSPKI, MatchType: adns.TLSAMatchTypeSHA256, CertAssoc: sum[:]}, err
}
