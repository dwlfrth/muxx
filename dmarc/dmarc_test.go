package dmarc

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/dwlfrth/muxx/dkim"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/spf"
)

var pkglog = mlog.New("dmarc", nil)

func TestLookup(t *testing.T) {
	resolver := dns.MockResolver{
		TXT: map[string][]string{
			"_dmarc.simple.example.":    {"v=DMARC1; p=none;"},
			"_dmarc.one.example.":       {"v=DMARC1; p=none;", "other"},
			"_dmarc.temperror.example.": {"v=DMARC1; p=none;"},
			"_dmarc.multiple.example.":  {"v=DMARC1; p=none;", "v=DMARC1; p=none;"},
			"_dmarc.malformed.example.": {"v=DMARC1; p=bogus;"},
			"_dmarc.example.com.":       {"v=DMARC1; p=none;"},
		},
		Fail: []string{
			"txt _dmarc.temperror.example.",
		},
	}

	test := func(d string, expStatus Status, expDomain string, expRecord *Record, expErr error) {
		t.Helper()

		status, dom, record, _, _, err := Lookup(context.Background(), pkglog.Logger, resolver, dns.Domain{ASCII: d})
		if (err == nil) != (expErr == nil) || err != nil && !errors.Is(err, expErr) {
			t.Fatalf("got err %#v, expected %#v", err, expErr)
		}
		expd := dns.Domain{ASCII: expDomain}
		if status != expStatus || dom != expd || !reflect.DeepEqual(record, expRecord) {
			t.Fatalf("got status %v, dom %v, record %#v, expected %v %v %#v", status, dom, record, expStatus, expDomain, expRecord)
		}
	}

	r := DefaultRecord
	r.Policy = PolicyNone
	test("simple.example", StatusNone, "simple.example", &r, nil)
	test("one.example", StatusNone, "one.example", &r, nil)
	test("absent.example", StatusNone, "absent.example", nil, ErrNoRecord)
	test("multiple.example", StatusNone, "multiple.example", nil, ErrMultipleRecords)
	test("malformed.example", StatusPermerror, "malformed.example", nil, ErrSyntax)
	test("temperror.example", StatusTemperror, "temperror.example", nil, ErrDNS)
	test("sub.example.com", StatusNone, "example.com", &r, nil) // Policy published at organizational domain, public suffix.
}

func TestLookupExternalReportsAccepted(t *testing.T) {
	resolver := dns.MockResolver{
		TXT: map[string][]string{
			"example.com._report._dmarc.simple.example.":    {"v=DMARC1"},
			"example.com._report._dmarc.simple2.example.":   {"v=DMARC1;"},
			"example.com._report._dmarc.one.example.":       {"v=DMARC1; p=none;", "other"},
			"example.com._report._dmarc.temperror.example.": {"v=DMARC1; p=none;"},
			"example.com._report._dmarc.multiple.example.":  {"v=DMARC1; p=none;", "v=DMARC1"},
			"example.com._report._dmarc.malformed.example.": {"v=DMARC1; p=none; p=none;"},
		},
		Fail: []string{
			"txt example.com._report._dmarc.temperror.example.",
		},
	}

	test := func(dom, extdom string, expStatus Status, expAccepts bool, expErr error) {
		t.Helper()

		accepts, status, _, _, _, err := LookupExternalReportsAccepted(context.Background(), pkglog.Logger, resolver, dns.Domain{ASCII: dom}, dns.Domain{ASCII: extdom})
		if (err == nil) != (expErr == nil) || err != nil && !errors.Is(err, expErr) {
			t.Fatalf("got err %#v, expected %#v", err, expErr)
		}
		if status != expStatus || accepts != expAccepts {
			t.Fatalf("got status %s, accepts %v, expected %v, %v", status, accepts, expStatus, expAccepts)
		}
	}

	r := DefaultRecord
	r.Policy = PolicyNone
	test("example.com", "simple.example", StatusNone, true, nil)
	test("example.org", "simple.example", StatusNone, false, ErrNoRecord)
	test("example.com", "simple2.example", StatusNone, true, nil)
	test("example.com", "one.example", StatusNone, true, nil)
	test("example.com", "absent.example", StatusNone, false, ErrNoRecord)
	test("example.com", "multiple.example", StatusNone, true, nil)
	test("example.com", "malformed.example", StatusPermerror, false, ErrSyntax)
	test("example.com", "temperror.example", StatusTemperror, false, ErrDNS)
}

func TestVerify(t *testing.T) {
	resolver := dns.MockResolver{
		TXT: map[string][]string{
			"_dmarc.reject.example.":    {"v=DMARC1; p=reject"},
			"_dmarc.strict.example.":    {"v=DMARC1; p=reject; adkim=s; aspf=s"},
			"_dmarc.test.example.":      {"v=DMARC1; p=reject; pct=0"},
			"_dmarc.subnone.example.":   {"v=DMARC1; p=reject; sp=none"},
			"_dmarc.none.example.":      {"v=DMARC1; p=none"},
			"_dmarc.malformed.example.": {"v=DMARC1; p=bogus"},
			"_dmarc.example.com.":       {"v=DMARC1; p=reject"},
		},
		Fail: []string{
			"txt _dmarc.temperror.example.",
		},
	}

	equalResult := func(got, exp Result) bool {
		if reflect.DeepEqual(got, exp) {
			return true
		}
		if got.Err != nil && exp.Err != nil && (got.Err == exp.Err || errors.Is(got.Err, exp.Err)) {
			got.Err = nil
			exp.Err = nil
			return reflect.DeepEqual(got, exp)
		}
		return false
	}

	test := func(fromDom string, dkimResults []dkim.Result, spfResult spf.Status, spfIdentity *dns.Domain, expUseResult bool, expResult Result) {
		t.Helper()

		from, err := dns.ParseDomain(fromDom)
		if err != nil {
			t.Fatalf("parsing domain: %v", err)
		}
		useResult, result := Verify(context.Background(), pkglog.Logger, resolver, from, dkimResults, spfResult, spfIdentity, true)
		if useResult != expUseResult || !equalResult(result, expResult) {
			t.Fatalf("verify: got useResult %v, result %#v, expected %v %#v", useResult, result, expUseResult, expResult)
		}
	}

	// Basic case, reject policy and no dkim or spf results.
	reject := DefaultRecord
	reject.Policy = PolicyReject
	test("reject.example",
		[]dkim.Result{},
		spf.StatusNone,
		nil,
		true, Result{true, StatusFail, false, false, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// Accept with spf pass.
	test("reject.example",
		[]dkim.Result{},
		spf.StatusPass,
		&dns.Domain{ASCII: "sub.reject.example"},
		true, Result{false, StatusPass, true, false, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// Accept with dkim pass.
	test("reject.example",
		[]dkim.Result{
			{
				Status: dkim.StatusPass,
				Sig: &dkim.Sig{ // Just the minimum fields needed.
					Domain: dns.Domain{ASCII: "sub.reject.example"},
				},
				Record: &dkim.Record{},
			},
		},
		spf.StatusFail,
		&dns.Domain{ASCII: "reject.example"},
		true, Result{false, StatusPass, false, true, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// Reject due to spf and dkim "strict".
	strict := DefaultRecord
	strict.Policy = PolicyReject
	strict.ADKIM = AlignStrict
	strict.ASPF = AlignStrict
	test("strict.example",
		[]dkim.Result{
			{
				Status: dkim.StatusPass,
				Sig: &dkim.Sig{ // Just the minimum fields needed.
					Domain: dns.Domain{ASCII: "sub.strict.example"},
				},
				Record: &dkim.Record{},
			},
		},
		spf.StatusPass,
		&dns.Domain{ASCII: "sub.strict.example"},
		true, Result{true, StatusFail, false, false, dns.Domain{ASCII: "strict.example"}, &strict, "", false, nil, PolicyReject},
	)

	// No dmarc policy, nothing to say.
	test("absent.example",
		[]dkim.Result{},
		spf.StatusNone,
		nil,
		false, Result{false, StatusNone, false, false, dns.Domain{ASCII: "absent.example"}, nil, "", false, ErrNoRecord, ""},
	)

	// No dmarc policy, spf pass does nothing.
	test("absent.example",
		[]dkim.Result{},
		spf.StatusPass,
		&dns.Domain{ASCII: "absent.example"},
		false, Result{false, StatusNone, false, false, dns.Domain{ASCII: "absent.example"}, nil, "", false, ErrNoRecord, ""},
	)

	none := DefaultRecord
	none.Policy = PolicyNone
	// Policy none results in no reject.
	test("none.example",
		[]dkim.Result{},
		spf.StatusPass,
		&dns.Domain{ASCII: "none.example"},
		true, Result{false, StatusPass, true, false, dns.Domain{ASCII: "none.example"}, &none, "", false, nil, PolicyNone},
	)

	// No actual reject due to pct=0.
	testr := DefaultRecord
	testr.Policy = PolicyReject
	testr.Percentage = 0
	test("test.example",
		[]dkim.Result{},
		spf.StatusNone,
		nil,
		false, Result{true, StatusFail, false, false, dns.Domain{ASCII: "test.example"}, &testr, "sampled_out", false, nil, PolicyReject},
	)

	// No reject if subdomain has "none" policy.
	sub := DefaultRecord
	sub.Policy = PolicyReject
	sub.SubdomainPolicy = PolicyNone
	test("sub.subnone.example",
		[]dkim.Result{},
		spf.StatusFail,
		&dns.Domain{ASCII: "sub.subnone.example"},
		true, Result{false, StatusFail, false, false, dns.Domain{ASCII: "subnone.example"}, &sub, "", false, nil, PolicyNone},
	)

	// No reject if spf temperror and no other pass.
	test("reject.example",
		[]dkim.Result{},
		spf.StatusTemperror,
		&dns.Domain{ASCII: "mail.reject.example"},
		true, Result{false, StatusTemperror, false, false, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// No reject if dkim temperror and no other pass.
	test("reject.example",
		[]dkim.Result{
			{
				Status: dkim.StatusTemperror,
				Sig: &dkim.Sig{ // Just the minimum fields needed.
					Domain: dns.Domain{ASCII: "sub.reject.example"},
				},
				Record: &dkim.Record{},
			},
		},
		spf.StatusNone,
		nil,
		true, Result{false, StatusTemperror, false, false, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// Reject if spf temperror for a domain not aligned with the From domain: the
	// sender controls its DNS.
	test("reject.example",
		[]dkim.Result{},
		spf.StatusTemperror,
		&dns.Domain{ASCII: "attacker.example"},
		true, Result{true, StatusFail, false, false, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// Reject if dkim temperror for a signature not aligned with the From domain.
	test("reject.example",
		[]dkim.Result{
			{
				Status: dkim.StatusTemperror,
				Sig: &dkim.Sig{ // Just the minimum fields needed.
					Domain: dns.Domain{ASCII: "attacker.example"},
				},
				Record: &dkim.Record{},
			},
		},
		spf.StatusNone,
		nil,
		true, Result{true, StatusFail, false, false, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// No reject if spf temperror but still dkim pass.
	test("reject.example",
		[]dkim.Result{
			{
				Status: dkim.StatusPass,
				Sig: &dkim.Sig{ // Just the minimum fields needed.
					Domain: dns.Domain{ASCII: "sub.reject.example"},
				},
				Record: &dkim.Record{},
			},
		},
		spf.StatusTemperror,
		&dns.Domain{ASCII: "mail.reject.example"},
		true, Result{false, StatusPass, false, true, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// No reject if dkim temperror but still spf pass.
	test("reject.example",
		[]dkim.Result{
			{
				Status: dkim.StatusTemperror,
				Sig: &dkim.Sig{ // Just the minimum fields needed.
					Domain: dns.Domain{ASCII: "sub.reject.example"},
				},
				Record: &dkim.Record{},
			},
		},
		spf.StatusPass,
		&dns.Domain{ASCII: "mail.reject.example"},
		true, Result{false, StatusPass, true, false, dns.Domain{ASCII: "reject.example"}, &reject, "", false, nil, PolicyReject},
	)

	// Bad DMARC record results in permerror without reject.
	test("malformed.example",
		[]dkim.Result{},
		spf.StatusNone,
		nil,
		false, Result{false, StatusPermerror, false, false, dns.Domain{ASCII: "malformed.example"}, nil, "", false, ErrSyntax, ""},
	)

	// DKIM domain that is higher-level than organizational can not result in a pass. ../rfc/7489:525
	test("example.com",
		[]dkim.Result{
			{
				Status: dkim.StatusPass,
				Sig: &dkim.Sig{ // Just the minimum fields needed.
					Domain: dns.Domain{ASCII: "com"},
				},
				Record: &dkim.Record{},
			},
		},
		spf.StatusNone,
		nil,
		true, Result{true, StatusFail, false, false, dns.Domain{ASCII: "example.com"}, &reject, "", false, nil, PolicyReject},
	)
}

// TestTreeWalk checks with which domains a From domain is aligned, and which policy
// applies. ../rfc/9989:1159 ../rfc/9989:3412
func TestTreeWalk(t *testing.T) {
	resolver := dns.MockResolver{
		TXT: map[string][]string{
			"_dmarc.example.com.":      {"v=DMARC1; p=reject; sp=quarantine; np=none"},
			"_dmarc.mail.example.com.": {"v=DMARC1; p=none"},
			"_dmarc.dept.example.com.": {"v=DMARC1; p=reject; psd=n"},

			// The public suffix domain with a record, from the RFC.
			"_dmarc.bank.example.":       {"v=DMARC1; p=reject; psd=y"},
			"_dmarc.giant.bank.example.": {"v=DMARC1; p=reject"},

			// On the public suffix list, with a record for just itself.
			"_dmarc.gov.br.": {"v=DMARC1; p=reject"},

			// Only the subdomain has a record.
			"_dmarc.news.example.org.": {"v=DMARC1; p=reject"},

			"_dmarc.strict.example.net.":  {"v=DMARC1; p=reject; adkim=s; aspf=s"},
			"_dmarc.testing.example.net.": {"v=DMARC1; p=reject; t=y"},
			"_dmarc.parent.example.net.":  {"v=DMARC1; p=reject"},
		},
		A: map[string][]string{"sub.example.com.": {"10.0.0.1"}},
		Fail: []string{
			"txt _dmarc.net.", // Public suffix, cannot be the organization.
			"txt _dmarc.temperror.parent.example.net.",
			"txt _dmarc.temperror.example.",
		},
	}

	test := func(from, identity string, expStatus Status, expDomain string, expReject bool, expOverride string) {
		t.Helper()
		for _, viaDKIM := range []bool{false, true} {
			id := dns.Domain{ASCII: identity}
			var use bool
			var r Result
			if viaDKIM {
				use, r = Verify(context.Background(), pkglog.Logger, resolver, dns.Domain{ASCII: from}, []dkim.Result{{Status: dkim.StatusPass, Sig: &dkim.Sig{Domain: id}}}, spf.StatusNone, nil, true)
			} else {
				use, r = Verify(context.Background(), pkglog.Logger, resolver, dns.Domain{ASCII: from}, nil, spf.StatusPass, &id, true)
			}
			if r.Status != expStatus || r.Domain.ASCII != expDomain || r.Reject != expReject || r.Override != expOverride || r.Record != nil && use != (expOverride == "") {
				t.Errorf("from %s, identity %s, dkim %v: got %v %#v", from, identity, viaDKIM, use, r)
			}
		}
	}

	// Policies: own record, "sp" for a name that exists, "np" for one that does not.
	test("example.com", "other.example", StatusFail, "example.com", true, "")
	test("mail.example.com", "other.example", StatusFail, "mail.example.com", false, "")
	test("sub.example.com", "other.example", StatusFail, "example.com", true, "")
	test("absent.example.com", "other.example", StatusFail, "example.com", false, "")
	test("a.b.mail.example.com", "other.example", StatusFail, "example.com", false, "")

	// The highest record is the organization, unless a lower one says it is.
	test("mail.example.com", "sub.example.com", StatusPass, "mail.example.com", false, "")
	test("dept.example.com", "x.dept.example.com", StatusPass, "dept.example.com", false, "")
	test("dept.example.com", "sub.example.com", StatusFail, "dept.example.com", true, "")
	test("example.com", "dept.example.com", StatusFail, "example.com", true, "")

	// Many labels.
	test("a.b.c.d.e.f.g.h.i.j.k.example.com", "signing.example.com", StatusPass, "example.com", false, "")

	// Public suffix with "psd=y": its policy is for domains without their own.
	test("giant.bank.example", "mail.giant.bank.example", StatusPass, "giant.bank.example", false, "")
	test("giant.bank.example", "mail.mega.bank.example", StatusFail, "giant.bank.example", true, "")
	test("mega.bank.example", "giant.bank.example", StatusFail, "bank.example", true, "")
	test("mega.bank.example", "mail.mega.bank.example", StatusPass, "bank.example", false, "")

	// Domains below a public suffix without "psd=y" are not one organization.
	test("agency.gov.br", "attacker.gov.br", StatusNone, "agency.gov.br", false, "")
	test("gov.br", "attacker.gov.br", StatusFail, "gov.br", true, "")

	// Not aligned, but it was with only the public suffix list.
	test("news.example.org", "example.org", StatusFail, "news.example.org", true, "local_policy")
	test("news.example.org", "other.example", StatusFail, "news.example.org", true, "")

	test("strict.example.net", "strict.example.net", StatusPass, "strict.example.net", false, "")
	test("strict.example.net", "x.strict.example.net", StatusFail, "strict.example.net", true, "")
	test("testing.example.net", "other.example", StatusFail, "testing.example.net", true, "policy_test_mode")

	// Temporary errors.
	test("parent.example.net", "temperror.parent.example.net", StatusTemperror, "parent.example.net", false, "")
	test("parent.example.net", "temperror.example", StatusFail, "parent.example.net", true, "")
	test("temperror.example", "other.example", StatusTemperror, "temperror.example", false, "")
}
