package dmarc

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	// ../rfc/9989:3104

	// bad cases
	bad := func(s string) {
		t.Helper()
		_, _, err := ParseRecord(s)
		if err == nil {
			t.Fatalf("got parse success, expected error")
		}
	}
	bad("")
	bad("v=")
	bad("v=DMARC12")                  // "2" leftover
	bad("v=dmarc1; p=none")           // dmarc1 is case-sensitive
	bad("v=DMARC1 p=none")            // missing ;
	bad("p=none; v=DMARC1")           // v must be first
	bad("v=DMARC1")                   // missing p, no rua
	bad("v=DMARC1;;")                 // missing p, no rua
	bad("v=DMARC1; sp=reject")        // missing p, no rua
	bad("v=DMARC1; p=badvalue")       // invalid p, no rua
	bad("v=DMARC1; p=none bad")       // invalid p, no rua
	bad("v=DMARC1; p=reject; sp=bad") // invalid sp, no rua
	bad("v=DMARC1; p=reject; np=bad") // invalid np, no rua
	bad("v=DMARC1; p=bad; rua=bogus") // no valid rua
	bad("v=DMARC1; p=none; p=none")   // dup
	bad("v=DMARC1; p=none; p=reject") // dup

	// Other tags with a syntax error are ignored. ../rfc/9989:1018
	for _, s := range []string{
		"adkim=x", "adkim=ss", "aspf=123", "psd=x", "t=maybe", "bogus", "=x",
		"ri=", "ri=-1", "ri=99999999999999999999999999999999999999", "ri=123bad", "ri=bad",
		"fo=", "fo=01", "fo=bad", "rf=bad-trailing-dash-", "rf=", "rf=bad.non-alphadigitdash",
		"pct=110", "pct=bogus", "pct=", "rua=", "rua=bogus", "rua=mailto:dmarc-feedback@example.com!",
		"rua=mailto:dmarc-feedback@example.com!99999999999999999999999999999999999999999999999",
		"rua=mailto:dmarc-feedback@example.com!10p",
	} {
		r, _, err := ParseRecord("v=DMARC1; " + s + "; p=reject")
		if err != nil || len(r.Invalid) != 1 {
			t.Fatalf("%s: got record %#v, error %v", s, r, err)
		}
		r.Invalid = nil
		exp := DefaultRecord
		exp.Policy = PolicyReject
		if !reflect.DeepEqual(r, &exp) {
			t.Fatalf("%s: got:\n%#v\nexpected:\n%#v", s, r, &exp)
		}
	}

	valid := func(s string, exp Record) {
		t.Helper()

		r, _, err := ParseRecord(s)
		if err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		if !reflect.DeepEqual(r, &exp) {
			t.Fatalf("got:\n%#v\nexpected:\n%#v", r, &exp)
		}
	}

	// Return a record with default values, and overrides from r. Only for the fields used below.
	record := func(r Record) Record {
		rr := DefaultRecord
		if r.Policy != "" {
			rr.Policy = r.Policy
		}
		if r.SubdomainPolicy != "" {
			rr.SubdomainPolicy = r.SubdomainPolicy
		}
		if r.AggregateReportAddresses != nil {
			rr.AggregateReportAddresses = r.AggregateReportAddresses
		}
		if r.FailureReportAddresses != nil {
			rr.FailureReportAddresses = r.FailureReportAddresses
		}
		if r.Percentage != 0 {
			rr.Percentage = r.Percentage
		}
		rr.Invalid = r.Invalid
		return rr
	}

	valid("v=DMARC1; rua=mailto:mjl@mox.example", record(Record{
		Policy: "none",
		AggregateReportAddresses: []URI{
			{Address: "mailto:mjl@mox.example"},
		},
	})) // ../rfc/9989:1320
	valid("v=DMARC1; p=reject; sp=invalid; rua=mailto:mjl@mox.example", record(Record{
		Invalid: []string{`sp=invalid: expected on one [none quarantine reject] (remain "invalid")`},
		Policy:  "none",
		AggregateReportAddresses: []URI{
			{Address: "mailto:mjl@mox.example"},
		},
	})) // ../rfc/9989:1320
	valid("v=DMARC1; sp=reject; p=reject", record(Record{Policy: "reject", SubdomainPolicy: "reject"}))
	valid("v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com", record(Record{
		Policy: "none",
		AggregateReportAddresses: []URI{
			{Address: "mailto:dmarc-feedback@example.com"},
		},
	}))
	valid("v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com;ruf=mailto:auth-reports@example.com", record(Record{
		Policy: "none",
		AggregateReportAddresses: []URI{
			{Address: "mailto:dmarc-feedback@example.com"},
		},
		FailureReportAddresses: []URI{
			{Address: "mailto:auth-reports@example.com"},
		},
	}))
	valid("v=DMARC1; p=quarantine; rua=mailto:dmarc-feedback@example.com,mailto:tld-test@thirdparty.example.net!10m; pct=25", record(Record{
		Policy: "quarantine",
		AggregateReportAddresses: []URI{
			{Address: "mailto:dmarc-feedback@example.com"},
			{Address: "mailto:tld-test@thirdparty.example.net", MaxSize: 10, Unit: "m"},
		},
		Percentage: 25,
	}))

	// Keywords are case-insensitive, addresses are not. Also at the end of the record.
	valid("v=DMARC1; p=reject; rua=mailto:Reports@example.com; ruf=mailto:Reports@example.com; sp=None", record(Record{
		Policy:                   "reject",
		SubdomainPolicy:          "none",
		AggregateReportAddresses: []URI{{Address: "mailto:Reports@example.com"}},
		FailureReportAddresses:   []URI{{Address: "mailto:Reports@example.com"}},
	}))
	valid("v=DMARC1; p=reject; sp=Quarantine", record(Record{Policy: "reject", SubdomainPolicy: "quarantine"}))

	valid("V = DMARC1 ; P = reject ;\tSP=none; unknown \t=\t ignored-future-value \t ; adkim=s; aspf=s; rua=mailto:dmarc-feedback@example.com  ,\t\tmailto:tld-test@thirdparty.example.net!10m; RUF=mailto:auth-reports@example.com  ,\t\tmailto:tld-test@thirdparty.example.net!0G; RI = 123; FO = 0:1:d:s ; RF= afrf : other; Pct = 0",
		Record{
			Version:         "DMARC1",
			Policy:          "reject",
			SubdomainPolicy: "none",
			PSD:             "u",
			ADKIM:           "s",
			ASPF:            "s",
			AggregateReportAddresses: []URI{
				{Address: "mailto:dmarc-feedback@example.com"},
				{Address: "mailto:tld-test@thirdparty.example.net", MaxSize: 10, Unit: "m"},
			},
			FailureReportAddresses: []URI{
				{Address: "mailto:auth-reports@example.com"},
				{Address: "mailto:tld-test@thirdparty.example.net", MaxSize: 0, Unit: "g"},
			},
			AggregateReportingInterval: 123,
			FailureReportingOptions:    []string{"0", "1", "d", "s"},
			ReportingFormat:            []string{"afrf", "other"},
			Percentage:                 0,
		},
	)
}

// TestRecordString checks that a record with all fields set is the same after
// formatting and parsing it.
func TestRecordString(t *testing.T) {
	exp := Record{
		Version:                    "DMARC1",
		Policy:                     "reject",
		SubdomainPolicy:            "none",
		NonexistentPolicy:          "quarantine",
		PSD:                        "n",
		Testing:                    true,
		AggregateReportAddresses:   []URI{{Address: "mailto:a@example.com", MaxSize: 10, Unit: "m"}},
		FailureReportAddresses:     []URI{{Address: "mailto:f@example.com"}},
		ADKIM:                      "s",
		ASPF:                       "s",
		AggregateReportingInterval: 123,
		FailureReportingOptions:    []string{"1", "d"},
		ReportingFormat:            []string{"afrf", "other"},
		Percentage:                 50,
	}
	r, _, err := ParseRecord(exp.String())
	if err != nil {
		t.Fatalf("parsing %q: %v", exp.String(), err)
	}
	if !reflect.DeepEqual(*r, exp) {
		t.Fatalf("got %#v, expected %#v", *r, exp)
	}
}
