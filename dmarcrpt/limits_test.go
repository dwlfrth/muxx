package dmarcrpt

import (
	"errors"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/moxio"
)

// TestParseLimits checks that reports that take a lot of memory once parsed are
// refused: 20 MB of empty records, a few KB compressed, took 1.5 GB.
func TestParseLimits(t *testing.T) {
	record := `<record><row><source_ip>10.0.0.1</source_ip><count>1</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><envelope_to>a.example</envelope_to><envelope_from>b.example</envelope_from><header_from>b.example</header_from></identifiers><auth_results><dkim><domain>b.example</domain><selector>s</selector><result>pass</result><human_result>ok</human_result></dkim><dkim><domain>b.example</domain><selector>s</selector><result>pass</result><human_result>ok</human_result></dkim><spf><domain>b.example</domain><scope>mfrom</scope><result>pass</result></spf></auth_results></record>`
	report := func(s string, n int) string { return "<feedback>" + strings.Repeat(s, n) + "</feedback>" }

	if f, err := ParseReport(strings.NewReader(report(record, MaxRecords))); err != nil || len(f.Records) != MaxRecords {
		t.Fatalf("report with maximum records: got err %v", err)
	}
	for name, s := range map[string]string{
		"records":    report("<record/>", MaxRecords+1),
		"elements":   "<feedback><record><auth_results>" + strings.Repeat("<dkim/>", 800_000) + "</auth_results></record></feedback>",
		"attributes": "<feedback" + strings.Repeat(" a=''", 800_000) + "></feedback>",
	} {
		if _, err := ParseReport(strings.NewReader(s)); !errors.Is(err, moxio.ErrLimit) {
			t.Errorf("report with too many %s: got err %v, expected moxio.ErrLimit", name, err)
		}
	}
}
