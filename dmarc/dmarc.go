// Package dmarc implements DMARC (Domain-based Message Authentication,
// Reporting, and Conformance; RFC 9989) verification.
//
// DMARC is a mechanism for verifying ("authenticating") the address in the "From"
// message header, since users will look at that header to identify the sender of a
// message. DMARC compares the "From"-(sub)domain against the SPF and/or
// DKIM-validated domains, based on the DMARC policy that a domain has published in
// DNS as TXT record under "_dmarc.<domain>". A DMARC policy can also ask for
// feedback about evaluations by other email servers, for monitoring/debugging
// problems with email delivery.
package dmarc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	mathrand2 "math/rand/v2"
	"strings"
	"time"

	"github.com/dwlfrth/muxx/dkim"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/publicsuffix"
	"github.com/dwlfrth/muxx/spf"
	"github.com/dwlfrth/muxx/stub"
)

var (
	MetricVerify stub.HistogramVec = stub.HistogramVecIgnore{}
)

// Lookup errors.
var (
	ErrNoRecord        = errors.New("dmarc: no dmarc dns record")
	ErrMultipleRecords = errors.New("dmarc: multiple dmarc dns records") // Must also be treated as if domain does not implement DMARC.
	ErrDNS             = errors.New("dmarc: dns lookup")
	ErrSyntax          = errors.New("dmarc: malformed dmarc dns record")
)

// Status is the result of DMARC policy evaluation, for use in an Authentication-Results header.
type Status string

// ../rfc/9989:2099

const (
	StatusNone      Status = "none"      // No DMARC TXT DNS record found.
	StatusPass      Status = "pass"      // SPF and/or DKIM pass with identifier alignment.
	StatusFail      Status = "fail"      // Either both SPF and DKIM failed or identifier did not align with a pass.
	StatusTemperror Status = "temperror" // Typically a DNS lookup. A later attempt may results in a conclusion.
	StatusPermerror Status = "permerror" // Typically a malformed DMARC DNS record.
)

// Result is a DMARC policy evaluation.
type Result struct {
	// Whether to reject the message based on policies. If false, the message should
	// not necessarily be accepted: other checks such as reputation-based and
	// content-based analysis may lead to reject the message.
	Reject bool
	// Result of DMARC validation. A message can fail validation, but still
	// not be rejected, e.g. if the policy is "none".
	Status          Status
	AlignedSPFPass  bool
	AlignedDKIMPass bool
	// Domain with the DMARC DNS record. May be the organizational domain instead of
	// the domain in the From-header.
	Domain dns.Domain
	// Parsed DMARC record.
	Record *Record
	// If not empty, why the policy should not be applied even though it asks to reject:
	// "policy_test_mode", "sampled_out" or "local_policy", as in aggregate reports.
	Override string
	// Whether DMARC DNS response was DNSSEC-signed, regardless of whether SPF/DKIM records were DNSSEC-signed.
	RecordAuthentic bool
	// Details about possible error condition, e.g. when parsing the DMARC record failed.
	Err error
	// Policy of the record for the From-domain, from "p", "sp" or "np".
	Policy Policy
}

// Lookup looks up the DMARC policy for the domain in the "From"-header of a message,
// from the TXT record at "_dmarc.<domain>".
//
// If no DMARC record is found for the "From"-domain, the record of its
// organizational domain is used, or else that of its public suffix domain, both
// found with a DNS tree walk: E.g. for "sub.example.com", the records of
// "example.com" and "com" are looked up. The returned domain is the domain with the
// DMARC record, or msgFrom if there is none.
//
// rauthentic indicates if the DNS results were DNSSEC-verified.
func Lookup(ctx context.Context, elog *slog.Logger, resolver dns.Resolver, msgFrom dns.Domain) (status Status, domain dns.Domain, record *Record, txt string, rauthentic bool, rerr error) {
	return newWalker(ctx, elog, resolver).policy(msgFrom)
}

// OrganizationalDomain returns the domain that determines which domains belong to
// the same organization as domain, using a DNS tree walk for DMARC records.
func OrganizationalDomain(ctx context.Context, elog *slog.Logger, resolver dns.Resolver, domain dns.Domain) (dns.Domain, error) {
	org, _, err := newWalker(ctx, elog, resolver).organization(domain)
	return org, err
}

// walker does DNS tree walks, looking up each record once.
type walker struct {
	ctx      context.Context
	log      mlog.Log
	resolver dns.Resolver
	lookups  map[string]lookup
}

type lookup struct {
	status    Status  // StatusNone, or an error status.
	record    *Record // Not nil if there is a single DMARC record, also if its policy is invalid.
	txt       string
	authentic bool
	err       error
}

func newWalker(ctx context.Context, elog *slog.Logger, resolver dns.Resolver) *walker {
	return &walker{ctx, mlog.New("dmarc", elog), resolver, map[string]lookup{}}
}

func (w *walker) lookup(domain dns.Domain) lookup {
	l, ok := w.lookups[domain.ASCII]
	if !ok {
		l = lookupRecord(w.ctx, w.resolver, domain)
		w.lookups[domain.ASCII] = l
	}
	return l
}

func (w *walker) policy(msgFrom dns.Domain) (status Status, domain dns.Domain, record *Record, txt string, rauthentic bool, rerr error) {
	start := time.Now()
	defer func() {
		w.log.Debugx("dmarc lookup result", rerr,
			slog.Any("fromdomain", msgFrom),
			slog.Any("status", status),
			slog.Any("domain", domain),
			slog.Any("record", record),
			slog.Duration("duration", time.Since(start)))
	}()

	// ../rfc/9989:1286
	from := w.lookup(msgFrom)
	if from.status != StatusNone {
		return from.status, msgFrom, nil, from.txt, from.authentic, from.err
	} else if from.record != nil {
		return StatusNone, msgFrom, from.record, from.txt, from.authentic, nil
	}

	org, psd, err := w.organization(msgFrom)
	if err != nil {
		return StatusTemperror, msgFrom, nil, "", false, err
	}
	authentic := from.authentic
	for _, d := range []dns.Domain{org, psd} {
		if d.IsZero() {
			continue
		}
		l := w.lookup(d)
		authentic = authentic && l.authentic
		if l.status != StatusNone {
			return l.status, d, nil, l.txt, authentic, l.err
		} else if l.record != nil {
			return StatusNone, d, l.record, l.txt, authentic, nil
		}
	}
	return StatusNone, msgFrom, nil, "", authentic, from.err
}

// organization does a DNS tree walk to find the organizational domain of domain,
// and the public suffix domain above it, which is zero if there is none with a
// record that says so ("psd=y"). An error is always a temporary DNS error.
// ../rfc/9989:1230 ../rfc/9989:1385
func (w *walker) organization(domain dns.Domain) (org, psd dns.Domain, err error) {
	total := strings.Count(domain.ASCII, ".") + 1
	org = domain
	for n := total; n > 0; n-- {
		if n < total && n > 7 {
			// At most 8 lookups.
			n = 7
		}
		name := lastLabels(domain, n)
		l := w.lookup(name)
		if n < total && (l.status == StatusTemperror || l.record != nil && l.record.PSD == "u") && publicsuffix.IsPublicSuffix(w.ctx, w.log.Logger, name) {
			// Many public suffixes have a record for just their own name, without "psd=y": 1403
			// of the 1416 with a record, on 2026-12-27. If we would use those, all domains
			// below them would be one organization, and pass DMARC for each other.
			// ../rfc/9989:2624
			continue
		}
		if l.status == StatusTemperror {
			return dns.Domain{}, dns.Domain{}, l.err
		} else if l.record == nil {
			continue
		}
		if l.record.PSD == "y" && n < total {
			return lastLabels(domain, n+1), name, nil
		}
		org = name
		if l.record.PSD != "u" {
			break
		}
	}
	return org, dns.Domain{}, nil
}

// lastLabels returns the domain of the last n labels of d.
func lastLabels(d dns.Domain, n int) dns.Domain {
	last := func(s string) string {
		l := strings.Split(s, ".")
		return strings.Join(l[max(0, len(l)-n):], ".")
	}
	r := dns.Domain{ASCII: last(d.ASCII), Unicode: last(d.Unicode)}
	if r.Unicode == r.ASCII {
		r.Unicode = ""
	}
	return r
}

// declared returns whether a record says ("psd=") what the organizational domain of
// domain is.
func (w *walker) declared(domain dns.Domain) bool {
	org, psd, err := w.organization(domain)
	if err != nil || !psd.IsZero() {
		return true
	}
	r := w.lookup(org).record
	return r != nil && r.PSD == "n"
}

func lookupRecord(ctx context.Context, resolver dns.Resolver, domain dns.Domain) (l lookup) {
	name := "_dmarc." + domain.ASCII + "."
	txts, result, err := dns.WithPackage(resolver, "dmarc").LookupTXT(ctx, name)
	l = lookup{status: StatusNone, authentic: result.Authentic, err: ErrNoRecord}
	if err != nil && !dns.IsNotFound(err) {
		l.status = StatusTemperror
		l.err = fmt.Errorf("%w: %s", ErrDNS, err)
		return l
	}
	for _, txt := range txts {
		r, isdmarc, err := ParseRecord(txt)
		if !isdmarc {
			continue
		}
		if l.record != nil {
			// ../rfc/9989:1221
			return lookup{status: StatusNone, authentic: result.Authentic, err: ErrMultipleRecords}
		}
		l.record = r
		l.txt = txt
		l.err = nil
		if err != nil {
			l.status = StatusPermerror
			l.err = fmt.Errorf("%w: %s", ErrSyntax, err)
		}
	}
	return l
}

// exists returns whether a domain exists in DNS.
//
// shortcut: our resolver does not tell a name that does not exist from one without
// records of the requested type. A name with only other types is taken as not
// existing. ../rfc/9989:2915
func (w *walker) exists(domain dns.Domain) bool {
	resolver := dns.WithPackage(w.resolver, "dmarc")
	name := domain.ASCII + "."
	_, _, err := resolver.LookupIP(w.ctx, "ip", name)
	if dns.IsNotFound(err) {
		_, _, err = resolver.LookupMX(w.ctx, name)
	}
	if dns.IsNotFound(err) {
		_, _, err = resolver.LookupTXT(w.ctx, name)
	}
	return !dns.IsNotFound(err)
}

func lookupReportsRecord(ctx context.Context, resolver dns.Resolver, dmarcDomain, extDestDomain dns.Domain) (Status, []*Record, []string, bool, error) {
	// ../rfc/7489:1566
	name := dmarcDomain.ASCII + "._report._dmarc." + extDestDomain.ASCII + "."
	txts, result, err := dns.WithPackage(resolver, "dmarc").LookupTXT(ctx, name)
	if err != nil && !dns.IsNotFound(err) {
		return StatusTemperror, nil, nil, result.Authentic, fmt.Errorf("%w: %s", ErrDNS, err)
	}
	var records []*Record
	var texts []string
	rerr := ErrNoRecord
	for _, txt := range txts {
		r, isdmarc, err := ParseRecordNoRequired(txt)
		if !isdmarc {
			// ../rfc/7489:1586
			continue
		}
		texts = append(texts, txt)
		records = append(records, r)
		if err != nil {
			return StatusPermerror, records, texts, result.Authentic, fmt.Errorf("%w: %s", ErrSyntax, err)
		}
		// Multiple records are allowed for the _report record, unlike for policies. ../rfc/7489:1593
		rerr = nil
	}
	return StatusNone, records, texts, result.Authentic, rerr
}

// LookupExternalReportsAccepted returns whether the extDestDomain has opted in
// to receiving dmarc reports for dmarcDomain (where the dmarc record was found),
// through a "._report._dmarc." DNS TXT DMARC record.
//
// accepts is true if the external domain has opted in.
// If a temporary error occurred, the returned status is StatusTemperror, and a
// later retry may give an authoritative result.
// The returned error is ErrNoRecord if no opt-in DNS record exists, which is
// not a failure condition.
//
// authentic indicates if the DNS results were DNSSEC-verified.
func LookupExternalReportsAccepted(ctx context.Context, elog *slog.Logger, resolver dns.Resolver, dmarcDomain dns.Domain, extDestDomain dns.Domain) (accepts bool, status Status, records []*Record, txts []string, authentic bool, rerr error) {
	log := mlog.New("dmarc", elog)
	start := time.Now()
	defer func() {
		log.Debugx("dmarc externalreports result", rerr,
			slog.Bool("accepts", accepts),
			slog.Any("dmarcdomain", dmarcDomain),
			slog.Any("extdestdomain", extDestDomain),
			slog.Any("records", records),
			slog.Duration("duration", time.Since(start)))
	}()

	status, records, txts, authentic, rerr = lookupReportsRecord(ctx, resolver, dmarcDomain, extDestDomain)
	accepts = rerr == nil
	return accepts, status, records, txts, authentic, rerr
}

// Verify evaluates the DMARC policy for the domain in the From-header of a
// message given the DKIM and SPF evaluation results.
//
// applyRandomPercentage determines whether the records "pct" is honored. This
// field specifies the percentage of messages the DMARC policy is applied to. It
// is used for slow rollout of DMARC policies and should be honored during normal
// email processing. RFC 9989 replaced it with a test mode, "t=y", but records still
// have it.
//
// Verify always returns the result of verifying the DMARC policy
// against the message (for inclusion in Authentication-Result headers).
//
// useResult indicates if the result should be applied in a policy decision. If not,
// there is no record, or Override in the result has the reason.
func Verify(ctx context.Context, elog *slog.Logger, resolver dns.Resolver, msgFrom dns.Domain, dkimResults []dkim.Result, spfResult spf.Status, spfIdentity *dns.Domain, applyRandomPercentage bool) (useResult bool, result Result) {
	log := mlog.New("dmarc", elog)
	start := time.Now()
	defer func() {
		use := "no"
		if useResult {
			use = "yes"
		}
		reject := "no"
		if result.Reject {
			reject = "yes"
		}
		MetricVerify.ObserveLabels(float64(time.Since(start))/float64(time.Second), string(result.Status), reject, use)
		log.Debugx("dmarc verify result", result.Err,
			slog.Any("fromdomain", msgFrom),
			slog.Any("dkimresults", dkimResults),
			slog.Any("spfresult", spfResult),
			slog.Any("status", result.Status),
			slog.Bool("reject", result.Reject),
			slog.Bool("use", useResult),
			slog.Duration("duration", time.Since(start)))
	}()

	w := newWalker(ctx, elog, resolver)
	status, recordDomain, record, _, authentic, err := w.policy(msgFrom)
	if record == nil {
		return false, Result{Status: status, Domain: recordDomain, RecordAuthentic: authentic, Err: err}
	}
	result.Domain = recordDomain
	result.Record = record
	result.RecordAuthentic = authentic

	// We treat "quarantine" and "reject" the same.
	// ../rfc/9989:1302
	policy := record.Policy
	if recordDomain != msgFrom {
		if record.SubdomainPolicy != PolicyEmpty {
			policy = record.SubdomainPolicy
		}
		if record.NonexistentPolicy != PolicyEmpty && record.NonexistentPolicy != policy && !w.exists(msgFrom) {
			policy = record.NonexistentPolicy
		}
	}
	result.Reject = policy != PolicyNone
	result.Policy = policy

	var fromOrg dns.Domain
	var fromErr error
	if record.ASPF != AlignStrict || record.ADKIM != AlignStrict {
		fromOrg, _, fromErr = w.organization(msgFrom)
	}
	sameSuffixOrg := func(d dns.Domain) bool {
		return publicsuffix.Lookup(ctx, log.Logger, msgFrom) == publicsuffix.Lookup(ctx, log.Logger, d)
	}
	// aligned returns whether the domain of an identifier is aligned with the From
	// domain. With an error, it could be. ../rfc/9989:1349
	aligned := func(d dns.Domain, align Align) (bool, error) {
		if d == msgFrom {
			return true, nil
		} else if align == AlignStrict {
			return false, nil
		} else if fromErr != nil {
			if sameSuffixOrg(d) {
				return false, fromErr
			}
			return false, nil
		} else if d != fromOrg && !strings.HasSuffix(d.ASCII, "."+fromOrg.ASCII) {
			// Cannot have the same organizational domain, no need for lookups in DNS the sender
			// may control.
			return false, nil
		}
		org, _, err := w.organization(d)
		return err == nil && org == fromOrg, err
	}

	// A temporary error only prevents a reject for an identifier that could have
	// passed, one aligned with the From domain: a sender could otherwise get around
	// any p=reject by making the DNS of its own domain fail. ../rfc/9989:1696
	result.Status = StatusFail
	var legacyPass bool
	check := func(d dns.Domain, align Align, pass, temperror bool) bool {
		if !pass && !temperror {
			return false
		}
		ok, err := aligned(d, align)
		if err != nil || ok && temperror {
			result.Status = StatusTemperror
		}
		legacyPass = legacyPass || !ok && pass && align != AlignStrict && sameSuffixOrg(d) && !w.declared(msgFrom) && !w.declared(d)
		return ok && pass
	}

	if spfIdentity != nil {
		result.AlignedSPFPass = check(*spfIdentity, record.ASPF, spfResult == spf.StatusPass, spfResult == spf.StatusTemperror)
	}
	for _, r := range dkimResults {
		if r.Sig != nil && check(r.Sig.Domain, record.ADKIM, r.Status == dkim.StatusPass, r.Status == dkim.StatusTemperror) {
			result.AlignedDKIMPass = true
			break
		}
	}

	if result.AlignedSPFPass || result.AlignedDKIMPass {
		result.Status = StatusPass
	}
	if result.Status != StatusFail {
		result.Reject = false
	}
	if !result.Reject {
		return true, result
	}

	if record.Testing {
		// ../rfc/9989:979
		result.Override = "policy_test_mode"
	} else if applyRandomPercentage && record.Percentage < 100 && mathrand2.IntN(100) >= record.Percentage {
		result.Override = "sampled_out"
	} else if legacyPass {
		// Aligned according to RFC 7489, which found organizational domains with only the
		// public suffix list. We are not to reject based on just the policy, and this
		// would refuse legitimate messages of domains that relied on it.
		// ../rfc/9989:1952
		result.Override = "local_policy"
	}
	return result.Override == "", result
}
