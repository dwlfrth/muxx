package dmarc

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type parseErr string

func (e parseErr) Error() string {
	return string(e)
}

// ParseRecord parses a DMARC TXT record.
//
// Keywords are case-insensitive in DMARC, and returned in lower case for easy
// comparison. Addresses keep their case.
//
// DefaultRecord provides default values for tags not present in s. Unknown tags are
// ignored, and so are tags with a syntax error, which are returned in Invalid. A
// record without a valid policy is returned with policy "none" if it has an address
// for aggregate reports, and with an error otherwise.
//
// isdmarc indicates if the record starts tag "v" with value "DMARC1", and should
// be treated as a DMARC record. Used to detect possibly multiple DMARC records
// (invalid) for a domain with multiple TXT record (quite common). If set, record is
// not nil, also in case of an error.
func ParseRecord(s string) (record *Record, isdmarc bool, rerr error) {
	r, isdmarc, err := ParseRecordNoRequired(s)
	if err != nil {
		return r, isdmarc, err
	}

	// ../rfc/9989:1318
	invalid := func(p Policy, optional bool) bool {
		return !(p == PolicyNone || p == PolicyQuarantine || p == PolicyReject || optional && p == PolicyEmpty)
	}
	if invalid(r.Policy, false) || invalid(r.SubdomainPolicy, true) || invalid(r.NonexistentPolicy, true) {
		r.Policy = PolicyNone
		r.SubdomainPolicy = PolicyEmpty
		r.NonexistentPolicy = PolicyEmpty
		if len(r.AggregateReportAddresses) == 0 {
			return r, true, parseErr("invalid (subdomain)policy and no valid aggregate reporting address")
		}
	}
	return r, true, nil
}

// ParseRecordNoRequired is like ParseRecord, but doesn't check the policies. For the
// _report._dmarc record, used for opting into receiving reports for other domains.
func ParseRecordNoRequired(s string) (record *Record, isdmarc bool, rerr error) {
	version, tags, _ := strings.Cut(s, ";")

	// v= is required and must be first. ../rfc/9989:1007
	err := parse(version, func(p *parser) {
		p.xtake("v")
		p.wsp()
		p.xtake("=")
		p.wsp()
		p.xtakecase("DMARC1")
	})
	if err != nil {
		return nil, false, err
	}

	r := DefaultRecord
	seen := map[string]bool{}
	for tag := range strings.SplitSeq(tags, ";") {
		if strings.Trim(tag, " \t") == "" {
			continue
		}
		name, _, _ := strings.Cut(tag, "=")
		name = strings.ToLower(strings.Trim(name, " \t"))
		if seen[name] {
			// As for DKIM records, whose syntax DMARC follows. ../rfc/9989:825 ../rfc/6376:683
			return &r, true, parseErr(fmt.Sprintf("duplicate tag %q", name))
		}
		seen[name] = true
		// A tag with a syntax error is ignored, keeping the default. ../rfc/9989:1018
		if err := parse(tag, func(p *parser) { p.xtag(&r) }); err != nil {
			r.Invalid = append(r.Invalid, fmt.Sprintf("%s: %v", strings.Trim(tag, " \t"), err))
		}
	}
	return &r, true, nil
}

// parse calls fn for parsing all of s, returning a syntax error.
func parse(s string, fn func(p *parser)) (rerr error) {
	defer func() {
		x := recover()
		if err, ok := x.(parseErr); ok {
			rerr = err
		} else if x != nil {
			panic(x)
		}
	}()

	p := newParser(s)
	p.wsp()
	fn(p)
	p.wsp()
	if !p.empty() {
		p.xerrorf("leftover data")
	}
	return nil
}

// xtag parses a tag into r. If there is an error, r is not modified, except for the
// policies, for which an invalid value is not the same as absence.
func (p *parser) xtag(r *Record) {
	w := strings.ToLower(p.xword())
	p.wsp()
	p.xtake("=")
	p.wsp()

	// xlast returns v if it was the last of the tag.
	xlast := func(v string) string {
		p.wsp()
		if !p.empty() {
			p.xerrorf("leftover data")
		}
		return v
	}
	xpolicy := func(dst *Policy) {
		*dst = "invalid"
		*dst = Policy(xlast(p.xtakelist("none", "quarantine", "reject")))
	}
	xlist := func(sep string, xfn func() string) (l []string) {
		l = append(l, xfn())
		p.wsp()
		for p.take(sep) {
			p.wsp()
			l = append(l, xfn())
			p.wsp()
		}
		xlast("")
		return l
	}

	switch w {
	default:
		// Unknown tags must be ignored. ../rfc/9989:1022
		p.o = len(p.s)
	case "p":
		xpolicy(&r.Policy)
	case "sp":
		xpolicy(&r.SubdomainPolicy)
	case "np":
		xpolicy(&r.NonexistentPolicy)
	case "psd":
		r.PSD = xlast(p.xtakelist("y", "n", "u"))
	case "t":
		r.Testing = xlast(p.xtakelist("y", "n")) == "y"
	case "rua":
		r.AggregateReportAddresses = p.uris(r)
	case "ruf":
		r.FailureReportAddresses = p.uris(r)
	case "adkim":
		r.ADKIM = Align(xlast(p.xtakelist("r", "s")))
	case "aspf":
		r.ASPF = Align(xlast(p.xtakelist("r", "s")))
	case "ri":
		// "ri", "rf" and "pct" are from RFC 7489 and still in use.
		v := p.xnumber()
		xlast("")
		r.AggregateReportingInterval = v
	case "fo":
		r.FailureReportingOptions = xlist(":", func() string { return p.xtakelist("0", "1", "d", "s") })
	case "rf":
		r.ReportingFormat = xlist(":", p.xkeyword)
	case "pct":
		v := p.xnumber()
		xlast("")
		if v > 100 {
			p.xerrorf("bad percentage %d", v)
		}
		r.Percentage = v
	}
}

// uris parses the comma-separated addresses up to the end, ignoring those that are
// invalid: the others are still used. ../rfc/9989:1321
func (p *parser) uris(r *Record) (l []URI) {
	for s := range strings.SplitSeq(p.s[p.o:], ",") {
		if err := parse(s, func(p *parser) { l = append(l, p.xuri()) }); err != nil {
			r.Invalid = append(r.Invalid, fmt.Sprintf("%s: %v", strings.Trim(s, " \t"), err))
		}
	}
	p.o = len(p.s)
	return l
}

type parser struct {
	s     string
	lower string
	o     int
}

// toLower lower cases bytes that are A-Z. strings.ToLower does too much. and
// would replace invalid bytes with unicode replacement characters, which would
// break our requirement that offsets into the original and upper case strings
// point to the same character.
func toLower(s string) string {
	r := []byte(s)
	for i, c := range r {
		if c >= 'A' && c <= 'Z' {
			r[i] = c + 0x20
		}
	}
	return string(r)
}

func newParser(s string) *parser {
	return &parser{
		s:     s,
		lower: toLower(s),
	}
}

func (p *parser) xerrorf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if p.o < len(p.s) {
		msg += fmt.Sprintf(" (remain %q)", p.s[p.o:])
	}
	panic(parseErr(msg))
}

func (p *parser) empty() bool {
	return p.o >= len(p.s)
}

// case insensitive prefix
func (p *parser) prefix(s string) bool {
	return strings.HasPrefix(p.lower[p.o:], s)
}

func (p *parser) take(s string) bool {
	if p.prefix(s) {
		p.o += len(s)
		return true
	}
	return false
}

func (p *parser) xtaken(n int) string {
	r := p.lower[p.o : p.o+n]
	p.o += n
	return r
}

func (p *parser) xtake(s string) string {
	if !p.prefix(s) {
		p.xerrorf("expected %q", s)
	}
	return p.xtaken(len(s))
}

func (p *parser) xtakecase(s string) string {
	if !strings.HasPrefix(p.s[p.o:], s) {
		p.xerrorf("expected %q", s)
	}
	r := p.s[p.o : p.o+len(s)]
	p.o += len(s)
	return r
}

// *WSP
func (p *parser) wsp() {
	for !p.empty() && (p.s[p.o] == ' ' || p.s[p.o] == '\t') {
		p.o++
	}
}

// take one of the strings in l.
func (p *parser) xtakelist(l ...string) string {
	for _, s := range l {
		if p.prefix(s) {
			return p.xtaken(len(s))
		}
	}
	p.xerrorf("expected on one %v", l)
	panic("not reached")
}

// xtakefn1case takes at least one byte for which fn is true, in original case.
func (p *parser) xtakefn1case(fn func(byte, int) bool) string {
	o := p.o
	for !p.empty() && fn(p.s[p.o], p.o-o) {
		p.o++
	}
	if p.o == o {
		p.xerrorf("expected at least one char")
	}
	return p.s[o:p.o]
}

// used for the tag keys.
func (p *parser) xword() string {
	return p.xtakefn1case(func(c byte, i int) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	})
}

func (p *parser) xdigits() string {
	return p.xtakefn1case(func(b byte, i int) bool {
		return isdigit(b)
	})
}

// Syntax: ../rfc/9989:1031
func (p *parser) xuri() URI {
	// Ideally, we would simply parse an URI here. But a URI can contain a semicolon so
	// could consume the rest of the DMARC record. Instead, we'll assume no one uses
	// semicolons in URIs in DMARC records and first collect
	// space/comma/semicolon/end-separated characters, then parse.
	// ../rfc/3986:684
	v := p.xtakefn1case(func(b byte, i int) bool {
		return b != ',' && b != ' ' && b != '\t' && b != ';'
	})
	t := strings.SplitN(v, "!", 2)
	u, err := url.Parse(t[0])
	if err != nil {
		p.xerrorf("parsing uri %q: %s", t[0], err)
	}
	if u.Scheme == "" {
		p.xerrorf("missing scheme in uri")
	}
	uri := URI{
		Address: t[0],
	}
	if len(t) == 2 {
		o := t[1]
		if o != "" {
			c := o[len(o)-1]
			switch c {
			case 'k', 'K', 'm', 'M', 'g', 'G', 't', 'T':
				uri.Unit = strings.ToLower(o[len(o)-1:])
				o = o[:len(o)-1]
			}
		}
		uri.MaxSize, err = strconv.ParseUint(o, 10, 64)
		if err != nil {
			p.xerrorf("parsing max size for uri: %s", err)
		}
	}
	return uri
}

func (p *parser) xnumber() int {
	digits := p.xdigits()
	v, err := strconv.Atoi(digits)
	if err != nil {
		p.xerrorf("parsing %q: %s", digits, err)
	}
	return v
}

func (p *parser) xkeyword() string {
	// ../rfc/7489:1195 keyword is imported from smtp.
	// ../rfc/5321:2287
	n := len(p.s) - p.o
	return strings.ToLower(p.xtakefn1case(func(b byte, i int) bool {
		return isalphadigit(b) || (b == '-' && i < n-1 && isalphadigit(p.s[p.o+1]))
	}))
}

func isdigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isalpha(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isalphadigit(b byte) bool {
	return isdigit(b) || isalpha(b)
}
