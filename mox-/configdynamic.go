package mox

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mjl-/sconf"
	"golang.org/x/text/unicode/norm"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mtasts"
	"github.com/dwlfrth/muxx/smtp"
)

// ParseDynamicConfig parses the dynamic config file given a static file.
func ParseDynamicConfig(log mlog.Log, dynamicPath string, static config.Static) (c config.Dynamic, mtime time.Time, accDests map[string]AccountDestination, aliases map[string]config.Alias, errs []error) {
	f, err := os.Open(dynamicPath)
	if err != nil {
		return c, mtime, nil, nil, []error{fmt.Errorf("parsing domains config: %v", err)}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return c, mtime, nil, nil, []error{fmt.Errorf("stat domains config: %v", err)}
	}
	if err := sconf.Parse(f, &c); err != nil {
		return c, mtime, nil, nil, []error{fmt.Errorf("parsing dynamic config file: %v", err)}
	}

	accDests, aliases, errs = prepareDynamicConfig(log, dynamicPath, static, &c)
	return c, fi.ModTime(), accDests, aliases, errs
}

// errorf adds an error about a part of the configuration.
type errorf func(format string, args ...any)

// sub returns a function adding errors about a smaller part, named by prefix.
func (fn errorf) sub(format string, args ...any) errorf {
	prefix := fmt.Sprintf(format, args...)
	return func(format string, args ...any) {
		fn("%s: %w", prefix, fmt.Errorf(format, args...))
	}
}

// checkMailboxNorm checks that mailbox is in unicode NFC normalized form.
func checkMailboxNorm(mailbox, what string, errorf errorf) {
	if s := norm.NFC.String(mailbox); mailbox != s {
		errorf("%s: mailbox %q is not in NFC normalized form, should be %q", what, mailbox, s)
	}
}

// checkSMTPText checks a text sent in SMTP (and IMAP) responses.
func checkSMTPText(s, what string, errorf errorf) {
	if len(s) > 256 {
		errorf("%s must be at most 256 bytes", what)
	}
	if strings.ContainsFunc(s, func(c rune) bool { return c < ' ' || c >= 0x7f }) {
		errorf("%s cannot contain control characters (including newlines) or non-ascii", what)
	}
}

// parseURL is like url.Parse, but its errors don't quote the URL: it can hold
// credentials, and errors are logged.
func parseURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	return u, err
}

// dynamicPreparer checks a dynamic config and sets its derived fields.
type dynamicPreparer struct {
	log         mlog.Log
	dynamicPath string
	static      config.Static
	c           *config.Dynamic
	errorf      errorf

	accDests         map[string]AccountDestination
	aliases          map[string]config.Alias
	domainHasAddress map[string]bool // To determine ReportsOnly.
}

func prepareDynamicConfig(log mlog.Log, dynamicPath string, static config.Static, c *config.Dynamic) (accDests map[string]AccountDestination, aliases map[string]config.Alias, errs []error) {
	p := dynamicPreparer{
		log:         log,
		dynamicPath: dynamicPath,
		static:      static,
		c:           c,
		errorf: func(format string, args ...any) {
			errs = append(errs, fmt.Errorf(format, args...))
		},
		accDests:         map[string]AccountDestination{},
		aliases:          map[string]config.Alias{},
		domainHasAddress: map[string]bool{},
	}

	// The order matters: accounts need domains, reporting addresses and aliases need
	// both.
	p.staticReferences()
	p.routes("global routes", c.Routes)
	c.ClientSettingDomains = map[dns.Domain]struct{}{}
	for name, domain := range c.Domains {
		c.Domains[name] = p.domain(name, domain)
	}
	for name, acc := range c.Accounts {
		c.Accounts[name] = p.account(name, acc)
	}
	for name, domain := range c.Domains {
		p.reportingAddresses(name, domain)
	}
	for name, domain := range c.Domains {
		// Based on whether we have seen addresses (possibly from DMARC or TLS reporting).
		// A domain with aliases receives email for them (or, with an external MX, sends
		// as them), which needs the domain to be found.
		domain.ReportsOnly = !p.domainHasAddress[domain.Domain.Name()] && len(domain.Aliases) == 0
		c.Domains[name] = domain
	}
	for name, domain := range c.Domains {
		for lpstr, a := range domain.Aliases {
			domain.Aliases[lpstr] = p.alias(domain, lpstr, a, p.errorf.sub("domain %s: alias %s", name, lpstr))
		}
	}
	p.webserver()
	p.monitorDNSBLs()

	return p.accDests, p.aliases, errs
}

// staticReferences checks what the static config refers to in the dynamic config.
func (p *dynamicPreparer) staticReferences() {
	pm := p.static.Postmaster
	if _, ok := p.c.Accounts[pm.Account]; !ok {
		p.errorf("postmaster account %q does not exist", pm.Account)
	}
	checkMailboxNorm(pm.Mailbox, "postmaster mailbox", p.errorf)

	tr := p.static.HostTLSRPT
	if tr.Account == "" {
		return
	}
	if _, ok := p.c.Accounts[tr.Account]; !ok {
		p.errorf("host tlsrpt account %q does not exist", tr.Account)
	}
	checkMailboxNorm(tr.Mailbox, "host tlsrpt mailbox", p.errorf)

	// Localpart has been parsed already.
	addrFull := smtp.NewAddress(tr.ParsedLocalpart, p.static.HostnameDomain).String()
	dest := config.Destination{
		Mailbox:        tr.Mailbox,
		HostTLSReports: true,
	}
	p.accDests[addrFull] = AccountDestination{false, tr.ParsedLocalpart, tr.Account, dest}
}

func (p *dynamicPreparer) routes(descr string, routes []config.Route) {
	parseDomains := func(l []string) []string {
		var r []string
		for _, e := range l {
			if e == "." {
				r = append(r, e)
				continue
			}
			prefix := ""
			if strings.HasPrefix(e, ".") {
				prefix = "."
				e = e[1:]
			}
			d, err := dns.ParseDomain(e)
			if err != nil {
				p.errorf("%s: invalid domain %s: %v", descr, e, err)
			}
			r = append(r, prefix+d.ASCII)
		}
		return r
	}

	for i := range routes {
		r := &routes[i]
		r.FromDomainASCII = parseDomains(r.FromDomain)
		r.ToDomainASCII = parseDomains(r.ToDomain)
		var ok bool
		r.ResolvedTransport, ok = p.static.Transports[r.Transport]
		if !ok {
			p.errorf("%s: route references undefined transport %s", descr, r.Transport)
		}
	}
}

func (p *dynamicPreparer) domain(d string, domain config.Domain) config.Domain {
	errorf := p.errorf.sub("domain %v", d)

	dnsdomain, err := dns.ParseDomain(d)
	if err != nil {
		errorf("parsing domain: %s", err)
	} else if dnsdomain.Name() != d {
		errorf("must be specified in unicode form, %s", dnsdomain.Name())
	}

	domain.Domain = dnsdomain

	if domain.ClientSettingsDomain != "" {
		csd, err := dns.ParseDomain(domain.ClientSettingsDomain)
		if err != nil {
			errorf("bad client settings domain %q: %s", domain.ClientSettingsDomain, err)
		}
		domain.ClientSettingsDNSDomain = csd
		p.c.ClientSettingDomains[csd] = struct{}{}
	}

	if domain.LocalpartCatchallSeparator != "" && len(domain.LocalpartCatchallSeparators) != 0 {
		errorf("cannot have both LocalpartCatchallSeparator and LocalpartCatchallSeparators")
	}
	domain.LocalpartCatchallSeparatorsEffective = domain.LocalpartCatchallSeparators
	if domain.LocalpartCatchallSeparator != "" {
		domain.LocalpartCatchallSeparatorsEffective = append(slices.Clone(domain.LocalpartCatchallSeparators), domain.LocalpartCatchallSeparator)
	}
	sepSeen := map[string]bool{}
	for _, sep := range domain.LocalpartCatchallSeparatorsEffective {
		if sep == "" {
			// Every localpart contains it, and would be cut to nothing.
			errorf("empty localpart catchall separator")
		}
		if sepSeen[sep] {
			errorf("duplicate localpart catchall separator %q", sep)
		}
		sepSeen[sep] = true
	}

	// External MX domains don't receive email, so settings for incoming email are not
	// possible. Catchall destinations and reporting addresses are checked below.
	if domain.ExternalMX {
		// Postmaster and host TLS reporting addresses at the host names of this mail
		// server must keep receiving email.
		if dnsdomain == p.static.HostnameDomain {
			errorf("external MX domain cannot be the hostname of this mail server")
		}
		for _, l := range p.static.Listeners {
			if l.SMTP.Enabled && dnsdomain == l.HostnameDomain {
				errorf("external MX domain cannot be the hostname of an smtp listener")
			}
		}
		if domain.MTASTS != nil {
			errorf("external MX domain cannot have MTA-STS")
		}
		if domain.TLSRPT != nil {
			errorf("external MX domain cannot have TLSRPT")
		}
		// An alias only shares its address for sending; email to it goes to the MX hosts.
		for lp, a := range domain.Aliases {
			if !a.AllowMsgFrom {
				errorf("alias %s at external MX domain must allow sending with the alias address as message From (AllowMsgFrom)", lp)
			}
		}
	}

	for _, sign := range domain.DKIM.Sign {
		if _, ok := domain.DKIM.Selectors[sign]; !ok {
			errorf("unknown selector %s for signing", sign)
		}
	}
	for name, sel := range domain.DKIM.Selectors {
		domain.DKIM.Selectors[name] = p.selector(name, sel, errorf.sub("selector %s", name))
	}

	if domain.MTASTS != nil {
		if !p.haveListener(func(l config.Listener) bool { return l.MTASTSHTTPS.Enabled }) {
			errorf("MTA-STS enabled, but there is no listener for MTASTS")
		}
		sts := domain.MTASTS
		if sts.PolicyID == "" {
			errorf("invalid empty MTA-STS PolicyID")
		}
		switch sts.Mode {
		case mtasts.ModeNone, mtasts.ModeTesting, mtasts.ModeEnforce:
		default:
			errorf("invalid mtasts mode %q", sts.Mode)
		}
	}

	p.routes("routes for domain", domain.Routes)

	return domain
}

func (p *dynamicPreparer) haveListener(match func(l config.Listener) bool) bool {
	for _, l := range p.static.Listeners {
		if match(l) {
			return true
		}
	}
	return false
}

func (p *dynamicPreparer) selector(name string, sel config.Selector, errorf errorf) config.Selector {
	seld, err := dns.ParseDomain(name)
	if err != nil {
		errorf("parsing selector: %s", err)
	} else if seld.Name() != name {
		errorf("must be specified in unicode form, %q", seld.Name())
	}
	sel.Domain = seld

	if sel.Expiration != "" {
		exp, err := time.ParseDuration(sel.Expiration)
		if err != nil {
			errorf("invalid expiration %q: %v", sel.Expiration, err)
		} else if exp < 0 {
			// Signatures would be expired when made.
			errorf("expiration %q must not be negative", sel.Expiration)
		} else {
			sel.ExpirationSeconds = int(exp / time.Second)
		}
	}

	sel.HashEffective = sel.Hash
	switch sel.HashEffective {
	case "":
		sel.HashEffective = "sha256"
	case "sha1":
		p.log.Error("signatures with sha1 are not accepted for DKIM (RFC 8301), switch to sha256")
	case "sha256":
	default:
		errorf("unsupported hash %q", sel.HashEffective)
	}

	pemBuf, err := os.ReadFile(configDirPath(p.dynamicPath, sel.PrivateKeyFile))
	if err != nil {
		errorf("reading private key: %s", err)
		return sel
	}
	block, _ := pem.Decode(pemBuf)
	if block == nil {
		errorf("private key has no PEM block")
		return sel
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		errorf("parsing private key: %s", err)
		return sel
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 1024 {
			// ../rfc/6376:757
			// Let's help user do the right thing.
			errorf("rsa keys should be >= 1024 bits, is %d bits", k.N.BitLen())
		}
		sel.Key = k
		sel.Algorithm = fmt.Sprintf("rsa-%d", k.N.BitLen())
	case ed25519.PrivateKey:
		if sel.HashEffective != "sha256" {
			errorf("hash algorithm %q is not supported with ed25519, only sha256 is", sel.HashEffective)
		}
		sel.Key = k
		sel.Algorithm = "ed25519"
	default:
		errorf("private key type %T not yet supported", key)
	}

	if len(sel.Headers) == 0 {
		// ../rfc/6376:2139
		// ../rfc/6376:2203
		// ../rfc/6376:2212
		// By default we seal signed headers, and we sign user-visible headers to
		// prevent/limit reuse of previously signed messages: All addressing fields, date
		// and subject, message-referencing fields, parsing instructions (content-type).
		sel.HeadersEffective = strings.Split("From,To,Cc,Bcc,Reply-To,References,In-Reply-To,Subject,Date,Message-Id,Content-Type", ",")
	} else {
		var from bool
		for _, h := range sel.Headers {
			from = from || strings.EqualFold(h, "From")
			// ../rfc/6376:2269
			if strings.EqualFold(h, "DKIM-Signature") || strings.EqualFold(h, "Received") || strings.EqualFold(h, "Return-Path") {
				p.log.Error("dkim-signing header is recommended against as it may be modified in transit", slog.String("header", h))
			}
		}
		if !from {
			errorf("From-field must always be DKIM-signed")
		}
		sel.HeadersEffective = sel.Headers
	}

	return sel
}

func (p *dynamicPreparer) account(accName string, acc config.Account) config.Account {
	errorf := p.errorf.sub("account %q", accName)

	var err error
	acc.DNSDomain, err = dns.ParseDomain(acc.Domain)
	if err != nil {
		errorf("parsing domain %s: %s", acc.Domain, err)
	}

	if strings.EqualFold(acc.RejectsMailbox, "Inbox") {
		errorf("cannot set RejectsMailbox to inbox, messages will be removed automatically from the rejects mailbox")
	}
	if acc.Introbox != "" {
		mailbox, _, err := config.CheckMailboxName(acc.Introbox, false)
		if err != nil {
			errorf("invalid Introbox mailbox: %v", err)
		} else {
			acc.Introbox = mailbox
		}
		if acc.Introbox == acc.RejectsMailbox {
			errorf("cannot set Introbox and RejectsMailbox to the same mailbox")
		}
	}
	checkMailboxNorm(acc.RejectsMailbox, "rejects mailbox", errorf)

	// For IMAP and SMTP. IMAP only allows UTF8 after "ENABLE IMAPrev2".
	checkSMTPText(acc.LoginDisabled, "message for disabled login", errorf)

	mailboxRegexp := func(name, s string) *regexp.Regexp {
		if s == "" {
			return nil
		}
		r, err := regexp.Compile(s)
		if err != nil {
			errorf("invalid %s regular expression: %v", name, err)
		}
		return r
	}
	acc.JunkMailbox = mailboxRegexp("JunkMailboxRegexp", acc.AutomaticJunkFlags.JunkMailboxRegexp)
	acc.NeutralMailbox = mailboxRegexp("NeutralMailboxRegexp", acc.AutomaticJunkFlags.NeutralMailboxRegexp)
	acc.NotJunkMailbox = mailboxRegexp("NotJunkMailboxRegexp", acc.AutomaticJunkFlags.NotJunkMailboxRegexp)

	if acc.JunkFilter != nil {
		params := acc.JunkFilter.Params
		if params.MaxPower < 0 || params.MaxPower > 0.5 {
			errorf("junk filter MaxPower must be >= 0 and <= 0.5")
		}
		if params.TopWords < 0 {
			errorf("junk filter TopWords must be >= 0")
		}
		if params.IgnoreWords < 0 || params.IgnoreWords > 0.5 {
			errorf("junk filter IgnoreWords must be >= 0 and <= 0.5")
		}
		if params.RareWords < 0 {
			errorf("junk filter RareWords must be >= 0")
		}
	}

	acc.ParsedFromIDLoginAddresses = make([]smtp.Address, len(acc.FromIDLoginAddresses))
	for i, s := range acc.FromIDLoginAddresses {
		a, err := smtp.ParseAddress(s)
		if err != nil {
			errorf("invalid fromid login address %q: %v", s, err)
		}
		// We check later on if address belongs to account.
		dom, ok := p.c.Domains[a.Domain.Name()]
		if !ok {
			errorf("unknown domain in fromid login address %q", s)
		} else if len(dom.LocalpartCatchallSeparatorsEffective) == 0 {
			errorf("localpart catchall separator not configured for domain for fromid login address %q", s)
		}
		acc.ParsedFromIDLoginAddresses[i] = a
	}

	checkWebhookURL := func(kind, s string) {
		if u, err := parseURL(s); err != nil {
			errorf("parsing %s hook url: %v", kind, err)
		} else if u.Scheme != "http" && u.Scheme != "https" {
			errorf("parsing %s hook url: scheme must be http or https", kind)
		}
	}
	if acc.OutgoingWebhook != nil {
		checkWebhookURL("outgoing", acc.OutgoingWebhook.URL)

		// note: outgoing hook events are in ../queue/hooks.go, ../mox-/configdynamic.go, ../queue.go and ../webapi/gendoc.sh. keep in sync.
		outgoingHookEvents := []string{"delivered", "suppressed", "delayed", "failed", "relayed", "expanded", "canceled", "unrecognized"}
		for _, e := range acc.OutgoingWebhook.Events {
			if !slices.Contains(outgoingHookEvents, e) {
				errorf("unknown outgoing hook event %q", e)
			}
		}
	}
	if acc.IncomingWebhook != nil {
		checkWebhookURL("incoming", acc.IncomingWebhook.URL)
	}

	// todo deprecated: only localpart as keys for Destinations, we are replacing them with full addresses. if domains.conf is written, we won't have to do this again.
	replaceLocalparts := map[string]string{}

	for addrName, dest := range acc.Destinations {
		destErrorf := errorf.sub("destination %q", addrName)
		dest = p.destination(dest, destErrorf)
		acc.Destinations[addrName] = dest
		if address, ok := p.destinationAddress(accName, acc, addrName, dest, destErrorf); ok {
			replaceLocalparts[addrName] = address
		}
	}

	for lp, addr := range replaceLocalparts {
		p.log.Warn(`deprecation warning: support for account destination addresses specified as just localpart ("username") instead of full email address will be removed in the future; update domains.conf, for each Account, for each Destination, ensure each key is an email address by appending "@" and the default domain for the account`,
			slog.Any("localpart", lp),
			slog.Any("address", addr),
			slog.String("account", accName))
		acc.Destinations[addr] = acc.Destinations[lp]
		delete(acc.Destinations, lp)
	}

	// Now that all addresses are parsed, check if all fromid login addresses match
	// configured addresses.
	for i, a := range acc.ParsedFromIDLoginAddresses {
		// For domain catchall.
		// accDests also has the addresses of the accounts prepared before this one.
		if d, ok := p.accDests["@"+a.Domain.Name()]; ok && d.Account == accName {
			continue
		}
		dc := p.c.Domains[a.Domain.Name()]
		a.Localpart = CanonicalLocalpart(a.Localpart, dc)
		if d, ok := p.accDests[a.Pack(true)]; !ok || d.Account != accName {
			errorf("fromid login address %q does not match its destination addresses", acc.FromIDLoginAddresses[i])
		}
	}

	p.routes("routes for account", acc.Routes)

	return acc
}

func (p *dynamicPreparer) destination(dest config.Destination, errorf errorf) config.Destination {
	checkMailboxNorm(dest.Mailbox, "destination mailbox", errorf)

	if dest.SMTPError != "" {
		checkSMTPText(dest.SMTPError, "smtp error", errorf)

		if dest.Mailbox != "" {
			errorf("cannot have both SMTPError and Mailbox")
		}
		if len(dest.Rulesets) != 0 {
			errorf("cannot have both SMTPError and Rulesets")
		}

		t := strings.SplitN(dest.SMTPError, " ", 2)
		switch t[0] {
		default:
			errorf("smtp error must be 421 or 550 (with optional message), not %q", dest.SMTPError)

		case "421":
			dest.SMTPErrorCode = smtp.C451LocalErr
			dest.SMTPErrorSecode = smtp.SeSys3Other0
			dest.SMTPErrorMsg = "error processing"
		case "550":
			dest.SMTPErrorCode = smtp.C550MailboxUnavail
			dest.SMTPErrorSecode = smtp.SeAddr1UnknownDestMailbox1
			dest.SMTPErrorMsg = "no such user(s)"
		}
		if len(t) > 1 {
			dest.SMTPErrorMsg = strings.TrimSpace(t[1])
		}
	}
	checkSMTPText(dest.MessageAuthRequiredSMTPError, "message authentication required smtp error", errorf)

	for i := range dest.Rulesets {
		p.ruleset(&dest.Rulesets[i], errorf.sub("ruleset %d", i+1))
	}

	return dest
}

func (p *dynamicPreparer) ruleset(rs *config.Ruleset, errorf errorf) {
	checkMailboxNorm(rs.Mailbox, "ruleset mailbox", errorf)

	n := 0

	if rs.SMTPMailFromRegexp != "" {
		n++
		r, err := regexp.Compile(rs.SMTPMailFromRegexp)
		if err != nil {
			errorf("invalid SMTPMailFrom regular expression: %v", err)
		}
		rs.SMTPMailFromRegexpCompiled = r
	}
	if rs.MsgFromRegexp != "" {
		n++
		r, err := regexp.Compile(rs.MsgFromRegexp)
		if err != nil {
			errorf("invalid MsgFrom regular expression: %v", err)
		}
		rs.MsgFromRegexpCompiled = r
	}
	if rs.VerifiedDomain != "" {
		n++
		d, err := dns.ParseDomain(rs.VerifiedDomain)
		if err != nil {
			errorf("invalid VerifiedDomain: %v", err)
		}
		rs.VerifiedDNSDomain = d
	}

	for k, v := range rs.HeadersRegexp {
		n++
		// A newline in a key, written as is to domains.conf, made a file that no longer
		// loaded. Only line breaks, which a file read never has: an indent too many in a
		// file written by hand makes a key start with a tab, which loads.
		if strings.ContainsAny(k+v, "\r\n") {
			errorf("header field %q or value %q has a line break", k, v)
		}
		if strings.ToLower(k) != k {
			errorf("header field %q must only have lower case characters", k)
		}
		if strings.ToLower(v) != v {
			errorf("header value %q must only have lower case characters", v)
		}
		rk, err := regexp.Compile(k)
		if err != nil {
			errorf("invalid rule header regexp %q: %v", k, err)
		}
		rv, err := regexp.Compile(v)
		if err != nil {
			errorf("invalid rule header regexp %q: %v", v, err)
		}
		rs.HeadersRegexpCompiled = append(rs.HeadersRegexpCompiled, [...]*regexp.Regexp{rk, rv})
	}

	if n == 0 {
		errorf("ruleset must have at least one rule")
	}

	if rs.IsForward && rs.ListAllowDomain != "" {
		errorf("ruleset cannot have both IsForward and ListAllowDomain")
	}
	if rs.IsForward {
		if rs.SMTPMailFromRegexp == "" || rs.VerifiedDomain == "" {
			errorf("ruleset with IsForward must have both SMTPMailFromRegexp and VerifiedDomain too")
		}
	}
	if rs.ListAllowDomain != "" {
		d, err := dns.ParseDomain(rs.ListAllowDomain)
		if err != nil {
			errorf("invalid ListAllowDomain %q: %v", rs.ListAllowDomain, err)
		}
		rs.ListAllowDNSDomain = d
	}

	checkMailboxNorm(rs.AcceptRejectsToMailbox, "rejects mailbox", errorf)
	if strings.EqualFold(rs.AcceptRejectsToMailbox, "inbox") {
		errorf("AcceptRejectsToMailbox cannot be set to Inbox")
	}
}

// destinationAddress adds a destination of an account to accDests. If addrName is
// only a localpart, it returns the full address to replace it with, and true.
func (p *dynamicPreparer) destinationAddress(accName string, acc config.Account, addrName string, dest config.Destination, errorf errorf) (string, bool) {
	// Catchall destination for domain.
	if strings.HasPrefix(addrName, "@") {
		d, err := dns.ParseDomain(addrName[1:])
		if err != nil {
			errorf("parsing domain %q", addrName[1:])
			return "", false
		} else if dc, ok := p.c.Domains[d.Name()]; !ok {
			errorf("unknown domain for address")
			return "", false
		} else if dc.ExternalMX {
			errorf("external MX domain cannot have catchall address")
			return "", false
		}
		p.domainHasAddress[d.Name()] = true
		addrFull := "@" + d.Name()
		if _, ok := p.accDests[addrFull]; ok {
			errorf("duplicate canonicalized catchall destination address %s", addrFull)
		}
		p.accDests[addrFull] = AccountDestination{true, "", accName, dest}
		return "", false
	}

	// todo deprecated: remove support for parsing destination as just a localpart instead full address.
	var address smtp.Address
	var fullAddress string
	if localpart, err := smtp.ParseLocalpart(addrName); err != nil && errors.Is(err, smtp.ErrBadLocalpart) {
		address, err = smtp.ParseAddress(addrName)
		if err != nil {
			errorf("invalid email address")
			return "", false
		} else if _, ok := p.c.Domains[address.Domain.Name()]; !ok {
			errorf("unknown domain for address")
			return "", false
		}
	} else {
		if err != nil {
			errorf("invalid localpart %q", addrName)
			return "", false
		}
		address = smtp.NewAddress(localpart, acc.DNSDomain)
		if _, ok := p.c.Domains[acc.DNSDomain.Name()]; !ok {
			errorf("unknown domain %s", acc.DNSDomain.Name())
			return "", false
		}
		fullAddress = address.Pack(true)
	}

	origLP := address.Localpart
	dc := p.c.Domains[address.Domain.Name()]
	p.domainHasAddress[address.Domain.Name()] = true
	lp := CanonicalLocalpart(address.Localpart, dc)
	var hasSep bool
	for _, sep := range dc.LocalpartCatchallSeparatorsEffective {
		if strings.Contains(string(address.Localpart), sep) {
			hasSep = true
			errorf("localpart of address %s includes domain catchall separator %s", address, sep)
		}
	}
	if !hasSep {
		address.Localpart = lp
	}
	addrFull := address.Pack(true)
	if _, ok := p.accDests[addrFull]; ok {
		errorf("duplicate canonicalized destination address %s", addrFull)
	}
	p.accDests[addrFull] = AccountDestination{false, origLP, accName, dest}

	return fullAddress, fullAddress != ""
}

// reportingAddresses adds the destinations for the DMARC and TLS reports of a
// domain, and sets their derived fields.
func (p *dynamicPreparer) reportingAddresses(d string, domain config.Domain) {
	add := func(kind, localpart, domainName, account, mailbox string, dest config.Destination) (smtp.Localpart, dns.Domain) {
		errorf := p.errorf.sub("domain %s", d)

		if _, ok := p.c.Accounts[account]; !ok {
			errorf("%s account %q does not exist", kind, account)
		}

		// Note: For backwards compatibility, reporting localparts can contain catchall separators.
		lp, err := smtp.ParseLocalpart(localpart)
		if err != nil {
			errorf("invalid %s localpart %q: %s", kind, localpart, err)
		}
		if lp.IsInternational() {
			// ../rfc/8616:234
			// Does not appear documented in ../rfc/8460 for TLS reports, but similar to DMARC
			// it makes sense to keep these ascii-only addresses.
			errorf("%s localpart %q is an internationalized address, only conventional ascii-only address allowed for interoperability", kind, lp)
		}
		addrdom := domain.Domain
		if domainName != "" {
			addrdom, err = dns.ParseDomain(domainName)
			if err != nil {
				errorf("%s domain %q: %s", kind, domainName, err)
			} else if _, ok := p.c.Domains[addrdom.Name()]; !ok {
				errorf("unknown domain %q for %s address", addrdom, kind)
			}
		}
		if ad, ok := p.c.Domains[addrdom.Name()]; ok && !ad.LocalpartCaseSensitive {
			lp = smtp.Localpart(strings.ToLower(string(lp)))
		}
		if p.c.Domains[addrdom.Name()].ExternalMX {
			errorf("%s reporting address cannot be at external MX domain %s, set the %s domain to a domain that receives email", kind, addrdom, kind)
		}
		if addrdom == domain.Domain {
			p.domainHasAddress[addrdom.Name()] = true
		}
		checkMailboxNorm(mailbox, kind+" mailbox", errorf)

		dest.Mailbox = mailbox
		p.accDests[smtp.NewAddress(lp, addrdom).String()] = AccountDestination{false, lp, account, dest}
		return lp, addrdom
	}
	if r := domain.DMARC; r != nil {
		r.ParsedLocalpart, r.DNSDomain = add("DMARC", r.Localpart, r.Domain, r.Account, r.Mailbox, config.Destination{DMARCReports: true})
	}
	if r := domain.TLSRPT; r != nil {
		r.ParsedLocalpart, r.DNSDomain = add("TLSRPT", r.Localpart, r.Domain, r.Account, r.Mailbox, config.Destination{DomainTLSReports: true})
	}
}

// alias prepares an alias, and adds it to aliases and to the accounts of its members.
func (p *dynamicPreparer) alias(domain config.Domain, lpstr string, a config.Alias, errorf errorf) config.Alias {
	a.LocalpartStr = lpstr
	lp, err := smtp.ParseLocalpart(lpstr)
	if err != nil {
		errorf("parsing alias: %v", err)
		return a
	}
	for _, sep := range domain.LocalpartCatchallSeparatorsEffective {
		if strings.Contains(string(lp), sep) {
			errorf("alias contains localpart catchall separator")
			return a
		}
	}

	addr := smtp.NewAddress(CanonicalLocalpart(lp, domain), domain.Domain).Pack(true)
	if _, ok := p.aliases[addr]; ok {
		errorf("duplicate alias address %q", addr)
		return a
	}
	if _, ok := p.accDests[addr]; ok {
		errorf("alias %q already present as regular address", addr)
		return a
	}
	if len(a.Addresses) == 0 {
		// Not currently possible, Addresses isn't optional.
		errorf("alias %q needs at least one destination address", addr)
		return a
	}
	a.ParsedAddresses = make([]config.AliasAddress, 0, len(a.Addresses))
	seen := map[string]bool{}
	for _, destAddr := range a.Addresses {
		da, err := smtp.ParseAddress(destAddr)
		if err != nil {
			errorf("parsing destination address %q: %v", destAddr, err)
			continue
		}
		dastr := da.Pack(true)
		accDest, ok := p.accDests[dastr]
		if !ok {
			errorf("references non-existent address %q", destAddr)
			continue
		}
		if seen[dastr] {
			errorf("duplicate address %q", destAddr)
			continue
		}
		seen[dastr] = true
		aa := config.AliasAddress{Address: da, AccountName: accDest.Account, Destination: accDest.Destination}
		a.ParsedAddresses = append(a.ParsedAddresses, aa)
	}
	a.Domain = domain.Domain
	p.aliases[addr] = a

	for _, aa := range a.ParsedAddresses {
		acc := p.c.Accounts[aa.AccountName]
		var addrs []string
		if a.ListMembers {
			addrs = make([]string, len(a.ParsedAddresses))
			for i := range a.ParsedAddresses {
				addrs[i] = a.ParsedAddresses[i].Address.Pack(true)
			}
		}
		// Keep the non-sensitive fields.
		accAlias := config.Alias{
			PostPublic:   a.PostPublic,
			ListMembers:  a.ListMembers,
			AllowMsgFrom: a.AllowMsgFrom,
			LocalpartStr: a.LocalpartStr,
			Domain:       a.Domain,
		}
		acc.Aliases = append(acc.Aliases, config.AddressAlias{SubscriptionAddress: aa.Address.Pack(true), Alias: accAlias, MemberAddresses: addrs})
		p.c.Accounts[aa.AccountName] = acc
	}

	return a
}

func (p *dynamicPreparer) webserver() {
	c := p.c
	if (len(c.WebDomainRedirects) > 0 || len(c.WebHandlers) > 0) && !p.haveListener(func(l config.Listener) bool { return l.WebserverHTTP.Enabled || l.WebserverHTTPS.Enabled }) {
		p.errorf("WebDomainRedirects or WebHandlers configured but no listener with WebserverHTTP or WebserverHTTPS enabled")
	}

	c.WebDNSDomainRedirects = map[dns.Domain]dns.Domain{}
	for from, to := range c.WebDomainRedirects {
		errorf := p.errorf.sub("web redirect %s to %s", from, to)

		fromdom, err := dns.ParseDomain(from)
		if err != nil {
			errorf("parsing domain for redirect %s: %v", from, err)
		}
		todom, err := dns.ParseDomain(to)
		if err != nil {
			errorf("parsing domain for redirect %s: %v", to, err)
		} else if fromdom == todom {
			errorf("will not redirect domain %s to itself", todom)
		}
		var zerodom dns.Domain
		if _, ok := c.WebDNSDomainRedirects[fromdom]; ok && fromdom != zerodom {
			errorf("duplicate redirect domain %s", from)
		}
		c.WebDNSDomainRedirects[fromdom] = todom
	}

	for i := range c.WebHandlers {
		wh := &c.WebHandlers[i]
		wh.Name = wh.LogName
		if wh.Name == "" {
			wh.Name = fmt.Sprintf("%d", i)
		}
		p.webHandler(wh, p.errorf.sub("webhandler %s %s", wh.Domain, wh.PathRegexp))
	}
}

func (p *dynamicPreparer) webHandler(wh *config.WebHandler, errorf errorf) {
	var err error
	wh.DNSDomain, err = dns.ParseDomain(wh.Domain)
	if err != nil {
		errorf("parsing domain: %v", err)
	}

	if !strings.HasPrefix(wh.PathRegexp, "^") {
		errorf("path regexp must start with a ^")
	}
	wh.Path, err = regexp.Compile(wh.PathRegexp)
	if err != nil {
		errorf("compiling regexp: %v", err)
	}

	checkHeaders := func(kind string, headers map[string]string) {
		for k := range headers {
			if k == "" || strings.TrimSpace(k) != k {
				errorf("%s: bad header %q", kind, k)
			}
		}
	}

	var n int
	if ws := wh.WebStatic; ws != nil {
		n++
		if ws.StripPrefix != "" && !strings.HasPrefix(ws.StripPrefix, "/") {
			errorf("static: prefix to strip %s must start with a slash", ws.StripPrefix)
		}
		checkHeaders("static", ws.ResponseHeaders)
	}
	if wr := wh.WebRedirect; wr != nil {
		n++
		if wr.BaseURL != "" {
			u, err := parseURL(wr.BaseURL)
			if err != nil {
				errorf("redirect: parsing BaseURL: %v", err)
			} else if u.Path != "" && u.Path != "/" {
				errorf("redirect: BaseURL must have empty path")
			} else {
				u.Path = "/"
				wr.URL = u
			}
		}
		if wr.OrigPathRegexp != "" && wr.ReplacePath != "" {
			re, err := regexp.Compile(wr.OrigPathRegexp)
			if err != nil {
				errorf("compiling regexp %s: %v", wr.OrigPathRegexp, err)
			}
			wr.OrigPath = re
		} else if wr.OrigPathRegexp != "" || wr.ReplacePath != "" {
			errorf("redirect: must have either both OrigPathRegexp and ReplacePath, or neither")
		} else if wr.BaseURL == "" {
			errorf("redirect: must have at least one of BaseURL and OrigPathRegexp+ReplacePath")
		}
		if wr.StatusCode != 0 && (wr.StatusCode < 300 || wr.StatusCode >= 400) {
			errorf("redirect: invalid redirect status code %d", wr.StatusCode)
		}
	}
	if wf := wh.WebForward; wf != nil {
		n++
		wf.TargetURL, err = parseURL(wf.URL)
		if err != nil {
			errorf("forward: parsing url: %v", err)
		}
		checkHeaders("forward", wf.ResponseHeaders)
	}
	if wi := wh.WebInternal; wi != nil {
		n++
		p.webInternal(wi, errorf)
	}
	if n != 1 {
		errorf("must have exactly one handler, not %d", n)
	}
}

func (p *dynamicPreparer) webInternal(wi *config.WebInternal, errorf errorf) {
	if !strings.HasPrefix(wi.BasePath, "/") || !strings.HasSuffix(wi.BasePath, "/") {
		errorf("internal service: base path %q must start and end with /", wi.BasePath)
		return
	}
	// todo: we could make maxMsgSize and accountPath configurable
	const isForwarded = false
	var handler http.Handler
	switch wi.Service {
	case "admin":
		handler = NewWebadminHandler(wi.BasePath, isForwarded)
	case "account":
		handler = NewWebaccountHandler(wi.BasePath, isForwarded)
	case "webmail":
		accountPath := ""
		handler = NewWebmailHandler(config.DefaultMaxMsgSize, wi.BasePath, isForwarded, accountPath)
	case "webapi":
		handler = NewWebapiHandler(config.DefaultMaxMsgSize, wi.BasePath, isForwarded)
	default:
		errorf("internal service: unknown service %q", wi.Service)
		return
	}
	wi.Handler = SafeHeaders(http.StripPrefix(strings.TrimSuffix(wi.BasePath, "/"), handler))
}

func (p *dynamicPreparer) monitorDNSBLs() {
	c := p.c
	c.MonitorDNSBLZones = nil
	for _, s := range c.MonitorDNSBLs {
		d, err := dns.ParseDomain(s)
		if err != nil {
			p.errorf("dnsbl %s: parsing dnsbl zone: %v", s, err)
			continue
		}
		if slices.Contains(c.MonitorDNSBLZones, d) {
			p.errorf("dnsbl %s: duplicate zone", s)
			continue
		}
		c.MonitorDNSBLZones = append(c.MonitorDNSBLZones, d)
	}
}
