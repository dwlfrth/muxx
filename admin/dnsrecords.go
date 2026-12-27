package admin

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/mjl-/adns"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dkim"
	"github.com/dwlfrth/muxx/dmarc"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/spf"
	"github.com/dwlfrth/muxx/tlsrpt"
)

// todo: find a way to automatically create the dns records as it would greatly simplify setting up email for a domain. we could also dynamically make changes, e.g. providing grace periods after disabling a dkim key, only automatically removing the dkim dns key after a few days. but this requires some kind of api and authentication to the dns server. there doesn't appear to be a single commonly used api for dns management. each of the numerous cloud providers have their own APIs and rather large SKDs to use them. we don't want to link all of them in.

// DomainRecords returns text lines describing DNS records required for configuring
// a domain.
//
// If certIssuerDomainName is set, CAA records to limit TLS certificate issuance to
// that caID will be suggested. If acmeAccountURI is also set, CAA records also
// restricting issuance to that account ID will be suggested.
func DomainRecords(domConf config.Domain, domain dns.Domain, hasDNSSEC bool, certIssuerDomainName, acmeAccountURI string) ([]string, error) {
	d := domain.ASCII
	h := mox.Conf.Static.HostnameDomain.ASCII
	csd := h
	if domConf.ClientSettingsDomain != "" && domConf.ClientSettingsDNSDomain != mox.Conf.Static.HostnameDomain {
		csd = domConf.ClientSettingsDNSDomain.ASCII
	}

	// The first line with ";" is used by ../testdata/integration/moxacmepebble.sh and
	// ../testdata/integration/moxmail2.sh for selecting DNS records
	records := []string{
		"; Time To Live of 5 minutes, may be recognized if importing as a zone file.",
		"; Once your setup is working, you may want to increase the TTL.",
		"$TTL 300",
		"",
	}

	if public, ok := mox.Conf.Static.Listeners["public"]; ok && public.TLS != nil && (len(public.TLS.HostPrivateRSA2048Keys) > 0 || len(public.TLS.HostPrivateECDSAP256Keys) > 0) {
		records = append(records,
			`; DANE: These records indicate that a remote mail server trying to deliver email`,
			`; with SMTP (TCP port 25) must verify the TLS certificate with DANE-EE (3), based`,
			`; on the certificate public key ("SPKI", 1) that is SHA2-256-hashed (1) to the`,
			`; hexadecimal hash. DANE-EE verification means only the certificate or public`,
			`; key is verified, not whether the certificate is signed by a (centralized)`,
			`; certificate authority (CA), is expired, or matches the host name.`,
			`;`,
			`; NOTE: Create the records below only once: They are for the machine, and apply`,
			`; to all hosted domains.`,
		)
		if !hasDNSSEC {
			records = append(records,
				";",
				"; WARNING: Domain does not appear to be DNSSEC-signed. To enable DANE, first",
				"; enable DNSSEC on your domain, then add the TLSA records. Records below have been",
				"; commented out.",
			)
		}
		addTLSA := func(privKey crypto.Signer) error {
			record, err := TLSARecord(privKey)
			if err != nil {
				return err
			}
			var s string
			if hasDNSSEC {
				s = fmt.Sprintf("_25._tcp.%-*s TLSA %s", 20+len(d)-len("_25._tcp."), h+".", record)
			} else {
				s = fmt.Sprintf(";; _25._tcp.%-*s TLSA %s", 20+len(d)-len(";; _25._tcp."), h+".", record)
			}
			records = append(records, s)
			return nil
		}
		for _, privKey := range public.TLS.HostPrivateECDSAP256Keys {
			if err := addTLSA(privKey); err != nil {
				return nil, err
			}
		}
		for _, privKey := range public.TLS.HostPrivateRSA2048Keys {
			if err := addTLSA(privKey); err != nil {
				return nil, err
			}
		}
		records = append(records, "")
	}

	if d != h {
		records = append(records,
			"; For the machine, only needs to be created once, for the first domain added:",
			"; ",
			"; SPF-allow host for itself, resulting in relaxed DMARC pass for (postmaster)",
			"; messages (DSNs) sent from host:",
			fmt.Sprintf(`%-*s TXT "v=spf1 a -all"`, 20+len(d), h+"."), // ../rfc/7208:2263 ../rfc/7208:2287
			"",
		)
	}
	if d != h && mox.Conf.Static.HostTLSRPT.ParsedLocalpart != "" {
		tlsrptr := TLSRPTRecord(smtp.NewAddress(mox.Conf.Static.HostTLSRPT.ParsedLocalpart, mox.Conf.Static.HostnameDomain))
		records = append(records,
			"; For the machine, only needs to be created once, for the first domain added:",
			"; ",
			"; Request reporting about success/failures of TLS connections to (MX) host, for DANE.",
			fmt.Sprintf(`_smtp._tls.%-*s         TXT "%s"`, 20+len(d)-len("_smtp._tls."), h+".", tlsrptr.String()),
			"",
		)
	}

	if domConf.ExternalMX {
		records = append(records,
			"; This domain is configured with an external MX: this host does not receive email for the",
			"; domain. No MX, MTA-STS, TLSRPT and autoconfig records are needed for this host.",
			"; The MX records of the domain, if any, must point to other mail servers.",
			"",
		)
	} else {
		records = append(records,
			"; Deliver email for the domain to this host.",
			fmt.Sprintf("%s.                    MX 10 %s.", d, h),
			"",
		)
	}

	records = append(records,
		"; Outgoing messages are signed with the DKIM keys enabled for signing in the",
		"; configuration. Others are a backup, switching to them is just a config change.",
	)
	for _, name := range slices.Sorted(maps.Keys(domConf.DKIM.Selectors)) {
		txt, err := DKIMRecord(domConf.DKIM.Selectors[name])
		if err != nil {
			return nil, fmt.Errorf("dkim selector %q: %v", name, err)
		}

		if len(txt) > 100 {
			records = append(records,
				"; NOTE: The following is a single long record split over several lines for use",
				"; in zone files. When adding through a DNS operator web interface, combine the",
				"; strings into a single string, without ().",
			)
		}
		s := fmt.Sprintf("%s._domainkey.%s.   TXT %s", name, d, mox.TXTStrings(txt))
		records = append(records, s)
	}
	dmarcr := DMARCRecord(domConf)
	dspfr := spf.Record{Version: "spf1"}
	for _, ip := range mox.DomainSPFIPs() {
		mech := "ip4"
		if ip.To4() == nil {
			mech = "ip6"
		}
		dspfr.Directives = append(dspfr.Directives, spf.Directive{Mechanism: mech, IP: ip})
	}
	spfComment := "; Specify the MX host is allowed to send for our domain and for itself (for DSNs)."
	if domConf.ExternalMX {
		// The MX hosts of an external MX domain are other mail servers, they are not
		// necessarily allowed to send for the domain.
		spfComment = "; Specify this host is allowed to send for our domain. Add the hosts of other mail servers or (route) transports that send for the domain."
	} else {
		dspfr.Directives = append(dspfr.Directives, spf.Directive{Mechanism: "mx"})
	}
	dspfr.Directives = append(dspfr.Directives, spf.Directive{Qualifier: "~", Mechanism: "all"})
	dspftxt, err := dspfr.Record()
	if err != nil {
		return nil, fmt.Errorf("making domain spf record: %v", err)
	}
	records = append(records,
		"",

		spfComment,
		"; ~all means softfail for anything else, which is done instead of -all to prevent older",
		"; mail servers from rejecting the message because they never get to looking for a dkim/dmarc pass.",
		fmt.Sprintf(`%s.                    TXT %s`, d, mox.TXTStrings(dspftxt)),
		"",

		"; Emails that fail the DMARC check (without aligned DKIM and without aligned SPF)",
		"; should be rejected, and request reports. If you email through mailing lists that",
		"; strip DKIM-Signature headers and don't rewrite the From header, you may want to",
		"; set the policy to p=none.",
		fmt.Sprintf(`_dmarc.%s.             TXT "%s"`, d, dmarcr.String()),
		"",
	)

	if sts := domConf.MTASTS; sts != nil {
		records = append(records,
			"; Remote servers can use MTA-STS to verify our TLS certificate with the",
			"; WebPKI pool of CA's (certificate authorities) when delivering over SMTP with",
			"; STARTTLS.",
			fmt.Sprintf(`mta-sts.%s.            CNAME %s.`, d, h),
			fmt.Sprintf(`_mta-sts.%s.           TXT "v=STSv1; id=%s"`, d, sts.PolicyID),
			"",
		)
	} else if !domConf.ExternalMX {
		records = append(records,
			"; Note: No MTA-STS to indicate TLS should be used. Either because disabled for the",
			"; domain or because mox.conf does not have a listener with MTA-STS configured.",
			"",
		)
	}

	if domConf.TLSRPT != nil {
		tlsrptr := TLSRPTRecord(smtp.NewAddress(domConf.TLSRPT.ParsedLocalpart, domConf.TLSRPT.DNSDomain))
		records = append(records,
			"; Request reporting about TLS failures.",
			fmt.Sprintf(`_smtp._tls.%s.         TXT "%s"`, d, tlsrptr.String()),
			"",
		)
	}

	if csd != h {
		records = append(records,
			"; Client settings will reference a subdomain of the hosted domain, making it",
			"; easier to migrate to a different server in the future by not requiring settings",
			"; in all clients to be updated.",
			fmt.Sprintf(`%-*s CNAME %s.`, 20+len(d), csd+".", h),
			"",
		)
	}

	// External MX domains have no autoconfig records: autoconfig and SRV records are
	// looked up for an email address, typically for receiving email at the address.
	if !domConf.ExternalMX {
		records = append(records,
			"; Autoconfig is used by Thunderbird. Autodiscover is (in theory) used by Microsoft.",
			fmt.Sprintf(`autoconfig.%s.         CNAME %s.`, d, h),
			fmt.Sprintf(`_autodiscover._tcp.%s. SRV 0 1 443 %s.`, d, h),
			"",

			// ../rfc/6186:133 ../rfc/8314:692
			// ../rfc/2782:202 says we MUST NOT have a CNAME as the target to a SRV record, but
			// arnt says it's safe to ignore that statement, see
			// https://github.com/mjl-/mox/pull/367#issuecomment-3486518824. Software isn't
			// likely to actually update their configs to the targets of CNAMEs, and the
			// additional lookups won't cause relevant delays or traffic.
			"; For secure IMAP and submission autoconfig, point to mail host.",
			fmt.Sprintf(`_imaps._tcp.%s.        SRV 0 1 993 %s.`, d, csd),
			fmt.Sprintf(`_submissions._tcp.%s.  SRV 0 1 465 %s.`, d, csd),
			"",
			// ../rfc/6186:242
			"; Next records specify POP3 and non-TLS ports are not to be used.",
			"; These are optional and safe to leave out (e.g. if you have to click a lot in a",
			"; DNS admin web interface).",
			fmt.Sprintf(`_imap._tcp.%s.         SRV 0 0 0 .`, d),
			fmt.Sprintf(`_submission._tcp.%s.   SRV 0 0 0 .`, d),
			fmt.Sprintf(`_pop3._tcp.%s.         SRV 0 0 0 .`, d),
			fmt.Sprintf(`_pop3s._tcp.%s.        SRV 0 0 0 .`, d),
		)
	}

	if certIssuerDomainName != "" {
		// ../rfc/8659:18 for CAA records.
		records = append(records,
			"",
			"; Optional:",
			"; You could mark Let's Encrypt as the only Certificate Authority allowed to",
			"; sign TLS certificates for your domain.",
			fmt.Sprintf(`%s.                    CAA 0 issue "%s"`, d, certIssuerDomainName),
		)
		if acmeAccountURI != "" {
			// ../rfc/8657:99 for accounturi.
			// ../rfc/8657:147 for validationmethods.
			records = append(records,
				";",
				"; Optionally limit certificates for this domain to the account ID and methods used by mox.",
				fmt.Sprintf(`;; %s.                 CAA 0 issue "%s; accounturi=%s; validationmethods=tls-alpn-01,http-01"`, d, certIssuerDomainName, acmeAccountURI),
				";",
				"; Or alternatively only limit for email-specific subdomains, so you can use",
				"; other accounts/methods for other subdomains.",
				fmt.Sprintf(`;; autoconfig.%s.      CAA 0 issue "%s; accounturi=%s; validationmethods=tls-alpn-01,http-01"`, d, certIssuerDomainName, acmeAccountURI),
				fmt.Sprintf(`;; mta-sts.%s.         CAA 0 issue "%s; accounturi=%s; validationmethods=tls-alpn-01,http-01"`, d, certIssuerDomainName, acmeAccountURI),
			)
			if csd != h {
				records = append(records,
					fmt.Sprintf(`;; %-*s CAA 0 issue "%s; accounturi=%s; validationmethods=tls-alpn-01,http-01"`, 20-3+len(d), csd, certIssuerDomainName, acmeAccountURI),
				)
			}
			if strings.HasSuffix(h, "."+d) {
				records = append(records,
					";",
					"; And the mail hostname.",
					fmt.Sprintf(`;; %-*s CAA 0 issue "%s; accounturi=%s; validationmethods=tls-alpn-01,http-01"`, 20-3+len(d), h+".", certIssuerDomainName, acmeAccountURI),
				)
			}
		} else {
			// The string "will be suggested" is used by
			// ../testdata/integration/moxacmepebble.sh and ../testdata/integration/moxmail2.sh
			// as end of DNS records.
			records = append(records,
				";",
				"; Note: After starting up, once an ACME account has been created, CAA records",
				"; that restrict issuance to the account will be suggested.",
			)
		}
	}
	return records, nil
}

// TLSARecord returns the value of the DANE TLSA record for a TLS host key.
func TLSARecord(privKey crypto.Signer) (string, error) {
	spkiBuf, err := x509.MarshalPKIXPublicKey(privKey.Public())
	if err != nil {
		return "", fmt.Errorf("marshal SubjectPublicKeyInfo for DANE record: %v", err)
	}
	sum := sha256.Sum256(spkiBuf)
	r := adns.TLSA{
		Usage:     adns.TLSAUsageDANEEE,
		Selector:  adns.TLSASelectorSPKI,
		MatchType: adns.TLSAMatchTypeSHA256,
		CertAssoc: sum[:],
	}
	return r.Record(), nil
}

// DKIMRecord returns the value of the DNS TXT record for a DKIM selector.
func DKIMRecord(sel config.Selector) (string, error) {
	r := dkim.Record{
		Version:   "DKIM1",
		Hashes:    []string{sel.HashEffective},
		PublicKey: sel.Key.Public(),
	}
	switch sel.Key.(type) {
	case ed25519.PrivateKey:
		r.Key = "ed25519"
	case *rsa.PrivateKey:
	default:
		return "", fmt.Errorf("unrecognized private key %T", sel.Key)
	}
	txt, err := r.Record()
	if err != nil {
		return "", fmt.Errorf("making dkim record: %v", err)
	}
	return txt, nil
}

// DMARCRecord returns the DMARC record for a domain, with its reporting address if
// it has one.
func DMARCRecord(domConf config.Domain) dmarc.Record {
	r := dmarc.DefaultRecord
	r.Policy = "reject"
	if domConf.DMARC != nil {
		addr := smtp.NewAddress(domConf.DMARC.ParsedLocalpart, domConf.DMARC.DNSDomain)
		r.AggregateReportAddresses = []dmarc.URI{{Address: mailtoURI(addr), MaxSize: 10, Unit: "m"}}
	}
	return r
}

// TLSRPTRecord returns the TLSRPT record that requests reports to be sent to addr.
func TLSRPTRecord(addr smtp.Address) tlsrpt.Record {
	return tlsrpt.Record{Version: "TLSRPTv1", RUAs: [][]tlsrpt.RUA{{tlsrpt.RUA(mailtoURI(addr))}}}
}

func mailtoURI(addr smtp.Address) string {
	uri := url.URL{Scheme: "mailto", Opaque: addr.Pack(false)}
	return uri.String()
}

// DomainRecordsLookup returns DomainRecords for a domain, with whether it has
// DNSSEC looked up in DNS, and the ACME account of the public listener from the
// configuration.
func DomainRecordsLookup(ctx context.Context, log mlog.Log, resolver dns.Resolver, domConf config.Domain, domain dns.Domain) ([]string, error) {
	_, result, err := resolver.LookupTXT(ctx, domain.ASCII+".")
	if err != nil && !dns.IsNotFound(err) {
		return nil, fmt.Errorf("looking up record to determine if dnssec is implemented: %w", err)
	}

	var certIssuerDomainName, acmeAccountURI string
	public := mox.Conf.Static.Listeners["public"]
	if public.TLS != nil && public.TLS.ACME != "" {
		acme, ok := mox.Conf.Static.ACME[public.TLS.ACME]
		if ok && acme.Manager.Manager.Client != nil {
			certIssuerDomainName = acme.IssuerDomainName
			acc, err := acme.Manager.Manager.Client.GetReg(ctx, "")
			log.Check(err, "get public acme account")
			if err == nil {
				acmeAccountURI = acc.URI
			}
		}
	}
	return DomainRecords(domConf, domain, result.Authentic, certIssuerDomainName, acmeAccountURI)
}
