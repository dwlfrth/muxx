package webadmin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mjl-/sherpa"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dkim"
	"github.com/dwlfrth/muxx/dmarc"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	mox "github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/mtasts"
	"github.com/dwlfrth/muxx/publicsuffix"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/smtpclient"
	"github.com/dwlfrth/muxx/spf"
	"github.com/dwlfrth/muxx/tlsrpt"
)

type Result struct {
	Errors       []string
	Warnings     []string
	Instructions []string
}

type DNSSECResult struct {
	Result
}

type IPRevCheckResult struct {
	Hostname dns.Domain          // This hostname, IPs must resolve back to this.
	IPNames  map[string][]string // IP to names.
	Result
}

type MX struct {
	Host string
	Pref int
	IPs  []string
}

type MXCheckResult struct {
	Records []MX
	Result
}

type TLSCheckResult struct {
	Result
}

type DANECheckResult struct {
	Result
}

type SPFRecord struct {
	spf.Record
}

type SPFCheckResult struct {
	DomainTXT    string
	DomainRecord *SPFRecord
	HostTXT      string
	HostRecord   *SPFRecord
	Result
}

type DKIMCheckResult struct {
	Records []DKIMRecord
	Result
}

type DKIMRecord struct {
	Selector string
	TXT      string
	Record   *dkim.Record
}

type DMARCRecord struct {
	dmarc.Record
}

type DMARCCheckResult struct {
	Domain string
	TXT    string
	Record *DMARCRecord
	Result
}

type TLSRPTRecord struct {
	tlsrpt.Record
}

type TLSRPTCheckResult struct {
	TXT    string
	Record *TLSRPTRecord
	Result
}

type MTASTSRecord struct {
	mtasts.Record
}
type MTASTSCheckResult struct {
	TXT        string
	Record     *MTASTSRecord
	PolicyText string
	Policy     *mtasts.Policy
	Result
}

type SRVConfCheckResult struct {
	SRVs map[string][]net.SRV // Service (e.g. "_imaps") to records.
	Result
}

type AutoconfCheckResult struct {
	ClientSettingsDomainIPs []string
	IPs                     []string
	Result
}

type AutodiscoverSRV struct {
	net.SRV
	IPs []string
}

type AutodiscoverCheckResult struct {
	Records []AutodiscoverSRV
	Result
}

// CheckResult is the analysis of a domain, its actual configuration (DNS, TLS,
// connectivity) and the mox configuration. It includes configuration instructions
// (e.g. DNS records), and warnings and errors encountered.
type CheckResult struct {
	Domain       string
	DNSSEC       DNSSECResult
	IPRev        IPRevCheckResult
	MX           MXCheckResult
	TLS          TLSCheckResult
	DANE         DANECheckResult
	SPF          SPFCheckResult
	DKIM         DKIMCheckResult
	DMARC        DMARCCheckResult
	HostTLSRPT   TLSRPTCheckResult
	DomainTLSRPT TLSRPTCheckResult
	MTASTS       MTASTSCheckResult
	SRVConf      SRVConfCheckResult
	Autoconf     AutoconfCheckResult
	Autodiscover AutodiscoverCheckResult
}

// logPanic can be called with a defer from a goroutine to prevent the entire program from being shutdown in case of a panic.
func logPanic(ctx context.Context) {
	x := recover()
	if x == nil {
		return
	}
	pkglog.WithContext(ctx).Error("recover from panic", slog.Any("panic", x))
	debug.PrintStack()
	metrics.PanicInc(metrics.Webadmin)
}

// xlistenIPs returns the IPs we may be listening on.
func xlistenIPs(ctx context.Context) []net.IP {
	ips, err := mox.IPs(ctx, true)
	xcheckf(ctx, err, "listing ips")
	return ips
}

// CheckDomain checks the configuration for the domain, such as MX, SMTP STARTTLS,
// SPF, DKIM, DMARC, TLSRPT, MTASTS, autoconfig, autodiscover.
func (Admin) CheckDomain(ctx context.Context, domainName string) (r CheckResult) {
	// todo future: should run these checks without a DNS cache so recent changes are picked up.

	resolver := dns.StrictResolver{Pkg: "check", Log: pkglog.WithContext(ctx).Logger}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	nctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return checkDomain(nctx, resolver, dialer, domainName)
}

func unptr[T any](l []*T) []T {
	if l == nil {
		return nil
	}
	r := make([]T, len(l))
	for i, e := range l {
		r[i] = *e
	}
	return r
}

// Instruction for checks that are only relevant for domains that receive email.
const externalMXNotApplicable = "Not applicable: domain has an external MX, this host does not receive email for the domain."

// domainCheck has what the checks of a domain share. Each check runs in its own
// goroutine, and returns its own part of the CheckResult.
type domainCheck struct {
	log       mlog.Log
	resolver  dns.Resolver
	dialer    *net.Dialer
	domain    dns.Domain
	conf      config.Domain
	listenIPs []net.IP

	// If at least one listener with SMTP enabled has unspecified NATed IPs, we'll skip
	// some checks related to these IPs.
	isNAT, isUnspecifiedNAT bool
}

func checkDomain(ctx context.Context, resolver dns.Resolver, dialer *net.Dialer, domainName string) (r CheckResult) {
	domain, err := dns.ParseDomain(domainName)
	xcheckuserf(ctx, err, "parsing domain")

	domConf, ok := mox.Conf.Domain(domain)
	if !ok {
		panic(&sherpa.Error{Code: "user:notFound", Message: "domain not found"})
	}

	c := domainCheck{
		log:       pkglog.WithContext(ctx),
		resolver:  resolver,
		dialer:    dialer,
		domain:    domain,
		conf:      domConf,
		listenIPs: xlistenIPs(ctx),
	}
	for _, l := range mox.Conf.Static.Listeners {
		if l.SMTP.Enabled {
			c.isUnspecifiedNAT = c.isUnspecifiedNAT || l.IPsNATed
			c.isNAT = c.isNAT || l.IPsNATed || len(l.NATIPs) > 0
		}
	}

	var hostTLSRPTAddr, domainTLSRPTAddr smtp.Address
	if mox.Conf.Static.HostTLSRPT.Localpart != "" {
		hostTLSRPTAddr = smtp.NewAddress(mox.Conf.Static.HostTLSRPT.ParsedLocalpart, mox.Conf.Static.HostnameDomain)
	}
	if domConf.TLSRPT != nil {
		domainTLSRPTAddr = smtp.NewAddress(domConf.TLSRPT.ParsedLocalpart, domConf.TLSRPT.DNSDomain)
	}

	var wg sync.WaitGroup
	for _, check := range []func(){
		func() { r.DNSSEC = c.dnssec(ctx) },
		func() { r.IPRev = c.iprev(ctx) },
		func() { r.MX = c.mx(ctx) },
		func() { r.TLS = c.tls(ctx) },
		func() { r.DANE = c.dane(ctx) },
		func() { r.SPF = c.spf(ctx) },
		func() { r.DKIM = c.dkim(ctx) },
		func() { r.DMARC = c.dmarc(ctx) },
		func() { r.HostTLSRPT = c.tlsrpt(ctx, mox.Conf.Static.HostnameDomain, hostTLSRPTAddr, true) },
		func() { r.DomainTLSRPT = c.tlsrpt(ctx, domain, domainTLSRPTAddr, false) },
		func() { r.MTASTS = c.mtasts(ctx) },
		func() { r.SRVConf = c.srvconf(ctx) },
		func() { r.Autoconf = c.autoconf(ctx) },
		func() { r.Autodiscover = c.autodiscover(ctx) },
	} {
		wg.Go(func() {
			defer logPanic(ctx)
			check()
		})
	}
	wg.Wait()
	return r
}

func addf(l *[]string, format string, args ...any) {
	*l = append(*l, fmt.Sprintf(format, args...))
}

// lookupIPs returns the IPs of host, an absolute DNS name ending with a dot, and
// which of them are ours.
func (c *domainCheck) lookupIPs(ctx context.Context, host string) (ips []string, ourIPs, notOurIPs []net.IP, rerr error) {
	addrs, _, err := c.resolver.LookupHost(ctx, host)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			return nil, nil, nil, fmt.Errorf("bad ip %q", addr)
		}
		ips = append(ips, ip.String())
		if slices.ContainsFunc(c.listenIPs, ip.Equal) {
			ourIPs = append(ourIPs, ip)
		} else {
			notOurIPs = append(notOurIPs, ip)
		}
	}
	return ips, ourIPs, notOurIPs, nil
}

func (c *domainCheck) checkTLS(ctx context.Context, errors *[]string, host string, ips []string, port string) {
	d := tls.Dialer{
		NetDialer: c.dialer,
		Config: &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12, // ../rfc/8996:31 ../rfc/8997:66
			RootCAs:    mox.Conf.Static.TLS.CertPool,
		},
	}
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
		if err != nil {
			addf(errors, "TLS connection to hostname %q, IP %q: %s", host, ip, err)
		} else {
			err := conn.Close()
			c.log.Check(err, "closing tcp connection")
		}
	}
}

// dnssec checks whether the resolver verifies DNSSEC, and the domain is signed.
func (c *domainCheck) dnssec(ctx context.Context) (r DNSSECResult) {
	// Some DNSSEC-verifying resolvers return unauthentic data for ".", so we check "com".
	_, result, err := c.resolver.LookupNS(ctx, "com.")
	if err != nil {
		addf(&r.Errors, "Looking up NS for DNS root (.) to check support in resolver for DNSSEC-verification: %s", err)
	} else if !result.Authentic {
		addf(&r.Warnings, `It looks like the DNS resolvers configured on your system do not verify DNSSEC, or aren't trusted (by having loopback IPs or through "options trust-ad" in /etc/resolv.conf).  Without DNSSEC, outbound delivery with SMTP uses unprotected MX records, and SMTP STARTTLS connections cannot verify the TLS certificate with DANE (based on public keys in DNS), and will fall back to either MTA-STS for verification, or use "opportunistic TLS" with no certificate verification.`)
	} else {
		_, result, _ := c.resolver.LookupMX(ctx, c.domain.ASCII+".")
		if !result.Authentic {
			addf(&r.Warnings, `DNS records for this domain (zone) are not DNSSEC-signed. Mail servers sending email to your domain, or receiving email from your domain, cannot verify that the MX/SPF/DKIM/DMARC/MTA-STS records they see are authentic.`)
		}
	}

	addf(&r.Instructions, `Enable DNSSEC-signing of the DNS records of your domain (zone) at your DNS hosting provider.`)

	addf(&r.Instructions, `If your DNS records are already DNSSEC-signed, you may not have a DNSSEC-verifying recursive resolver configured. Install unbound, ensure it has DNSSEC root keys (see unbound-anchor), and enable support for "extended dns errors" (EDE, available since unbound v1.16.0). Test with "dig com. ns" and look for "ad" (authentic data) in response "flags".

cat <<EOF >/etc/unbound/unbound.conf.d/ede.conf
server:
    ede: yes
    val-log-level: 2
EOF
`)
	return r
}

// iprev checks that the IPs we may send from resolve back to our host name.
func (c *domainCheck) iprev(ctx context.Context) (r IPRevCheckResult) {
	// For each mox.Conf.SpecifiedSMTPListenIPs and all NATIPs, and each IP for
	// mox.Conf.HostnameDomain, check if they resolve back to the host name.
	hostIPs := map[dns.Domain][]net.IP{}
	ips, _, err := c.resolver.LookupIP(ctx, "ip", mox.Conf.Static.HostnameDomain.ASCII+".")
	if err != nil {
		addf(&r.Errors, "Looking up IPs for hostname: %s", err)
	}

	gatherMoreIPs := func(publicIPs []net.IP) {
	nextip:
		for _, ip := range publicIPs {
			for _, xip := range ips {
				if ip.Equal(xip) {
					continue nextip
				}
			}
			ips = append(ips, ip)
		}
	}
	if !c.isNAT {
		gatherMoreIPs(mox.Conf.Static.SpecifiedSMTPListenIPs)
	}
	for _, l := range mox.Conf.Static.Listeners {
		if !l.SMTP.Enabled {
			continue
		}
		var natips []net.IP
		for _, ip := range l.NATIPs {
			natips = append(natips, net.ParseIP(ip))
		}
		gatherMoreIPs(natips)
	}
	hostIPs[mox.Conf.Static.HostnameDomain] = ips

	iplist := func(ips []net.IP) string {
		var ipstrs []string
		for _, ip := range ips {
			ipstrs = append(ipstrs, ip.String())
		}
		return strings.Join(ipstrs, ", ")
	}

	r.Hostname = mox.Conf.Static.HostnameDomain
	r.Instructions = []string{
		fmt.Sprintf("Ensure IPs %s have reverse address %s.", iplist(ips), mox.Conf.Static.HostnameDomain.ASCII),
	}

	// If we have a socks transport, also check its host and IP.
	for tname, t := range mox.Conf.Static.Transports {
		if t.Socks != nil {
			hostIPs[t.Socks.Hostname] = append(hostIPs[t.Socks.Hostname], t.Socks.IPs...)
			instr := fmt.Sprintf("For SOCKS transport %s, ensure IPs %s have reverse address %s.", tname, iplist(t.Socks.IPs), t.Socks.Hostname)
			r.Instructions = append(r.Instructions, instr)
		}
	}

	type result struct {
		Host  dns.Domain
		IP    string
		Addrs []string
		Err   error
	}
	results := make(chan result)
	n := 0
	for host, ips := range hostIPs {
		for _, ip := range ips {
			n++
			s := ip.String()
			host := host
			go func() {
				addrs, _, err := c.resolver.LookupAddr(ctx, s)
				results <- result{host, s, addrs, err}
			}()
		}
	}
	r.IPNames = map[string][]string{}
	for range n {
		lr := <-results
		host, addrs, ip, err := lr.Host, lr.Addrs, lr.IP, lr.Err
		if err != nil {
			addf(&r.Errors, "Looking up reverse name for %s of %s: %v", ip, host, err)
			continue
		}
		var match bool
		for i, a := range addrs {
			a = strings.TrimRight(a, ".")
			addrs[i] = a
			ad, err := dns.ParseDomain(a)
			if err != nil {
				addf(&r.Errors, "Parsing reverse name %q for %s: %v", a, ip, err)
			}
			if ad == host {
				match = true
			}
		}
		if !match && !c.isNAT && host == mox.Conf.Static.HostnameDomain {
			addf(&r.Warnings, "IP %s with name(s) %s is forward confirmed, but does not match hostname %s.", ip, strings.Join(addrs, ","), host)
		}
		r.IPNames[ip] = addrs
	}

	// Linux machines are often initially set up with a loopback IP for the hostname in
	// /etc/hosts, presumably because it isn't known if their external IPs are static.
	// For mail servers, they should certainly be static. The quickstart would also
	// have warned about this, but could have been missed/ignored.
	for _, ip := range ips {
		if ip.IsLoopback() {
			addf(&r.Errors, "Hostname %s resolves to loopback IP %s, this will likely prevent email delivery to local accounts from working. The loopback IP was probably configured in /etc/hosts at system installation time. Replace the loopback IP with your actual external IPs in /etc/hosts.", mox.Conf.Static.HostnameDomain, ip.String())
		}
	}
	return r
}

// mx checks that the MX records point to us, or for an external MX domain, not to us.
func (c *domainCheck) mx(ctx context.Context) (r MXCheckResult) {
	mxs, _, err := c.resolver.LookupMX(ctx, c.domain.ASCII+".")
	if err != nil {
		addf(&r.Errors, "Looking up MX records for %s: %s", c.domain, err)
	}
	r.Records = make([]MX, len(mxs))
	for i, mx := range mxs {
		r.Records[i] = MX{mx.Host, int(mx.Pref), nil}
	}
	if len(mxs) == 1 && mxs[0].Host == "." {
		addf(&r.Errors, `MX records consists of explicit null mx record (".") indicating that domain does not accept email.`)
		return r
	}
	for i, mx := range mxs {
		ips, ourIPs, notOurIPs, err := c.lookupIPs(ctx, mx.Host)
		if err != nil {
			addf(&r.Errors, "Looking up IPs for mx host %q: %s", mx.Host, err)
			continue
		}
		r.Records[i].IPs = ips
		if c.isUnspecifiedNAT {
			continue
		}
		if c.conf.ExternalMX {
			if len(ourIPs) > 0 {
				addf(&r.Errors, "Domain has an external MX, but mx %q points to IPs of this host: %v. Incoming email for the domain is rejected by this host.", mx.Host, ourIPs)
			}
			continue
		}
		if len(ourIPs) == 0 {
			addf(&r.Errors, "None of the IPs that mx %q points to is ours: %v", mx.Host, notOurIPs)
		} else if len(notOurIPs) > 0 {
			addf(&r.Errors, "Some of the IPs that mx %q points to are not ours: %v", mx.Host, notOurIPs)
		}

	}
	if c.conf.ExternalMX {
		r.Instructions = []string{
			"Domain has an external MX, this host does not receive email for the domain. Ensure the DNS MX records of the domain point to the mail servers that receive email for the domain, not to this host.",
		}
		return r
	}
	r.Instructions = []string{
		fmt.Sprintf("Ensure a DNS MX record like the following exists:\n\n\t%s MX 10 %s\n\nWithout the trailing dot, the name would be interpreted as relative to the domain.", c.domain.ASCII+".", mox.Conf.Static.HostnameDomain.ASCII+"."),
	}
	return r
}

// tls checks STARTTLS with the MX hosts, mostly for certificate expiration and CA
// trust. MTA-STS, autoconfig and autodiscover have their own checks.
//
// todo: should add checks about the listeners (which are not specific to domains) somewhere else, not on the domain page with this checkDomain call. i.e. submissions, imap starttls, imaps.
func (c *domainCheck) tls(ctx context.Context) (r TLSCheckResult) {
	// The MX hosts of external MX domains are other mail servers.
	if c.conf.ExternalMX {
		addf(&r.Instructions, "%s", externalMXNotApplicable)
		return r
	}

	// Errors looking up records are ignored, the MX check already reports them.
	mxs, _, err := c.resolver.LookupMX(ctx, c.domain.ASCII+".")
	if err != nil || len(mxs) == 1 && mxs[0].Host == "." {
		return r
	}
	for _, mx := range mxs {
		ips, _, _, _ := c.lookupIPs(ctx, mx.Host)
		for _, ip := range ips {
			if err := c.dialSTARTTLS(ctx, strings.TrimSuffix(mx.Host, "."), ip); err != nil {
				addf(&r.Errors, "SMTP connection with STARTTLS to MX hostname %q IP %s: %s", mx.Host, ip, err)
			}
		}
	}
	return r
}

// dialSTARTTLS connects to an MX host at an IP, and does a STARTTLS handshake that
// verifies its certificate.
func (c *domainCheck) dialSTARTTLS(ctx context.Context, host, ip string) error {
	remoteHost, err := dns.ParseDomain(host)
	if err != nil {
		return fmt.Errorf("parsing hostname: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "25"))
	if err != nil {
		return err
	}
	opts := smtpclient.Opts{RootCAs: mox.Conf.Static.TLS.CertPool}
	client, err := smtpclient.New(ctx, c.log.Logger, conn, smtpclient.TLSRequiredStartTLS, true, mox.Conf.Static.HostnameDomain, remoteHost, opts)
	if err != nil {
		cerr := conn.Close()
		c.log.Check(cerr, "closing smtp connection after error")
		return err
	}
	err = client.Close()
	c.log.Check(err, "closing smtp connection")
	return nil
}

// dane compares the TLSA records of the MX hosts with the keys of our listeners.
func (c *domainCheck) dane(ctx context.Context) (r DANECheckResult) {
	// The MX hosts of external MX domains are other mail servers.
	if c.conf.ExternalMX {
		addf(&r.Instructions, "%s", externalMXNotApplicable)
		return r
	}

	daneRecords := func(l config.Listener) map[string]struct{} {
		if l.TLS == nil {
			return nil
		}
		records := map[string]struct{}{}
		addRecord := func(privKey crypto.Signer) {
			record, err := admin.TLSARecord(privKey)
			if err != nil {
				addf(&r.Errors, "%v", err)
				return
			}
			records[record] = struct{}{}
		}
		for _, privKey := range l.TLS.HostPrivateRSA2048Keys {
			addRecord(privKey)
		}
		for _, privKey := range l.TLS.HostPrivateECDSAP256Keys {
			addRecord(privKey)
		}
		return records
	}

	expectedDANERecords := func(host string) map[string]struct{} {
		for _, l := range mox.Conf.Static.Listeners {
			if strings.EqualFold(l.HostnameDomain.ASCII, host) {
				return daneRecords(l)
			}
		}
		public := mox.Conf.Static.Listeners["public"]
		if strings.EqualFold(mox.Conf.Static.HostnameDomain.ASCII, host) && public.HostnameDomain.ASCII == "" {
			return daneRecords(public)
		}
		return nil
	}

	mxl, result, err := c.resolver.LookupMX(ctx, c.domain.ASCII+".")
	if err != nil {
		addf(&r.Errors, "Looking up MX hosts to check for DANE records: %s", err)
	} else {
		if !result.Authentic {
			addf(&r.Warnings, "DANE is inactive because MX records are not DNSSEC-signed.")
		}
		for _, mx := range mxl {
			host := strings.TrimSuffix(mx.Host, ".")
			if host == "" {
				// Explicit null MX record, the domain does not accept email.
				continue
			}
			expect := expectedDANERecords(host)

			tlsal, tlsaResult, err := c.resolver.LookupTLSA(ctx, 25, "tcp", host+".")
			if dns.IsNotFound(err) {
				if len(expect) > 0 {
					addf(&r.Errors, "No DANE records for MX host %s, expected: %s.", host, strings.Join(slices.Sorted(maps.Keys(expect)), "; "))
				}
				continue
			} else if err != nil {
				addf(&r.Errors, "Looking up DANE records for MX host %s: %v", host, err)
				continue
			} else if !tlsaResult.Authentic && len(tlsal) > 0 {
				addf(&r.Errors, "DANE records exist for MX host %s, but are not DNSSEC-signed.", host)
			}

			extra := map[string]struct{}{}
			for _, e := range tlsal {
				s := e.Record()
				if _, ok := expect[s]; ok {
					delete(expect, s)
				} else {
					extra[s] = struct{}{}
				}
			}
			if len(expect) > 0 {
				l := slices.Sorted(maps.Keys(expect))
				addf(&r.Errors, "Missing DANE records of type TLSA for MX host _25._tcp.%s: %s", host, strings.Join(l, "; "))
			}
			if len(extra) > 0 {
				l := slices.Sorted(maps.Keys(extra))
				addf(&r.Errors, "Unexpected DANE records of type TLSA for MX host _25._tcp.%s: %s", host, strings.Join(l, "; "))
			}
		}
	}

	public := mox.Conf.Static.Listeners["public"]
	pubDom := public.HostnameDomain
	if pubDom.ASCII == "" {
		pubDom = mox.Conf.Static.HostnameDomain
	}
	records := slices.Sorted(maps.Keys(daneRecords(public)))
	if len(records) > 0 {
		var instr strings.Builder
		instr.WriteString("Ensure the DNS records below exist. These records are for the whole machine, not per domain, so create them only once. Make sure DNSSEC is enabled, otherwise the records have no effect. The records indicate that a remote mail server trying to deliver email with SMTP (TCP port 25) must verify the TLS certificate with DANE-EE (3), based on the certificate public key (\"SPKI\", 1) that is SHA2-256-hashed (1) to the hexadecimal hash. DANE-EE verification means only the certificate or public key is verified, not whether the certificate is signed by a (centralized) certificate authority (CA), is expired, or matches the host name.\n\n")
		for _, r := range records {
			instr.WriteString(fmt.Sprintf("\t_25._tcp.%s. TLSA %s\n", pubDom.ASCII, r))
		}
		addf(&r.Instructions, "%s", instr.String())
	} else {
		addf(&r.Warnings, "DANE not configured: no static TLS host keys.")

		const instr = "Add static TLS keys for use with DANE to muxx.conf under: Listeners, public, TLS, HostPrivateKeyFiles.\n\nIf automatic TLS certificate management with ACME is configured, run \"muxx config ensureacmehostprivatekeys\" to generate static TLS keys and to print a snippet for \"HostPrivateKeyFiles\" for inclusion in muxx.conf.\n\nIf TLS keys and certificates are managed externally, configure the TLS keys manually under \"HostPrivateKeyFiles\" in muxx.conf, and make sure new TLS keys are not generated for each new certificate (look for an option to \"reuse private keys\" when doing ACME). Important: Before using new TLS keys, corresponding new DANE (TLSA) DNS records must be published (taking TTL into account to let the previous records expire). Using new TLS keys without updating DANE (TLSA) DNS records will cause DANE verification failures, breaking incoming deliveries.\n\nWith \"HostPrivateKeyFiles\" configured, DNS records for DANE based on those TLS keys will be suggested, and future DNS checks will look for those DNS records. Once those DNS records are published, DANE is active for all domains with an MX record pointing to the host."
		addf(&r.Instructions, instr)
	}
	return r
}

// spf evaluates the SPF records of the domain and of our host for the IPs we send
// from.
//
// todo: add warnings if we have Transports with submission? admin should ensure their IPs are in the SPF record. it may be an IP(net), or an include. that means we cannot easily check for it. and should we first check the transport can be used from this domain (or an account that has this domain?). also see DKIM.
func (c *domainCheck) spf(ctx context.Context) (r SPFCheckResult) {
	ips := mox.DomainSPFIPs()

	// Verify a domain with the configured IPs that do SMTP.
	verifySPF := func(isHost bool, domain dns.Domain) (string, *SPFRecord, spf.Record) {
		kind := "domain"
		if isHost {
			kind = "host"
		}

		_, txt, record, _, err := spf.Lookup(ctx, c.log.Logger, c.resolver, domain)
		if err != nil {
			addf(&r.Errors, "Looking up %s SPF record: %s", kind, err)
		}
		var xrecord *SPFRecord
		if record != nil {
			xrecord = &SPFRecord{*record}
		}

		spfr := spf.Record{
			Version: "spf1",
		}

		checkSPFIP := func(ip net.IP) {
			mechanism := "ip4"
			if ip.To4() == nil {
				mechanism = "ip6"
			}
			spfr.Directives = append(spfr.Directives, spf.Directive{Mechanism: mechanism, IP: ip})

			if record == nil {
				return
			}

			args := spf.Args{
				RemoteIP:          ip,
				MailFromLocalpart: "postmaster",
				MailFromDomain:    domain,
				HelloDomain:       dns.IPDomain{Domain: domain},
				LocalIP:           net.ParseIP("127.0.0.1"),
				LocalHostname:     dns.Domain{ASCII: "localhost"},
			}
			status, mechanism, expl, _, err := spf.Evaluate(ctx, c.log.Logger, record, c.resolver, args)
			if err != nil {
				addf(&r.Errors, "Evaluating IP %q against %s SPF record: %s", ip, kind, err)
			} else if status != spf.StatusPass {
				addf(&r.Errors, "IP %q does not pass %s SPF evaluation, status not \"pass\" but %q (mechanism %q, explanation %q)", ip, kind, status, mechanism, expl)
			}
		}

		for _, ip := range ips {
			checkSPFIP(ip)
		}
		// The MX hosts of external MX domains are other mail servers.
		if !isHost && !c.conf.ExternalMX {
			spfr.Directives = append(spfr.Directives, spf.Directive{Mechanism: "mx"})
		}

		qual := "~"
		if isHost {
			qual = "-"
		}
		spfr.Directives = append(spfr.Directives, spf.Directive{Qualifier: qual, Mechanism: "all"})
		return txt, xrecord, spfr
	}

	// Check SPF record for domain.
	var dspfr spf.Record
	r.DomainTXT, r.DomainRecord, dspfr = verifySPF(false, c.domain)
	// todo: possibly check all hosts for MX records? assuming they are also sending mail servers.
	r.HostTXT, r.HostRecord, _ = verifySPF(true, mox.Conf.Static.HostnameDomain)

	if len(ips) == 0 {
		addf(&r.Warnings, `No explicitly configured IPs found to check SPF policy against. Consider configuring public IPs instead of unspecified addresses (0.0.0.0 and/or ::) in the "public" listener in muxx.conf, or NATIPs in case of NAT.`)
	}

	dtxt, err := dspfr.Record()
	if err != nil {
		addf(&r.Errors, "Making SPF record for instructions: %s", err)
	}
	domainspf := fmt.Sprintf("%s TXT %s", c.domain.ASCII+".", mox.TXTStrings(dtxt))

	// Check SPF record for sending host. ../rfc/7208:2263 ../rfc/7208:2287
	hostspf := fmt.Sprintf(`%s TXT "v=spf1 a -all"`, mox.Conf.Static.HostnameDomain.ASCII+".")

	addf(&r.Instructions, "Ensure DNS TXT records like the following exists:\n\n\t%s\n\t%s\n\nIf you have an existing mail setup, with other hosts also sending mail for your domain, you should add those IPs as well. You could replace \"-all\" with \"~all\" to treat mail sent from unlisted IPs as \"softfail\", or with \"?all\" for \"neutral\".", domainspf, hostspf)
	return r
}

// dkim compares the DKIM records with the configured keys.
//
// todo: add warnings if we have Transports with submission? admin should ensure DKIM records exist. we cannot easily check if they actually exist though. and should we first check the transport can be used from this domain (or an account that has this domain?). also see SPF.
func (c *domainCheck) dkim(ctx context.Context) (r DKIMCheckResult) {
	var missing []string
	for _, sel := range slices.Sorted(maps.Keys(c.conf.DKIM.Selectors)) {
		selc := c.conf.DKIM.Selectors[sel]
		_, record, txt, _, err := dkim.Lookup(ctx, c.log.Logger, c.resolver, selc.Domain, c.domain)
		if err != nil {
			missing = append(missing, sel)
			if errors.Is(err, dkim.ErrNoRecord) {
				addf(&r.Errors, "No DKIM DNS record for selector %q.", sel)
			} else if errors.Is(err, dkim.ErrSyntax) {
				addf(&r.Errors, "Parsing DKIM DNS record for selector %q: %s", sel, err)
			} else {
				addf(&r.Errors, "Fetching DKIM record for selector %q: %s", sel, err)
			}
		}
		if txt != "" {
			r.Records = append(r.Records, DKIMRecord{sel, txt, record})
			pubKey := selc.Key.Public()
			var pk []byte
			switch k := pubKey.(type) {
			case *rsa.PublicKey:
				var err error
				pk, err = x509.MarshalPKIXPublicKey(k)
				if err != nil {
					addf(&r.Errors, "Marshal public key for %q to compare against DNS: %s", sel, err)
					continue
				}
			case ed25519.PublicKey:
				pk = []byte(k)
			default:
				addf(&r.Errors, "Internal error: unknown public key type %T.", pubKey)
				continue
			}

			if record != nil && !bytes.Equal(record.Pubkey, pk) {
				addf(&r.Errors, "For selector %q, the public key in DKIM DNS TXT record does not match with configured private key.", sel)
				missing = append(missing, sel)
			}
		}
	}
	if len(c.conf.DKIM.Selectors) == 0 {
		addf(&r.Errors, "No DKIM configuration, add a key to the configuration file, and instructions for DNS records will appear here.")
	}
	instr := ""
	slices.Sort(missing)
	for _, sel := range missing {
		txt, err := admin.DKIMRecord(c.conf.DKIM.Selectors[sel])
		if err != nil {
			addf(&r.Errors, "Making DKIM record for instructions: %s", err)
			continue
		}
		instr += fmt.Sprintf("\n\t%s._domainkey.%s TXT %s\n", sel, c.domain.ASCII+".", mox.TXTStrings(txt))
	}
	if instr != "" {
		instr = "Ensure the following DNS record(s) exists, so mail servers receiving emails from this domain can verify the signatures in the mail headers:\n" + instr
		addf(&r.Instructions, "%s", instr)
	}
	return r
}

// dmarc checks the policy and the reporting address of the DMARC record.
func (c *domainCheck) dmarc(ctx context.Context) (r DMARCCheckResult) {
	_, dmarcDomain, record, txt, _, err := dmarc.Lookup(ctx, c.log.Logger, c.resolver, c.domain)
	if err != nil {
		addf(&r.Errors, "Looking up DMARC record: %s", err)
	} else if record == nil {
		addf(&r.Errors, "No DMARC record")
	}
	r.Domain = dmarcDomain.Name()
	r.TXT = txt
	if record != nil {
		r.Record = &DMARCRecord{*record}
	}
	if record != nil && len(record.Invalid) > 0 {
		addf(&r.Errors, "Parts of the DMARC record are ignored because of a syntax error: %s", strings.Join(record.Invalid, "; "))
	}
	if record != nil && record.Testing {
		addf(&r.Warnings, "DMARC policy is in test mode (t=y), do not forget to remove it after the test period has been completed.")
	}
	if record != nil && record.Policy == "none" {
		addf(&r.Warnings, "DMARC policy is in test mode (p=none), do not forget to change to p=reject or p=quarantine after test period has been completed.")
	}
	if record != nil && record.SubdomainPolicy == "none" {
		addf(&r.Warnings, "DMARC subdomain policy is in test mode (sp=none), do not forget to change to sp=reject or sp=quarantine after test period has been completed.")
	}
	if record != nil && len(record.AggregateReportAddresses) == 0 {
		addf(&r.Warnings, "It is recommended you specify you would like aggregate reports about delivery success in the DMARC record, see instructions.")
	}

	dmarcr := admin.DMARCRecord(c.conf)
	var extInstr string
	if c.conf.DMARC != nil {
		// If the domain is in a different Organizational Domain, the receiving domain
		// needs a special DNS record to opt-in to receiving reports. We check for that
		// record.
		// ../rfc/7489:1541
		orgDom := publicsuffix.Lookup(ctx, c.log.Logger, c.domain)
		destOrgDom := publicsuffix.Lookup(ctx, c.log.Logger, c.conf.DMARC.DNSDomain)
		if orgDom != destOrgDom {
			accepts, status, _, _, _, err := dmarc.LookupExternalReportsAccepted(ctx, c.log.Logger, c.resolver, c.domain, c.conf.DMARC.DNSDomain)
			if status != dmarc.StatusNone {
				addf(&r.Errors, "Checking if external destination accepts reports: %s", err)
			} else if !accepts {
				addf(&r.Errors, "External destination does not accept reports.")
			}
			extInstr = fmt.Sprintf("Ensure a DNS TXT record exists in the domain of the destination address to opt-in to receiving reports from this domain:\n\n\t%s._report._dmarc.%s. TXT \"v=DMARC1;\"\n\n", c.domain.ASCII, c.conf.DMARC.DNSDomain.ASCII)
		}

		if record != nil {
			uri := dmarcr.AggregateReportAddresses[0].Address
			if !slices.ContainsFunc(record.AggregateReportAddresses, func(a dmarc.URI) bool { return a.Address == uri }) {
				addf(&r.Errors, "Configured DMARC reporting address is not present in record.")
			}
		}
	} else {
		addf(&r.Instructions, `Configure a DMARC destination in domain in config file.`)
	}
	instr := fmt.Sprintf("Ensure a DNS TXT record like the following exists:\n\n\t_dmarc.%s TXT %s\n\nYou can start with testing mode by replacing p=reject with p=none. You can also keep the policy and ask receivers not to apply it yet, by adding t=y. Keep in mind that receiving mail servers will apply some anti-spam assessment regardless of the policy and whether it is applied to the message. The rua= part requests daily aggregate reports to be sent to the specified address, which is automatically configured and reports automatically analyzed.", c.domain.ASCII+".", mox.TXTStrings(dmarcr.String()))
	addf(&r.Instructions, "%s", instr)
	if extInstr != "" {
		addf(&r.Instructions, "%s", extInstr)
	}
	return r
}

// tlsrpt checks the TLSRPT record of our host, or of the domain. Address is the
// configured reporting address, zero if none.
func (c *domainCheck) tlsrpt(ctx context.Context, dom dns.Domain, address smtp.Address, isHost bool) (r TLSRPTCheckResult) {
	// TLSRPT for the domain is for reporting about incoming email.
	if !isHost && c.conf.ExternalMX {
		addf(&r.Instructions, "%s", externalMXNotApplicable)
		return r
	}

	record, txt, err := tlsrpt.Lookup(ctx, c.log.Logger, c.resolver, dom)
	if err != nil {
		addf(&r.Errors, "Looking up TLSRPT record for domain %s: %s", dom, err)
	}
	r.TXT = txt
	if record != nil {
		r.Record = &TLSRPTRecord{*record}
	}

	instr := `TLSRPT is an opt-in mechanism to request feedback about TLS connectivity from remote SMTP servers when they connect to us. It allows detecting delivery problems and unwanted downgrades to plaintext SMTP connections. With TLSRPT you configure an email address to which reports should be sent. Remote SMTP servers will send a report once a day with the number of successful connections, and the number of failed connections including details that should help debugging/resolving any issues. Both the mail host (e.g. mail.domain.example) and a recipient domain (e.g. domain.example, with an MX record pointing to mail.domain.example) can have a TLSRPT record. The TLSRPT record for the hosts is for reporting about DANE, the TLSRPT record for the domain is for MTA-STS.`
	var zeroaddr smtp.Address
	if address != zeroaddr {
		// TLSRPT does not require validation of reporting addresses outside the domain.
		// ../rfc/8460:1463
		tlsrptr := admin.TLSRPTRecord(address)
		instr += fmt.Sprintf(`

Ensure a DNS TXT record like the following exists:

	_smtp._tls.%s TXT %s

`, dom.ASCII+".", mox.TXTStrings(tlsrptr.String()))

		if err == nil {
			rua := tlsrptr.RUAs[0][0]
			if !slices.ContainsFunc(record.RUAs, func(l []tlsrpt.RUA) bool { return slices.Contains(l, rua) }) {
				addf(&r.Errors, `Configured reporting address is not present in TLSRPT record.`)
			}
		}

	} else if isHost {
		instr += fmt.Sprintf(`

Ensure the following snippet is present in muxx.conf (ensure tabs are used for indenting, not spaces):

HostTLSRPT:
	Account: %s
	Mailbox: TLSRPT
	Localpart: tlsrpt

`, mox.Conf.Static.Postmaster.Account)
		addf(&r.Errors, `Configure a HostTLSRPT section in the static muxx.conf config file, restart muxx and check again for instructions for the TLSRPT DNS record.`)
	} else {
		addf(&r.Errors, `Configure a TLSRPT destination for the domain (through the admin web interface or by editing the domains.conf config file, adding a TLSRPT section) and check again for instructions for the TLSRPT DNS record.`)
	}
	addf(&r.Instructions, "%s", instr)
	return r
}

// mtasts checks the MTA-STS record and policy against the MX records.
func (c *domainCheck) mtasts(ctx context.Context) (r MTASTSCheckResult) {
	if c.conf.ExternalMX {
		addf(&r.Instructions, "%s", externalMXNotApplicable)
		return r
	}

	// The admin has explicitly disabled mta-sts, keep warning about it.
	if c.conf.MTASTS == nil {
		addf(&r.Warnings, "MTA-STS is not configured for this domain.")
	}

	record, txt, err := mtasts.LookupRecord(ctx, c.log.Logger, c.resolver, c.domain)
	if err != nil && !(c.conf.MTASTS == nil && errors.Is(err, mtasts.ErrNoRecord)) {
		addf(&r.Errors, "Looking up MTA-STS record: %s", err)
	}
	r.TXT = txt
	if record != nil {
		r.Record = &MTASTSRecord{*record}
	}

	policy, text, err := mtasts.FetchPolicy(ctx, c.log.Logger, c.domain)
	if err != nil {
		if !(c.conf.MTASTS == nil && errors.Is(err, mtasts.ErrNoPolicy)) {
			addf(&r.Errors, "Fetching MTA-STS policy: %s", err)
		}
	} else if policy.Mode == mtasts.ModeNone {
		addf(&r.Warnings, "MTA-STS policy is present, but does not require TLS.")
	} else if policy.Mode == mtasts.ModeTesting {
		addf(&r.Warnings, "MTA-STS policy is in testing mode, do not forget to change to mode enforce after testing period.")
	}
	r.PolicyText = text
	r.Policy = policy
	if policy != nil && policy.Mode != mtasts.ModeNone {
		if !policy.Matches(mox.Conf.Static.HostnameDomain) {
			addf(&r.Warnings, "Configured hostname is missing from policy MX list.")
		}
		if policy.MaxAgeSeconds <= 24*3600 {
			addf(&r.Warnings, "Policy has a MaxAge of less than 1 day. For stable configurations, the recommended period is in weeks.")
		}

		mxl, _, _ := c.resolver.LookupMX(ctx, c.domain.ASCII+".")
		// We do not check for errors, the MX check will complain about mx errors, we assume we will get the same error here.
		mxs := map[dns.Domain]struct{}{}
		for _, mx := range mxl {
			d, err := dns.ParseDomain(strings.TrimSuffix(mx.Host, "."))
			if err != nil {
				addf(&r.Warnings, "MX record %q is invalid: %s", mx.Host, err)
				continue
			}
			mxs[d] = struct{}{}
		}
		for mx := range mxs {
			if !policy.Matches(mx) {
				addf(&r.Warnings, "MX record %q does not match MTA-STS policy MX list.", mx)
			}
		}
		for _, mx := range policy.MX {
			if mx.Wildcard {
				continue
			}
			if _, ok := mxs[mx.Domain]; !ok {
				addf(&r.Warnings, "MX %q in MTA-STS policy is not in MX record.", mx.LogString())
			}
		}
	}

	intro := `MTA-STS is an opt-in mechanism to signal to remote SMTP servers which MX records are valid and that they must use the STARTTLS command and verify the TLS connection. Email servers should already be using STARTTLS to protect communication, but active attackers can, and have in the past, removed the indication of support for the optional STARTTLS support from SMTP sessions, or added additional MX records in DNS responses. MTA-STS protects against compromised DNS and compromised plaintext SMTP sessions, but not against compromised internet PKI infrastructure. If an attacker controls a certificate authority, and is willing to use it, MTA-STS does not prevent an attack. MTA-STS does not protect against attackers on first contact with a domain. Only on subsequent contacts, with MTA-STS policies in the cache, can attacks can be detected.

After enabling MTA-STS for this domain, remote SMTP servers may still deliver in plain text, without TLS-protection. MTA-STS is an opt-in mechanism, not all servers support it yet.

You can opt-in to MTA-STS by creating a DNS record, _mta-sts.<domain>, and serving a policy at https://mta-sts.<domain>/.well-known/mta-sts.txt. Muxx will serve the policy, you must create the DNS records.

You can start with a policy in "testing" mode. Remote SMTP servers will apply the MTA-STS policy, but not abort delivery in case of failure. Instead, you will receive a report if you have TLSRPT configured. By starting in testing mode for a representative period, verifying all mail can be deliverd, you can safely switch to "enforce" mode. While in enforce mode, plaintext deliveries to muxx are refused.

The _mta-sts DNS TXT record has an "id" field. The id serves as a version of the policy. A policy specifies the mode: none, testing, enforce. For "none", no TLS is required. A policy has a "max age", indicating how long the policy can be cached. Allowing the policy to be cached for a long time provides stronger counter measures to active attackers, but reduces configuration change agility. After enabling "enforce" mode, remote SMTP servers may and will cache your policy for as long as "max age" was configured. Keep this in mind when enabling/disabling MTA-STS. To disable MTA-STS after having it enabled, publish a new record with mode "none" until all past policy expiration times have passed.

When enabling MTA-STS, or updating a policy, always update the policy first (through a configuration change and reload/restart), and the DNS record second.
`
	addf(&r.Instructions, "%s", intro)

	addf(&r.Instructions, `Enable a policy through the configuration file. For new deployments, it is best to start with mode "testing" while enabling TLSRPT. Start with a short "max_age", so updates to your policy are picked up quickly. When confidence in the deployment is high enough, switch to "enforce" mode and a longer "max age". A max age in the order of weeks is recommended. If you foresee a change to your setup in the future, requiring different policies or MX records, you may want to dial back the "max age" ahead of time, similar to how you would handle TTL's in DNS record updates.`)

	host := fmt.Sprintf("Ensure DNS CNAME/A/AAAA records exist that resolves mta-sts.%s to this mail server. For example:\n\n\tmta-sts.%s CNAME %s\n\n", c.domain.ASCII, c.domain.ASCII+".", mox.Conf.Static.HostnameDomain.ASCII+".")
	addf(&r.Instructions, "%s", host)

	mtastsr := mtasts.Record{
		Version: "STSv1",
		ID:      time.Now().Format("20060102T150405"),
	}
	if c.conf.MTASTS != nil {
		mtastsr.ID = c.conf.MTASTS.PolicyID
	}
	dns := fmt.Sprintf("Ensure a DNS TXT record like the following exists:\n\n\t_mta-sts.%s TXT %s\n\nConfigure the ID in the configuration file, it must be of the form [a-zA-Z0-9]{1,31}. It represents the version of the policy. For each policy change, you must change the ID to a new unique value. You could use a timestamp like 20220621T123000. When this field exists, an SMTP server will fetch a policy at https://mta-sts.%s/.well-known/mta-sts.txt. This policy is served by muxx.", c.domain.ASCII+".", mox.TXTStrings(mtastsr.String()), c.domain.Name())
	addf(&r.Instructions, "%s", dns)
	return r
}

// srvconf checks the SRV records that mail clients use to find servers.
func (c *domainCheck) srvconf(ctx context.Context) (r SRVConfCheckResult) {
	if c.conf.ExternalMX {
		addf(&r.Instructions, "%s", externalMXNotApplicable)
		return r
	}

	type srvReq struct {
		name string
		port uint16
		// First entry is host we suggest and prefer, but we won't complain if the current
		// value is one of the later values, to account for historic values we suggested
		// that aren't wrong and we don't want to bother admins with.
		host []string
		srvs []*net.SRV
		err  error
	}

	// We'll assume if any submissions is configured, it is public. Same for imap. And
	// if not, that there is a plain option.
	var submissions, imaps bool
	for _, l := range mox.Conf.Static.Listeners {
		if l.TLS != nil && l.Submissions.Enabled {
			submissions = true
		}
		if l.TLS != nil && l.IMAPS.Enabled {
			imaps = true
		}
	}
	srvhost := func(ok bool) []string {
		if !ok {
			return []string{"."}
		}
		if c.conf.ClientSettingsDomain != "" {
			return []string{
				c.conf.ClientSettingsDNSDomain.ASCII + ".",
				mox.Conf.Static.HostnameDomain.ASCII + ".",
			}
		}
		return []string{mox.Conf.Static.HostnameDomain.ASCII + "."}
	}
	var reqs = []srvReq{
		{name: "_submissions", port: 465, host: srvhost(submissions)},
		{name: "_submission", port: 587, host: srvhost(!submissions)},
		{name: "_imaps", port: 993, host: srvhost(imaps)},
		{name: "_imap", port: 143, host: srvhost(!imaps)},
		{name: "_pop3", port: 110, host: []string{"."}},
		{name: "_pop3s", port: 995, host: []string{"."}},
	}
	// Host "." indicates the service is not available. We suggested in the DNS records
	// that the port be set to 0, so check for that. ../rfc/6186:242
	for i := range reqs {
		if reqs[i].host[0] == "." {
			reqs[i].port = 0
		}
	}
	var srvwg sync.WaitGroup
	srvwg.Add(len(reqs))
	for i := range reqs {
		go func(i int) {
			defer srvwg.Done()
			_, reqs[i].srvs, _, reqs[i].err = c.resolver.LookupSRV(ctx, reqs[i].name[1:], "tcp", c.domain.ASCII+".")
		}(i)
	}
	srvwg.Wait()

	var instr strings.Builder
	instr.WriteString("Ensure DNS records like the following exist:\n\n")
	r.SRVs = map[string][]net.SRV{}
	for _, req := range reqs {
		name := req.name + "._tcp." + c.domain.ASCII
		weight := 1
		if req.host[0] == "." {
			weight = 0
		}
		instr.WriteString(fmt.Sprintf("\t%s._tcp.%-*s SRV 0 %d %d %s\n", req.name, len("_submissions")-len(req.name)+len(c.domain.ASCII+"."), c.domain.ASCII+".", weight, req.port, req.host[0]))
		r.SRVs[req.name] = unptr(req.srvs)
		if req.err != nil {
			addf(&r.Errors, "Looking up SRV record %q: %s", name, req.err)
		} else if len(req.srvs) == 0 {
			if req.host[0] == "." {
				addf(&r.Warnings, "Missing optional SRV record %q", name)
			} else {
				addf(&r.Errors, "Missing SRV record %q", name)
			}
		} else if len(req.srvs) != 1 || !slices.Contains(req.host, req.srvs[0].Target) || req.srvs[0].Port != req.port {
			var srvs []string
			for _, srv := range req.srvs {
				srvs = append(srvs, fmt.Sprintf("%d %d %d %s", srv.Priority, srv.Weight, srv.Port, srv.Target))
			}
			msg := fmt.Sprintf("Unexpected SRV record(s) for %q: %s", name, strings.Join(srvs, ", "))
			// If only port is different (non-zero), don't raise an error, just a warning is
			// fine.
			if req.host[0] == "." && len(req.srvs) == 1 && req.srvs[0].Target == "." {
				addf(&r.Warnings, "%s", msg)
			} else {
				addf(&r.Errors, "%s", msg)
			}
		}
	}
	addf(&r.Instructions, "%s", instr.String())
	return r
}

// autoconf checks the hosts for client settings and autoconfig.
func (c *domainCheck) autoconf(ctx context.Context) (r AutoconfCheckResult) {
	if c.conf.ExternalMX {
		addf(&r.Instructions, "%s", externalMXNotApplicable)
		return r
	}

	if c.conf.ClientSettingsDomain != "" {
		addf(&r.Instructions, "Ensure a DNS CNAME record like the following exists:\n\n\t%s CNAME %s\n\nNote: the trailing dot is relevant, it makes the host name absolute instead of relative to the domain name.", c.conf.ClientSettingsDNSDomain.ASCII+".", mox.Conf.Static.HostnameDomain.ASCII+".")

		ips, ourIPs, notOurIPs, err := c.lookupIPs(ctx, c.conf.ClientSettingsDNSDomain.ASCII+".")
		if err != nil {
			addf(&r.Errors, "Looking up client settings DNS CNAME: %s", err)
		}
		r.ClientSettingsDomainIPs = ips
		if !c.isUnspecifiedNAT {
			if len(ourIPs) == 0 {
				addf(&r.Errors, "Client settings domain does not point to one of our IPs.")
			} else if len(notOurIPs) > 0 {
				addf(&r.Errors, "Client settings domain points to some IPs that are not ours: %v", notOurIPs)
			}
		}
	}

	addf(&r.Instructions, "Ensure a DNS CNAME record like the following exists:\n\n\tautoconfig.%s CNAME %s\n\nNote: the trailing dot is relevant, it makes the host name absolute instead of relative to the domain name.", c.domain.ASCII+".", mox.Conf.Static.HostnameDomain.ASCII+".")

	host := "autoconfig." + c.domain.ASCII + "."
	ips, ourIPs, notOurIPs, err := c.lookupIPs(ctx, host)
	if err != nil {
		addf(&r.Errors, "Looking up autoconfig host: %s", err)
		return r
	}

	r.IPs = ips
	if !c.isUnspecifiedNAT {
		if len(ourIPs) == 0 {
			addf(&r.Errors, "Autoconfig does not point to one of our IPs.")
		} else if len(notOurIPs) > 0 {
			addf(&r.Errors, "Autoconfig points to some IPs that are not ours: %v", notOurIPs)
		}
	}

	c.checkTLS(ctx, &r.Errors, "autoconfig."+c.domain.ASCII, ips, "443")
	return r
}

// autodiscover checks the SRV records for autodiscover.
func (c *domainCheck) autodiscover(ctx context.Context) (r AutodiscoverCheckResult) {
	if c.conf.ExternalMX {
		addf(&r.Instructions, "%s", externalMXNotApplicable)
		return r
	}

	addf(&r.Instructions, "Ensure DNS records like the following exist:\n\n\t_autodiscover._tcp.%s SRV 0 1 443 %s\n\tautoconfig.%s CNAME %s\n\nNote: the trailing dots are relevant, it makes the host names absolute instead of relative to the domain name.", c.domain.ASCII+".", mox.Conf.Static.HostnameDomain.ASCII+".", c.domain.ASCII+".", mox.Conf.Static.HostnameDomain.ASCII+".")

	_, srvs, _, err := c.resolver.LookupSRV(ctx, "autodiscover", "tcp", c.domain.ASCII+".")
	if err != nil {
		addf(&r.Errors, "Looking up SRV record %q: %s", "autodiscover", err)
		return r
	}
	match := false
	for _, srv := range srvs {
		ips, ourIPs, notOurIPs, err := c.lookupIPs(ctx, srv.Target)
		if err != nil {
			addf(&r.Errors, "Looking up target %q from SRV record: %s", srv.Target, err)
			continue
		}
		if srv.Port != 443 {
			continue
		}
		match = true
		r.Records = append(r.Records, AutodiscoverSRV{*srv, ips})
		if !c.isUnspecifiedNAT {
			if len(ourIPs) == 0 {
				addf(&r.Errors, "SRV target %q does not point to our IPs.", srv.Target)
			} else if len(notOurIPs) > 0 {
				addf(&r.Errors, "SRV target %q points to some IPs that are not ours: %v", srv.Target, notOurIPs)
			}
		}

		c.checkTLS(ctx, &r.Errors, strings.TrimSuffix(srv.Target, "."), ips, "443")
	}
	if !match {
		addf(&r.Errors, "No SRV record for port 443 for https.")
	}
	return r
}
