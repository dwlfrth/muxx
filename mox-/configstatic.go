package mox

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/mjl-/autocert"

	"github.com/dwlfrth/muxx/autotls"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxvar"
	"github.com/dwlfrth/muxx/smtp"
)

// staticPreparer checks a static config and sets its derived fields.
type staticPreparer struct {
	log        mlog.Log
	configFile string
	c          *config.Static
	errorf     errorf

	// Only check, don't make substantial changes, like creating an ACME registration.
	checkOnly         bool
	doLoadTLSKeyCerts bool
}

// PrepareStaticConfig parses the static config file and prepares data structures
// for starting mox. If checkOnly is set no substantial changes are made, like
// creating an ACME registration.
func PrepareStaticConfig(log mlog.Log, configFile string, conf *Config, checkOnly, doLoadTLSKeyCerts bool) (errs []error) {
	c := &conf.Static
	p := staticPreparer{
		log:        log,
		configFile: configFile,
		c:          c,
		errorf: func(format string, args ...any) {
			errs = append(errs, fmt.Errorf(format, args...))
		},
		checkOnly:         checkOnly,
		doLoadTLSKeyCerts: doLoadTLSKeyCerts,
	}

	conf.Log = p.logLevels()
	p.user()

	hostname, err := dns.ParseDomain(c.Hostname)
	if err != nil {
		p.errorf("parsing hostname: %s", err)
	} else if hostname.Name() != c.Hostname {
		p.errorf("hostname must be in unicode form %q instead of %q", hostname.Name(), c.Hostname)
	}
	c.HostnameDomain = hostname

	if c.HostTLSRPT.Account != "" {
		tlsrptLocalpart, err := smtp.ParseLocalpart(c.HostTLSRPT.Localpart)
		if err != nil {
			p.errorf("invalid localpart %q for host tlsrpt: %v", c.HostTLSRPT.Localpart, err)
		} else if tlsrptLocalpart.IsInternational() {
			// Does not appear documented in ../rfc/8460, but similar to DMARC it makes sense
			// to keep this ascii-only addresses.
			p.errorf("host TLSRPT localpart %q is an internationalized address, only conventional ascii-only address allowed for interoperability", tlsrptLocalpart)
		}
		c.HostTLSRPT.ParsedLocalpart = tlsrptLocalpart
	}

	if c.Rspamd != nil {
		p.rspamd(*c.Rspamd)
	}

	// Listeners need the ACME providers.
	for name, acme := range c.ACME {
		c.ACME[name] = p.acme(name, acme)
	}
	for name, l := range c.Listeners {
		c.Listeners[name] = p.listener(name, l)
	}
	c.SpecifiedSMTPListenIPs = p.specifiedSMTPListenIPs()
	p.mailboxes()
	for name, t := range c.Transports {
		p.transport(t, p.errorf.sub("transport %s", name))
	}
	p.loadCAs()

	return errs
}

func (p *staticPreparer) logLevels() map[string]slog.Level {
	levels := map[string]slog.Level{}
	if logLevel, ok := mlog.Levels[p.c.LogLevel]; ok {
		levels[""] = logLevel
	} else {
		p.errorf("invalid log level %q", p.c.LogLevel)
	}
	for pkg, s := range p.c.PackageLogLevels {
		if logLevel, ok := mlog.Levels[s]; ok {
			levels[pkg] = logLevel
		} else {
			p.errorf("invalid package log level %q", s)
		}
	}
	return levels
}

// user looks up the user to run as.
func (p *staticPreparer) user() {
	c := p.c
	if c.User == "" {
		c.User = moxvar.ProductName()
	}
	u, err := user.Lookup(c.User)
	if err != nil {
		uid, err := strconv.ParseUint(c.User, 10, 32)
		if err != nil {
			p.errorf("parsing unknown user %s as uid: %v (hint: add user %s with \"useradd -d $PWD %s\" or specify a different username on the quickstart command-line)", c.User, err, moxvar.ProductName(), moxvar.ProductName())
		} else {
			// We assume the same gid as uid.
			c.UID = uint32(uid)
			c.GID = uint32(uid)
		}
	} else {
		if uid, err := strconv.ParseUint(u.Uid, 10, 32); err != nil {
			p.errorf("parsing uid %s: %v", u.Uid, err)
		} else {
			c.UID = uint32(uid)
		}
		if gid, err := strconv.ParseUint(u.Gid, 10, 32); err != nil {
			p.errorf("parsing gid %s: %v", u.Gid, err)
		} else {
			c.GID = uint32(gid)
		}
	}
}

func (p *staticPreparer) rspamd(r config.Rspamd) {
	errorf := p.errorf.sub("rspamd")

	// Credentials or a query string in a URL could end up in logs and errors, so
	// the password has its own field.
	checkURL := func(name, s string) {
		if u, err := parseURL(s); err != nil {
			errorf("parsing %s: %v", name, err)
		} else if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
			errorf("%s must be http or https with a host", name)
		} else if u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(s, "#") {
			// Also an empty fragment: the path for a request is appended to the URL, and
			// would end up in the fragment.
			errorf("%s must not have credentials, query string or fragment, the password has its own field", name)
		}
	}
	checkURL("controller url", r.ControllerURL)
	if r.CheckURL != "" {
		checkURL("check url", r.CheckURL)
	}
	if r.ChecksWithPassword() {
		// The admin web interface shows this too.
		p.log.Warn("rspamd: checks are sent to the controller with a password, so rspamd treats them as manual tests and skips modules such as greylisting, rate limits, neural network and reputation for them; set CheckURL to rspamd's normal worker, e.g. http://localhost:11333")
	}
	// Not quoted in errors, they are secret. Control characters can't be sent in a
	// header.
	for _, p := range []struct{ name, pw string }{{"password", r.Password}, {"enable password", r.EnablePassword}} {
		if strings.ContainsFunc(p.pw, unicode.IsControl) {
			errorf("%s must not contain control characters", p.name)
		}
		// HTTP removes spaces at the start and end of a header value, so rspamd would get
		// another password.
		if strings.HasPrefix(p.pw, " ") || strings.HasSuffix(p.pw, " ") {
			errorf("%s must not start or end with a space", p.name)
		}
	}
	if r.Timeout < 0 {
		errorf("timeout must not be negative")
	}
}

// acmeHostPrivateKey returns the configured private key for a host name, for use
// with an ACME provider, or nil. Used to return the same private key as
// pre-generated for use with DANE, with its public key in DNS. We only use this key
// for listeners that have this ACME provider configured, and for which the effective
// listener host name (either specific to the listener, or the global name) is
// requested. Other host names can get a fresh private key, they don't appear in DANE
// records.
//
// A listener with explicitly matching host name is preferred (the default quickstart
// config does not set it), then the public listener, then the others.
func acmeHostPrivateKey(c *config.Static, acmeName, host string, keyType autocert.KeyType) crypto.Signer {
	keys := func(l config.Listener) []crypto.Signer {
		if l.TLS == nil || l.TLS.ACME != acmeName {
			return nil
		}
		switch keyType {
		case autocert.KeyRSA2048:
			return l.TLS.HostPrivateRSA2048Keys
		case autocert.KeyECDSAP256:
			return l.TLS.HostPrivateECDSAP256Keys
		}
		return nil
	}

	for _, l := range c.Listeners {
		if ks := keys(l); len(ks) > 0 && l.HostnameDomain.ASCII == host {
			return ks[0]
		}
	}
	if host != c.HostnameDomain.ASCII {
		return nil
	}
	if ks := keys(c.Listeners["public"]); len(ks) > 0 {
		return ks[0]
	}
	for _, l := range c.Listeners {
		if ks := keys(l); len(ks) > 0 {
			return ks[0]
		}
	}
	return nil
}

func (p *staticPreparer) acme(name string, acme config.ACME) config.ACME {
	errorf := p.errorf.sub("acme provider %s", name)

	// For autocert.Manager.GetPrivateKey.
	getPrivateKey := func(host string, keyType autocert.KeyType) (crypto.Signer, error) {
		log := p.log.With(slog.String("acmename", name), slog.String("host", host), slog.Any("keytype", keyType))
		if key := acmeHostPrivateKey(p.c, name, host, keyType); key != nil {
			log.Debug("found existing private key for certificate for host")
			return key, nil
		}
		log.Debug("generating new private key for certificate for host")
		switch keyType {
		case autocert.KeyRSA2048:
			return rsa.GenerateKey(cryptorand.Reader, 2048)
		case autocert.KeyECDSAP256:
			return ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
		default:
			return nil, fmt.Errorf("unrecognized requested key type %v", keyType)
		}
	}

	var eabKeyID string
	var eabKey []byte
	if acme.ExternalAccountBinding != nil {
		eabKeyID = acme.ExternalAccountBinding.KeyID
		p := configDirPath(p.configFile, acme.ExternalAccountBinding.KeyFile)
		buf, err := os.ReadFile(p)
		if err != nil {
			errorf("reading external account binding key: %s", err)
		} else {
			dec := make([]byte, base64.RawURLEncoding.DecodedLen(len(buf)))
			n, err := base64.RawURLEncoding.Decode(dec, buf)
			if err != nil {
				errorf("parsing external account binding key as base64: %s", err)
			} else {
				eabKey = dec[:n]
			}
		}
	}

	if p.checkOnly {
		return acme
	}

	acmeDir := dataDirPath(p.configFile, p.c.DataDir, "acme")
	// As root, we don't write in the data directory: the user the server runs as can
	// write there too, and could have made a symlink to any path. And that user cannot
	// read what root creates. The unprivileged server process creates it.
	save := os.Getuid() != 0
	if save {
		os.MkdirAll(acmeDir, 0770) // If this fails, Load does too.
	}
	manager, err := autotls.Load(p.log, name, acmeDir, acme.ContactEmail, acme.DirectoryURL, acme.RenewBefore, eabKeyID, eabKey, getPrivateKey, save, Shutdown.Done())
	if err != nil {
		errorf("loading ACME identity: %s", err)
	}
	acme.Manager = manager

	// Help configurations from older quickstarts.
	if acme.IssuerDomainName == "" && acme.DirectoryURL == "https://acme-v02.api.letsencrypt.org/directory" {
		acme.IssuerDomainName = "letsencrypt.org"
	}

	return acme
}

func (p *staticPreparer) listener(name string, l config.Listener) config.Listener {
	errorf := p.errorf.sub("listener %s", name)

	if l.Hostname != "" {
		d, err := dns.ParseDomain(l.Hostname)
		if err != nil {
			errorf("parsing hostname %q: %s", l.Hostname, err)
		}
		l.HostnameDomain = d
	}
	if l.TLS != nil {
		p.listenerTLS(name, l, errorf)
	} else {
		var needsTLS []string
		needtls := func(s string, v bool) {
			if v {
				needsTLS = append(needsTLS, s)
			}
		}
		needtls("IMAPS", l.IMAPS.Enabled)
		needtls("SMTP", l.SMTP.Enabled && !l.SMTP.NoSTARTTLS)
		needtls("Submissions", l.Submissions.Enabled)
		needtls("Submission", l.Submission.Enabled && !l.Submission.NoRequireSTARTTLS)
		needtls("AccountHTTPS", l.AccountHTTPS.Enabled)
		needtls("AdminHTTPS", l.AdminHTTPS.Enabled)
		needtls("WebmailHTTPS", l.WebmailHTTPS.Enabled)
		needtls("WebAPIHTTPS", l.WebAPIHTTPS.Enabled)
		needtls("AutoconfigHTTPS", l.AutoconfigHTTPS.Enabled && !l.AutoconfigHTTPS.NonTLS)
		needtls("MTASTSHTTPS", l.MTASTSHTTPS.Enabled && !l.MTASTSHTTPS.NonTLS)
		needtls("WebserverHTTPS", l.WebserverHTTPS.Enabled)
		if len(needsTLS) > 0 {
			errorf("no tls config specified, but requires tls for %s", strings.Join(needsTLS, ", "))
		}
	}
	if l.AutoconfigHTTPS.Enabled && l.MTASTSHTTPS.Enabled && l.AutoconfigHTTPS.Port == l.MTASTSHTTPS.Port && l.AutoconfigHTTPS.NonTLS != l.MTASTSHTTPS.NonTLS {
		errorf("autoconfig and mta-sts enabled on same port but with both http and https")
	}
	if l.SMTP.Enabled {
		for _, ipstr := range l.IPs {
			if net.ParseIP(ipstr) == nil {
				errorf("invalid IP %q", ipstr)
			}
		}
	}
	for _, s := range l.SMTP.DNSBLs {
		d, err := dns.ParseDomain(s)
		if err != nil {
			errorf("parsing DNSBL zone %q: %s", s, err)
			continue
		}
		l.SMTP.DNSBLZones = append(l.SMTP.DNSBLZones, d)
	}
	if l.IPsNATed && len(l.NATIPs) > 0 {
		errorf("both IPsNATed and NATIPs configured (remove deprecated IPsNATed)")
	}
	for _, ipstr := range l.NATIPs {
		ip := net.ParseIP(ipstr)
		if ip == nil {
			errorf("invalid ip %q", ipstr)
		} else if ip.IsUnspecified() || ip.IsLoopback() {
			errorf("NAT ip that is the unspecified or loopback address %s", ipstr)
		}
	}
	cleanPath := func(kind string, enabled bool, path string) string {
		if !enabled {
			return path
		}
		if path != "" && !strings.HasPrefix(path, "/") {
			errorf("%s with path %q that must start with a slash", kind, path)
		} else if path != "" && !strings.HasSuffix(path, "/") {
			p.log.Warn("http service path should end with a slash, using effective path with slash", slog.String("kind", kind), slog.String("path", path), slog.String("effectivepath", path+"/"))
			path += "/"
		}
		return path
	}
	l.AccountHTTP.Path = cleanPath("AccountHTTP", l.AccountHTTP.Enabled, l.AccountHTTP.Path)
	l.AccountHTTPS.Path = cleanPath("AccountHTTPS", l.AccountHTTPS.Enabled, l.AccountHTTPS.Path)
	l.AdminHTTP.Path = cleanPath("AdminHTTP", l.AdminHTTP.Enabled, l.AdminHTTP.Path)
	l.AdminHTTPS.Path = cleanPath("AdminHTTPS", l.AdminHTTPS.Enabled, l.AdminHTTPS.Path)
	l.WebmailHTTP.Path = cleanPath("WebmailHTTP", l.WebmailHTTP.Enabled, l.WebmailHTTP.Path)
	l.WebmailHTTPS.Path = cleanPath("WebmailHTTPS", l.WebmailHTTPS.Enabled, l.WebmailHTTPS.Path)
	l.WebAPIHTTP.Path = cleanPath("WebAPIHTTP", l.WebAPIHTTP.Enabled, l.WebAPIHTTP.Path)
	l.WebAPIHTTPS.Path = cleanPath("WebAPIHTTPS", l.WebAPIHTTPS.Enabled, l.WebAPIHTTPS.Path)
	return l
}

// listenerTLS sets the derived fields of l.TLS.
func (p *staticPreparer) listenerTLS(name string, l config.Listener, errorf errorf) {
	if l.TLS.ACME != "" && len(l.TLS.KeyCerts) != 0 {
		errorf("cannot have ACME and static key/certificates")
	} else if l.TLS.ACME != "" {
		acme, ok := p.c.ACME[l.TLS.ACME]
		if !ok {
			errorf("unknown ACME provider %q", l.TLS.ACME)
		}

		// If only checking or with missing ACME definition, we don't have an acme manager,
		// so set an empty tls config to continue.
		var tlsconfig, tlsconfigFallback *tls.Config
		if p.checkOnly || acme.Manager == nil {
			tlsconfig = &tls.Config{}
			tlsconfigFallback = &tls.Config{}
		} else {
			hostname := p.c.HostnameDomain
			if l.Hostname != "" {
				hostname = l.HostnameDomain
			}
			// If SNI is absent, we will use the listener hostname, but reject connections with
			// an SNI hostname that is not allowlisted.
			// Incoming SMTP deliveries use tlsconfigFallback for interoperability. TLS
			// connections for unknown SNI hostnames fall back to a certificate for the
			// listener hostname instead of causing the TLS connection to fail.
			tlsconfig = acme.Manager.TLSConfig(hostname, true, false)
			tlsconfigFallback = acme.Manager.TLSConfig(hostname, true, true)
			l.TLS.ACMEConfig = acme.Manager.ACMETLSConfig
		}
		l.TLS.Config = tlsconfig
		l.TLS.ConfigFallback = tlsconfigFallback
	} else if len(l.TLS.KeyCerts) != 0 {
		if p.doLoadTLSKeyCerts {
			if err := loadTLSKeyCerts(p.configFile, "listener "+name, l.TLS); err != nil {
				errorf("%w", err)
			}
		}
	} else {
		errorf("cannot have TLS config without ACME and without static keys/certificates")
	}
	p.hostPrivateKeys(name, l.TLS, errorf)
	if l.TLS.ACME != "" && (len(l.TLS.HostPrivateRSA2048Keys) == 0) != (len(l.TLS.HostPrivateECDSAP256Keys) == 0) {
		p.log.Warn("uncommon configuration with either only an RSA 2048 or ECDSA P256 host private key for DANE/ACME certificates; this ACME implementation can retrieve certificates for both type of keys, it is recommended to set either both or none; continuing")
	}

	// TLS 1.2 was introduced in 2008. TLS <1.2 was deprecated by ../rfc/8996:31 and ../rfc/8997:66 in 2021.
	var minVersion uint16 = tls.VersionTLS12
	if l.TLS.MinVersion != "" {
		versions := map[string]uint16{
			"TLSv1.0": tls.VersionTLS10,
			"TLSv1.1": tls.VersionTLS11,
			"TLSv1.2": tls.VersionTLS12,
			"TLSv1.3": tls.VersionTLS13,
		}
		v, ok := versions[l.TLS.MinVersion]
		if !ok {
			errorf("unknown TLS minimum version %q", l.TLS.MinVersion)
		}
		minVersion = v
	}
	if l.TLS.Config != nil {
		l.TLS.Config.MinVersion = minVersion
	}
	if l.TLS.ConfigFallback != nil {
		l.TLS.ConfigFallback.MinVersion = minVersion
	}
	if l.TLS.ACMEConfig != nil {
		l.TLS.ACMEConfig.MinVersion = minVersion
	}
}

// hostPrivateKeys loads the private keys of the listener host name, for DANE and ACME.
func (p *staticPreparer) hostPrivateKeys(name string, t *config.TLS, errorf errorf) {
	for _, privKeyFile := range t.HostPrivateKeyFiles {
		keyPath := configDirPath(p.configFile, privKeyFile)
		privKey, err := loadPrivateKeyFile(keyPath)
		if err != nil {
			errorf("parsing host private key for DANE and ACME certificates: %v", err)
			continue
		}
		switch k := privKey.(type) {
		case *rsa.PrivateKey:
			if k.N.BitLen() != 2048 {
				p.log.Error("need rsa key with 2048 bits, for host private key for DANE/ACME certificates, ignoring",
					slog.String("listener", name),
					slog.String("file", keyPath),
					slog.Int("bits", k.N.BitLen()))
				continue
			}
			t.HostPrivateRSA2048Keys = append(t.HostPrivateRSA2048Keys, k)
		case *ecdsa.PrivateKey:
			if k.Curve != elliptic.P256() {
				p.log.Error("unrecognized ecdsa curve for host private key for DANE/ACME certificates, ignoring", slog.String("listener", name), slog.String("file", keyPath))
				continue
			}
			t.HostPrivateECDSAP256Keys = append(t.HostPrivateECDSAP256Keys, k)
		default:
			p.log.Error("unrecognized key type for host private key for DANE/ACME certificates, ignoring",
				slog.String("listener", name),
				slog.String("file", keyPath),
				slog.String("keytype", fmt.Sprintf("%T", privKey)))
			continue
		}
	}
}

// specifiedSMTPListenIPs returns the IPs of the listeners with SMTP enabled, if they
// are at most one IPv4 and one IPv6 address, none unspecified.
func (p *staticPreparer) specifiedSMTPListenIPs() (ips []net.IP) {
	for _, l := range p.c.Listeners {
		if !l.SMTP.Enabled {
			continue
		}
		if len(l.IPs) == 0 {
			return nil
		}
		for _, ipstr := range l.IPs {
			ip := net.ParseIP(ipstr)
			if ip == nil {
				continue // Reported for the listener.
			}
			if ip.IsUnspecified() || slices.ContainsFunc(ips, func(o net.IP) bool { return (o.To4() == nil) == (ip.To4() == nil) }) {
				return nil
			}
			ips = append(ips, ip)
		}
	}
	return ips
}

// mailboxes checks the mailboxes made for new accounts.
func (p *staticPreparer) mailboxes() {
	c := p.c
	var zerouse config.SpecialUseMailboxes
	if len(c.DefaultMailboxes) > 0 && (c.InitialMailboxes.SpecialUse != zerouse || len(c.InitialMailboxes.Regular) > 0) {
		p.errorf("cannot have both DefaultMailboxes and InitialMailboxes")
	}

	check := func(name, what string) {
		checkMailboxNorm(name, what, p.errorf)
		if ParentMailboxName(name) != "" {
			p.errorf("%s %q cannot be a child mailbox", what, name) // We don't create parent mailboxes.
		}
	}
	checkInitial := func(name, what string) {
		check(name, what)
		if strings.EqualFold(name, "inbox") {
			p.errorf("%s cannot be set to Inbox (Inbox is always created)", what)
		}
	}
	// DefaultMailboxes is deprecated.
	for _, name := range c.DefaultMailboxes {
		check(name, "default mailbox")
	}
	su := c.InitialMailboxes.SpecialUse
	for _, name := range []string{su.Archive, su.Draft, su.Junk, su.Sent, su.Trash} {
		if name != "" {
			checkInitial(name, "special-use initial mailbox")
		}
	}
	for _, name := range c.InitialMailboxes.Regular {
		checkInitial(name, "regular initial mailbox")
	}
}

func (p *staticPreparer) transport(t config.Transport, errorf errorf) {
	n := 0
	if t.Submissions != nil {
		n++
		transportSMTP(true, t.Submissions, errorf)
	}
	if t.Submission != nil {
		n++
		transportSMTP(false, t.Submission, errorf)
	}
	if t.SMTP != nil {
		n++
		transportSMTP(false, t.SMTP, errorf)
	}
	if t.Socks != nil {
		n++
		transportSocks(t.Socks, errorf)
	}
	if t.Direct != nil {
		n++
		transportDirect(t.Direct, errorf)
	}
	if t.Fail != nil {
		n++
		transportFail(t.Fail, errorf)
	}
	if n > 1 {
		errorf("cannot have multiple methods in a transport")
	}
}

func transportSMTP(isTLS bool, t *config.TransportSMTP, errorf errorf) {
	var err error
	t.DNSHost, err = dns.ParseDomain(t.Host)
	if err != nil {
		errorf("bad host %s: %v", t.Host, err)
	}

	if isTLS && t.STARTTLSInsecureSkipVerify {
		errorf("cannot have STARTTLSInsecureSkipVerify with immediate TLS")
	}
	if isTLS && t.NoSTARTTLS {
		errorf("cannot have NoSTARTTLS with immediate TLS")
	}

	if t.Auth == nil {
		return
	}
	seen := map[string]bool{}
	for _, m := range t.Auth.Mechanisms {
		if seen[m] {
			errorf("duplicate authentication mechanism %s", m)
		}
		seen[m] = true
		switch m {
		case "SCRAM-SHA-256-PLUS":
		case "SCRAM-SHA-256":
		case "SCRAM-SHA-1-PLUS":
		case "SCRAM-SHA-1":
		case "CRAM-MD5":
		case "PLAIN":
		case "LOGIN":
		default:
			errorf("unknown authentication mechanism %s", m)
		}
	}

	t.Auth.EffectiveMechanisms = t.Auth.Mechanisms
	if len(t.Auth.EffectiveMechanisms) == 0 {
		t.Auth.EffectiveMechanisms = []string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1", "CRAM-MD5"}
	}
}

func transportSocks(t *config.TransportSocks, errorf errorf) {
	_, _, err := net.SplitHostPort(t.Address)
	if err != nil {
		errorf("bad address %s: %v", t.Address, err)
	}
	for _, ipstr := range t.RemoteIPs {
		ip := net.ParseIP(ipstr)
		if ip == nil {
			errorf("bad ip %s", ipstr)
		} else {
			t.IPs = append(t.IPs, ip)
		}
	}
	t.Hostname, err = dns.ParseDomain(t.RemoteHostname)
	if err != nil {
		errorf("bad hostname %s: %v", t.RemoteHostname, err)
	}
}

func transportDirect(t *config.TransportDirect, errorf errorf) {
	if t.DisableIPv4 && t.DisableIPv6 {
		errorf("both IPv4 and IPv6 are disabled, enable at least one")
	}
	t.IPFamily = "ip"
	if t.DisableIPv4 {
		t.IPFamily = "ip6"
	}
	if t.DisableIPv6 {
		t.IPFamily = "ip4"
	}
}

func transportFail(t *config.TransportFail, errorf errorf) {
	if t.SMTPCode == 0 {
		t.Code = smtp.C554TransactionFailed
	} else if t.SMTPCode/100 != 4 && t.SMTPCode/100 != 5 {
		errorf("smtp code %d must be 4xx or 5xx", t.SMTPCode)
	} else {
		t.Code = t.SMTPCode
	}

	checkSMTPText(t.SMTPMessage, "message", errorf)
	t.Message = t.SMTPMessage
	if t.Message == "" {
		t.Message = "transport fail: explicit immediate delivery failure per configuration"
	}
}

// loadCAs loads the CA certificate pool.
func (p *staticPreparer) loadCAs() {
	c := p.c
	if c.TLS.CA == nil {
		return
	}
	if c.TLS.CA.AdditionalToSystem {
		var err error
		c.TLS.CertPool, err = x509.SystemCertPool()
		if err != nil {
			p.errorf("fetching system CA cert pool: %v", err)
		}
	} else {
		c.TLS.CertPool = x509.NewCertPool()
	}
	for _, certfile := range c.TLS.CA.CertFiles {
		path := configDirPath(p.configFile, certfile)
		pemBuf, err := os.ReadFile(path)
		if err != nil {
			p.errorf("reading TLS CA cert file: %v", err)
			continue
		} else if !c.TLS.CertPool.AppendCertsFromPEM(pemBuf) {
			// todo: can we check more fully if we're getting some useful data back?
			p.errorf("no CA certs added from %q", path)
		}
	}
}

func loadPrivateKeyFile(keyPath string) (crypto.Signer, error) {
	keyBuf, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading host private key: %v", err)
	}
	b, _ := pem.Decode(keyBuf)
	if b == nil {
		return nil, fmt.Errorf("no pem block in private key file")
	}
	var privKey any
	switch b.Type {
	case "PRIVATE KEY":
		privKey, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		privKey, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		privKey, err = x509.ParseECPrivateKey(b.Bytes)
	default:
		err = fmt.Errorf("unknown pem type %q", b.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %v", err)
	}
	if k, ok := privKey.(crypto.Signer); ok {
		return k, nil
	}
	return nil, fmt.Errorf("parsed private key not a crypto.Signer, but %T", privKey)
}

func loadTLSKeyCerts(configFile, kind string, ctls *config.TLS) error {
	certs := []tls.Certificate{}
	for _, kp := range ctls.KeyCerts {
		certPath := configDirPath(configFile, kp.CertFile)
		keyPath := configDirPath(configFile, kp.KeyFile)
		cert, err := loadX509KeyPairPrivileged(certPath, keyPath)
		if err != nil {
			return fmt.Errorf("tls config for %q: parsing x509 key pair: %v", kind, err)
		}
		certs = append(certs, cert)
	}
	ctls.Config = &tls.Config{
		Certificates: certs,
	}
	ctls.ConfigFallback = ctls.Config
	return nil
}

// load x509 key/cert files from file descriptor possibly passed in by privileged
// process.
func loadX509KeyPairPrivileged(certPath, keyPath string) (tls.Certificate, error) {
	certBuf, err := readFilePrivileged(certPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("reading tls certificate: %v", err)
	}
	keyBuf, err := readFilePrivileged(keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("reading tls key: %v", err)
	}
	return tls.X509KeyPair(certBuf, keyBuf)
}

// like os.ReadFile, but open privileged file possibly passed in by root process.
func readFilePrivileged(path string) ([]byte, error) {
	f, err := OpenPrivileged(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
