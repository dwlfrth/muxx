// Package webadmin is a web app for the mox administrator for viewing and changing
// the configuration, like creating/removing accounts, viewing DMARC and TLS
// reports, check DNS records for a domain, change the webserver configuration,
// etc.
package webadmin

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	_ "embed"

	"golang.org/x/text/unicode/norm"

	"github.com/mjl-/bstore"
	"github.com/mjl-/sherpa"
	"github.com/mjl-/sherpadoc"
	"github.com/mjl-/sherpaprom"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dmarcdb"
	"github.com/dwlfrth/muxx/dmarcrpt"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/dnsbl"
	"github.com/dwlfrth/muxx/mlog"
	mox "github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/moxvar"
	"github.com/dwlfrth/muxx/mtasts"
	"github.com/dwlfrth/muxx/mtastsdb"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/rspamd"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/tlsrpt"
	"github.com/dwlfrth/muxx/tlsrptdb"
	"github.com/dwlfrth/muxx/webauth"
)

var pkglog = mlog.New("webadmin", nil)

//go:embed api.json
var adminapiJSON []byte

//go:embed admin.html
var adminHTML []byte

//go:embed admin.js
var adminJS []byte

var webadminFile = &mox.WebappFile{
	HTML:       adminHTML,
	JS:         adminJS,
	HTMLPath:   filepath.FromSlash("webadmin/admin.html"),
	JSPath:     filepath.FromSlash("webadmin/admin.js"),
	CustomStem: "webadmin",
}

var adminDoc = mustParseAPI("admin", adminapiJSON)

func mustParseAPI(api string, buf []byte) (doc sherpadoc.Section) {
	err := json.Unmarshal(buf, &doc)
	if err != nil {
		pkglog.Fatalx("parsing webadmin api docs", err, slog.String("api", api))
	}
	return doc
}

var sherpaHandlerOpts *sherpa.HandlerOpts

func makeSherpaHandler(cookiePath string, isForwarded bool) (http.Handler, error) {
	return sherpa.NewHandler("/api/", moxvar.Version, Admin{cookiePath, isForwarded}, &adminDoc, sherpaHandlerOpts)
}

func init() {
	collector, err := sherpaprom.NewCollector("moxadmin", nil)
	if err != nil {
		pkglog.Fatalx("creating sherpa prometheus collector", err)
	}

	sherpaHandlerOpts = &sherpa.HandlerOpts{Collector: collector, AdjustFunctionNames: "none", NoCORS: true}
	// Just to validate.
	_, err = makeSherpaHandler("", false)
	if err != nil {
		pkglog.Fatalx("sherpa handler", err)
	}

	mox.NewWebadminHandler = func(basePath string, isForwarded bool) http.Handler {
		return http.HandlerFunc(Handler(basePath, isForwarded))
	}
}

// Handler returns a handler for the webadmin endpoints, customized for the
// cookiePath.
func Handler(cookiePath string, isForwarded bool) func(w http.ResponseWriter, r *http.Request) {
	sh, err := makeSherpaHandler(cookiePath, isForwarded)
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil {
			http.Error(w, "500 - internal server error - cannot handle requests", http.StatusInternalServerError)
			return
		}
		if webauth.OIDCHandle(webauth.Admin, "webadmin", cookiePath, isForwarded, w, r) {
			return
		}
		handle(sh, isForwarded, w, r)
	}
}

// Admin exports web API functions for the admin web interface. All its methods are
// exported under api/. Except for those to log in, function calls require the session
// cookie and CSRF token of a login by an admin.
type Admin struct {
	cookiePath  string // From listener, for setting authentication cookies.
	isForwarded bool   // From listener, whether we look at X-Forwarded-* headers.
}

type ctxKey string

var requestInfoCtxKey ctxKey = "requestInfo"

type requestInfo struct {
	SessionToken store.SessionToken
	Response     http.ResponseWriter
	Request      *http.Request // For Proto and TLS connection state during message submit.
}

func handle(apiHandler http.Handler, isForwarded bool, w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), mlog.CidKey, mox.Cid())
	log := pkglog.WithContext(ctx).With(slog.String("adminauth", ""))

	// HTML/JS can be retrieved without authentication.
	if r.URL.Path == "/" {
		switch r.Method {
		case "GET", "HEAD":
			webadminFile.Serve(ctx, log, w, r)
		default:
			http.Error(w, "405 - method not allowed - use get", http.StatusMethodNotAllowed)
		}
		return
	} else if r.URL.Path == "/licenses.txt" {
		switch r.Method {
		case "GET", "HEAD":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			mox.LicensesWrite(w)
		default:
			http.Error(w, "405 - method not allowed - use get", http.StatusMethodNotAllowed)
		}
		return
	}

	isAPI := strings.HasPrefix(r.URL.Path, "/api/")
	// Only allow POST for calls, they will not work cross-domain without CORS.
	if isAPI && r.URL.Path != "/api/" && r.Method != "POST" {
		http.Error(w, "405 - method not allowed - use post", http.StatusMethodNotAllowed)
		return
	}

	// All other URLs, except the login endpoint require some authentication.
	var sessionToken store.SessionToken
	if !webauth.PreLogin(log, w, r) {
		var ok bool
		_, sessionToken, _, ok = webauth.Check(ctx, log, webauth.Admin, "webadmin", isForwarded, w, r, isAPI, isAPI, false)
		if !ok {
			// Response has been written already.
			return
		}
	}

	if isAPI {
		reqInfo := requestInfo{sessionToken, w, r}
		ctx = context.WithValue(ctx, requestInfoCtxKey, reqInfo)
		apiHandler.ServeHTTP(w, r.WithContext(ctx))
		return
	}

	http.NotFound(w, r)
}

func xcheckf(ctx context.Context, err error, format string, args ...any) {
	webauth.Checkf(ctx, pkglog, err, format, args...)
}

func xcheckuserf(ctx context.Context, err error, format string, args ...any) {
	webauth.Checkuserf(ctx, pkglog, err, format, args...)
}

func xparseDomain(ctx context.Context, domain string) dns.Domain {
	d, err := dns.ParseDomain(domain)
	xcheckuserf(ctx, err, "parsing domain %q", domain)
	return d
}

func xdomainConfig(ctx context.Context, domain string) (dns.Domain, config.Domain) {
	d := xparseDomain(ctx, domain)
	conf, ok := mox.Conf.Domain(d)
	if !ok {
		xusererrorf(ctx, "no such domain")
	}
	return d, conf
}

// xopenAccount opens an account, that must be closed with the returned function.
func xopenAccount(ctx context.Context, name string) (*store.Account, func()) {
	log := pkglog.WithContext(ctx)
	acc, err := store.OpenAccount(log, name, false)
	if errors.Is(err, store.ErrAccountUnknown) {
		xcheckuserf(ctx, err, "opening account")
	}
	xcheckf(ctx, err, "opening account")
	return acc, func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}
}

func xusererrorf(ctx context.Context, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	pkglog.WithContext(ctx).Error(msg)
	panic(&sherpa.Error{Code: "user:error", Message: msg})
}

// LoginOIDCEnabled returns whether login through single sign-on is available,
// at oidc/login.
func (Admin) LoginOIDCEnabled(ctx context.Context) bool {
	return webauth.OIDCEnabled()
}

// LoginPrep returns a login token, and also sets it as cookie. Both must be
// present in the call to Login.
func (w Admin) LoginPrep(ctx context.Context) string {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	var data [8]byte
	cryptorand.Read(data[:])
	loginToken := base64.RawURLEncoding.EncodeToString(data[:])

	webauth.LoginPrep(ctx, log, "webadmin", w.cookiePath, w.isForwarded, reqInfo.Response, reqInfo.Request, loginToken)

	return loginToken
}

// Login returns a session token for the credentials, or fails with error code
// "user:badLogin". Call LoginPrep to get a loginToken. With an empty username,
// password is the admin password, unless NoAdminPassword is set. Otherwise
// username is the email address of an account with admin rights, and code its
// two-factor authentication code if enabled: without it, Login fails with error
// code "user:totpRequired".
func (w Admin) Login(ctx context.Context, loginToken, username, password, code string) store.CSRFToken {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	csrfToken, err := webauth.Login(ctx, log, webauth.Admin, "webadmin", w.cookiePath, w.isForwarded, reqInfo.Response, reqInfo.Request, loginToken, username, password, code)
	if _, ok := err.(*sherpa.Error); ok {
		panic(err)
	}
	xcheckf(ctx, err, "login")
	return csrfToken
}

// Logout invalidates the session token.
func (w Admin) Logout(ctx context.Context) {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	err := webauth.Logout(ctx, log, webauth.Admin, "webadmin", w.cookiePath, w.isForwarded, reqInfo.Response, reqInfo.Request, "", reqInfo.SessionToken)
	xcheckf(ctx, err, "logout")
}

// Version returns the version, goos and goarch.
func (w Admin) Version(ctx context.Context) (version, goos, goarch string) {
	return moxvar.Version, runtime.GOOS, runtime.GOARCH
}

// xsendingIPs returns the IPs from which we may be sending.
func xsendingIPs(ctx context.Context) []net.IP {
	ips, err := mox.IPs(ctx, false)
	xcheckf(ctx, err, "listing ips")
	return ips
}

// Domains returns all configured domain names.
func (Admin) Domains(ctx context.Context) []config.Domain {
	return mox.Conf.DomainConfigs()
}

// Domain returns the dns domain for a (potentially unicode as IDNA) domain name.
func (Admin) Domain(ctx context.Context, domain string) dns.Domain {
	d, _ := xdomainConfig(ctx, domain)
	return d
}

// ParseDomain parses a domain, possibly an IDNA domain.
func (Admin) ParseDomain(ctx context.Context, domain string) dns.Domain {
	d := xparseDomain(ctx, domain)
	return d
}

// DomainConfig returns the configuration for a domain.
func (Admin) DomainConfig(ctx context.Context, domain string) config.Domain {
	_, conf := xdomainConfig(ctx, domain)
	return conf
}

// DomainLocalparts returns the encoded localparts and accounts configured in domain.
func (Admin) DomainLocalparts(ctx context.Context, domain string) (localpartAccounts map[string]string, localpartAliases map[string]config.Alias) {
	d, _ := xdomainConfig(ctx, domain)
	return mox.Conf.DomainLocalparts(d)
}

// Accounts returns the names of all configured and all disabled accounts.
func (Admin) Accounts(ctx context.Context) (all, disabled []string) {
	all, disabled = mox.Conf.AccountsDisabled()
	slices.Sort(all)
	return
}

// Account returns the parsed configuration of an account.
func (Admin) Account(ctx context.Context, account string) (accountConfig config.Account, diskUsage int64) {
	acc, closeAccount := xopenAccount(ctx, account)
	defer closeAccount()

	var ac config.Account
	acc.WithRLock(func() {
		ac, _ = mox.Conf.Account(acc.Name)

		err := acc.DB.Read(ctx, func(tx *bstore.Tx) error {
			du := store.DiskUsage{ID: 1}
			err := tx.Get(&du)
			diskUsage = du.MessageSize
			return err
		})
		xcheckf(ctx, err, "get disk usage")
	})

	return ac, diskUsage
}

// ConfigFiles returns the paths and contents of the static and dynamic configuration files.
func (Admin) ConfigFiles(ctx context.Context) (staticPath, dynamicPath, static, dynamic string) {
	buf0, err := os.ReadFile(mox.ConfigStaticPath)
	xcheckf(ctx, err, "read static config file")
	buf1, err := os.ReadFile(mox.ConfigDynamicPath)
	xcheckf(ctx, err, "read dynamic config file")
	return mox.ConfigStaticPath, mox.ConfigDynamicPath, string(buf0), string(buf1)
}

// MTASTSPolicies returns all mtasts policies from the cache.
func (Admin) MTASTSPolicies(ctx context.Context) (records []mtastsdb.PolicyRecord) {
	records, err := mtastsdb.PolicyRecords(ctx)
	xcheckf(ctx, err, "fetching mtasts policies from database")
	return records
}

// reportsSizeMax is the size of the reports in a list, as JSON. The size stored per
// day is limited by reportday, but a list is for a month. Var for tests.
var reportsSizeMax = 20 * 1024 * 1024

// reportList collects the most recent reports, up to reportsSizeMax.
type reportList[T any] struct {
	Reports []T
	More    bool // Whether there were more.
	size    int
}

func (l *reportList[T]) add(r T) error {
	buf, err := json.Marshal(r)
	if err != nil {
		return err
	}
	l.size += len(buf)
	if l.size > reportsSizeMax && len(l.Reports) > 0 {
		l.More = true
		return bstore.StopForEach
	}
	l.Reports = append(l.Reports, r)
	return nil
}

// TLSReports returns TLS reports overlapping with period start/end, for the given
// policy domain (or all domains if empty). The reports are sorted first by period
// end (most recent first), then by policy domain. If more is set, only the most
// recent reports are returned.
func (Admin) TLSReports(ctx context.Context, start, end time.Time, policyDomain string) (reports []tlsrptdb.Record, more bool) {
	var polDom dns.Domain
	if policyDomain != "" {
		polDom = xparseDomain(ctx, policyDomain)
	}

	var l reportList[tlsrptdb.Record]
	err := tlsrptdb.RecordsPeriodDomain(ctx, start, end, polDom, l.add)
	xcheckf(ctx, err, "fetching tlsrpt report records from database")
	slices.SortStableFunc(l.Reports, func(a, b tlsrptdb.Record) int {
		return cmp.Or(b.Report.DateRange.End.Compare(a.Report.DateRange.End), strings.Compare(a.Domain, b.Domain))
	})
	return l.Reports, l.More
}

// TLSReportID returns a single TLS report.
func (Admin) TLSReportID(ctx context.Context, domain string, reportID int64) tlsrptdb.Record {
	record, err := tlsrptdb.RecordID(ctx, reportID)
	if err == nil && record.Domain != domain {
		err = bstore.ErrAbsent
	}
	if err == bstore.ErrAbsent {
		xcheckuserf(ctx, err, "fetching tls report from database")
	}
	xcheckf(ctx, err, "fetching tls report from database")
	return record
}

// TLSRPTSummary presents TLS reporting statistics for a single domain
// over a period.
type TLSRPTSummary struct {
	PolicyDomain     dns.Domain
	Success          int64
	Failure          int64
	ResultTypeCounts map[tlsrpt.ResultType]int64
}

// TLSRPTSummaries returns a summary of received TLS reports overlapping with
// period start/end for one or all domains (when domain is empty).
// The returned summaries are ordered by domain name.
func (Admin) TLSRPTSummaries(ctx context.Context, start, end time.Time, policyDomain string) (domainSummaries []TLSRPTSummary) {
	var polDom dns.Domain
	if policyDomain != "" {
		polDom = xparseDomain(ctx, policyDomain)
	}

	summaries := map[dns.Domain]TLSRPTSummary{}
	err := tlsrptdb.RecordsPeriodDomain(ctx, start, end, polDom, func(r tlsrptdb.Record) error {
		dom, err := dns.ParseDomain(r.Domain)
		if err != nil {
			return fmt.Errorf("parsing domain %q: %v", r.Domain, err)
		}

		sum := summaries[dom]
		sum.PolicyDomain = dom
		for _, result := range r.Report.Policies {
			sum.Success += result.Summary.TotalSuccessfulSessionCount
			sum.Failure += result.Summary.TotalFailureSessionCount
			for _, details := range result.FailureDetails {
				if sum.ResultTypeCounts == nil {
					sum.ResultTypeCounts = map[tlsrpt.ResultType]int64{}
				}
				sum.ResultTypeCounts[details.ResultType] += details.FailedSessionCount
			}
		}
		summaries[dom] = sum
		return nil
	})
	xcheckf(ctx, err, "fetching tlsrpt reports from database")
	return slices.SortedFunc(maps.Values(summaries), func(a, b TLSRPTSummary) int {
		return strings.Compare(a.PolicyDomain.Name(), b.PolicyDomain.Name())
	})
}

// DMARCReports returns DMARC reports overlapping with period start/end, for the
// given domain (or all domains if empty). The reports are sorted first by period
// end (most recent first), then by domain. If more is set, only the most recent
// reports are returned.
func (Admin) DMARCReports(ctx context.Context, start, end time.Time, domain string) (reports []dmarcdb.DomainFeedback, more bool) {
	var l reportList[dmarcdb.DomainFeedback]
	err := dmarcdb.RecordsPeriodDomain(ctx, start, end, domain, l.add)
	xcheckf(ctx, err, "fetching dmarc aggregate reports from database")
	slices.SortStableFunc(l.Reports, func(a, b dmarcdb.DomainFeedback) int {
		return cmp.Or(cmp.Compare(b.ReportMetadata.DateRange.End, a.ReportMetadata.DateRange.End), strings.Compare(a.Domain, b.Domain))
	})
	return l.Reports, l.More
}

// DMARCReportID returns a single DMARC report.
func (Admin) DMARCReportID(ctx context.Context, domain string, reportID int64) (report dmarcdb.DomainFeedback) {
	report, err := dmarcdb.RecordID(ctx, reportID)
	if err == nil && report.Domain != domain {
		err = bstore.ErrAbsent
	}
	if err == bstore.ErrAbsent {
		xcheckuserf(ctx, err, "fetching dmarc aggregate report from database")
	}
	xcheckf(ctx, err, "fetching dmarc aggregate report from database")
	return report
}

// DMARCSummary presents DMARC aggregate reporting statistics for a single domain
// over a period.
type DMARCSummary struct {
	Domain                string
	Total                 int
	DispositionNone       int
	DispositionQuarantine int
	DispositionReject     int
	DKIMFail              int
	SPFFail               int
	PolicyOverrides       map[dmarcrpt.PolicyOverride]int
}

// DMARCSummaries returns a summary of received DMARC reports overlapping with
// period start/end for one or all domains (when domain is empty).
// The returned summaries are ordered by domain name.
func (Admin) DMARCSummaries(ctx context.Context, start, end time.Time, domain string) (domainSummaries []DMARCSummary) {
	summaries := map[string]DMARCSummary{}
	err := dmarcdb.RecordsPeriodDomain(ctx, start, end, domain, func(r dmarcdb.DomainFeedback) error {
		sum := summaries[r.Domain]
		sum.Domain = r.Domain
		for _, record := range r.Records {
			n := record.Row.Count

			sum.Total += n

			switch record.Row.PolicyEvaluated.Disposition {
			case dmarcrpt.DispositionNone, dmarcrpt.DispositionPass:
				sum.DispositionNone += n
			case dmarcrpt.DispositionQuarantine:
				sum.DispositionQuarantine += n
			case dmarcrpt.DispositionReject:
				sum.DispositionReject += n
			}

			if record.Row.PolicyEvaluated.DKIM == dmarcrpt.DMARCFail {
				sum.DKIMFail += n
			}
			if record.Row.PolicyEvaluated.SPF == dmarcrpt.DMARCFail {
				sum.SPFFail += n
			}

			for _, reason := range record.Row.PolicyEvaluated.Reasons {
				if sum.PolicyOverrides == nil {
					sum.PolicyOverrides = map[dmarcrpt.PolicyOverride]int{}
				}
				sum.PolicyOverrides[reason.Type] += n
			}
		}
		summaries[r.Domain] = sum
		return nil
	})
	xcheckf(ctx, err, "fetching dmarc aggregate reports from database")
	return slices.SortedFunc(maps.Values(summaries), func(a, b DMARCSummary) int {
		return strings.Compare(a.Domain, b.Domain)
	})
}

// Reverse is the result of a reverse lookup.
type Reverse struct {
	Hostnames []string

	// In the future, we can add a iprev-validated host name, and possibly the IPs of the host names.
}

// LookupIP does a reverse lookup of ip.
func (Admin) LookupIP(ctx context.Context, ip string) Reverse {
	resolver := dns.StrictResolver{Pkg: "webadmin", Log: pkglog.WithContext(ctx).Logger}
	names, _, err := resolver.LookupAddr(ctx, ip)
	xcheckuserf(ctx, err, "looking up ip")
	return Reverse{names}
}

// DNSBLStatus returns the IPs from which outgoing connections may be made and
// their current status in DNSBLs that are configured. The IPs are typically the
// configured listen IPs, or otherwise IPs on the machines network interfaces, with
// internal/private IPs removed.
//
// The returned value maps IPs to per DNSBL statuses, where "pass" means not listed and
// anything else is an error string, e.g. "fail: ..." or "temperror: ...".
func (Admin) DNSBLStatus(ctx context.Context) (results map[string]map[string]string, using, monitoring []dns.Domain) {
	log := mlog.New("webadmin", nil).WithContext(ctx)
	resolver := dns.StrictResolver{Pkg: "check", Log: log.Logger}
	return dnsblsStatus(ctx, log, resolver)
}

func dnsblsStatus(ctx context.Context, log mlog.Log, resolver dns.Resolver) (results map[string]map[string]string, using, monitoring []dns.Domain) {
	// todo: check health before using dnsbl?
	using = mox.Conf.Static.Listeners["public"].SMTP.DNSBLZones
	zones := slices.Clone(using)
	conf := mox.Conf.DynamicConfig()
	for _, zone := range conf.MonitorDNSBLZones {
		if !slices.Contains(zones, zone) {
			zones = append(zones, zone)
			monitoring = append(monitoring, zone)
		}
	}

	r := map[string]map[string]string{}
	for _, ip := range xsendingIPs(ctx) {
		if ip.IsLoopback() || ip.IsPrivate() {
			continue
		}
		ipstr := ip.String()
		r[ipstr] = map[string]string{}
		for _, zone := range zones {
			status, expl, err := dnsbl.Lookup(ctx, log.Logger, resolver, zone, ip)
			result := string(status)
			if err != nil {
				result += ": " + err.Error()
			}
			if expl != "" {
				result += ": " + expl
			}
			r[ipstr][zone.LogString()] = result
		}
	}
	return r, using, monitoring
}

// MonitorDNSBLsSave saves the DNSBL zones to monitor for our IPs, one per line in
// text, in addition to those used for incoming messages.
func (Admin) MonitorDNSBLsSave(ctx context.Context, text string) {
	var zones []dns.Domain
	publicZones := mox.Conf.Static.Listeners["public"].SMTP.DNSBLZones
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		d, err := dns.ParseDomain(line)
		xcheckuserf(ctx, err, "parsing dnsbl zone %s", line)
		if slices.Contains(zones, d) {
			xusererrorf(ctx, "duplicate dnsbl zone %s", line)
		}
		if slices.Contains(publicZones, d) {
			xusererrorf(ctx, "dnsbl zone %s already present in public listener", line)
		}
		zones = append(zones, d)
	}

	err := admin.ConfigSave(ctx, func(conf *config.Dynamic) error {
		conf.MonitorDNSBLs = make([]string, len(zones))
		for i, z := range zones {
			conf.MonitorDNSBLs[i] = z.Name()
		}
		return nil
	})
	xcheckf(ctx, err, "saving monitoring dnsbl zones")
}

// DomainRecords returns lines describing DNS records that should exist for the
// configured domain.
func (Admin) DomainRecords(ctx context.Context, domain string) []string {
	log := pkglog.WithContext(ctx)
	d, dc := xdomainConfig(ctx, domain)
	resolver := dns.StrictResolver{Pkg: "webadmin", Log: log.Logger}
	records, err := admin.DomainRecordsLookup(ctx, log, resolver, dc, d)
	xcheckf(ctx, err, "dns records")
	return records
}

// DomainAdd adds a new domain and reloads the configuration.
func (Admin) DomainAdd(ctx context.Context, disabled bool, domain, accountName, localpart string) {
	d := xparseDomain(ctx, domain)

	err := admin.DomainAdd(ctx, disabled, d, accountName, smtp.Localpart(norm.NFC.String(localpart)))
	xcheckf(ctx, err, "adding domain")
}

// DomainRemove removes an existing domain and reloads the configuration.
func (Admin) DomainRemove(ctx context.Context, domain string) {
	d := xparseDomain(ctx, domain)

	err := admin.DomainRemove(ctx, d)
	xcheckf(ctx, err, "removing domain")
}

// AccountAdd adds existing a new account, with an initial email address, and
// reloads the configuration.
func (Admin) AccountAdd(ctx context.Context, accountName, address string) {
	err := admin.AccountAdd(ctx, accountName, address)
	xcheckf(ctx, err, "adding account")
}

// AccountRemove removes an existing account and reloads the configuration.
func (Admin) AccountRemove(ctx context.Context, accountName string) {
	err := admin.AccountRemove(ctx, accountName)
	xcheckf(ctx, err, "removing account")
}

// AddressAdd adds a new address to the account, which must already exist.
func (Admin) AddressAdd(ctx context.Context, address, accountName string) {
	err := admin.AddressAdd(ctx, address, accountName)
	xcheckf(ctx, err, "adding address")
}

// AddressRemove removes an existing address.
func (Admin) AddressRemove(ctx context.Context, address string) {
	err := admin.AddressRemove(ctx, address)
	xcheckf(ctx, err, "removing address")
}

// SetPassword saves a new password for an account, invalidating the previous password.
// Sessions and connections of the account end, and its app passwords are removed.
// Password must be at least 8 characters.
func (Admin) SetPassword(ctx context.Context, accountName, password string) {
	log := pkglog.WithContext(ctx)
	acc, closeAccount := xopenAccount(ctx, accountName)
	defer closeAccount()
	err := acc.SetPassword(log, password)
	xcheckf(ctx, err, "setting password")
}

// AccountSettingsSave set new settings for an account that only an admin can set.
func (Admin) AccountSettingsSave(ctx context.Context, accountName string, maxOutgoingMessagesPerDay, maxFirstTimeRecipientsPerDay int, maxMsgSize int64, firstTimeSenderDelay, noCustomPassword bool) {
	err := admin.AccountSave(ctx, accountName, func(acc *config.Account) {
		acc.MaxOutgoingMessagesPerDay = maxOutgoingMessagesPerDay
		acc.MaxFirstTimeRecipientsPerDay = maxFirstTimeRecipientsPerDay
		acc.QuotaMessageSize = maxMsgSize
		acc.NoFirstTimeSenderDelay = !firstTimeSenderDelay
		acc.NoCustomPassword = noCustomPassword
	})
	xcheckf(ctx, err, "saving account settings")
}

// AccountLoginDisabledSave saves the LoginDisabled field of an account.
func (Admin) AccountLoginDisabledSave(ctx context.Context, accountName string, loginDisabled string) {
	log := pkglog.WithContext(ctx)

	acc, closeAccount := xopenAccount(ctx, accountName)
	defer closeAccount()

	err := admin.AccountSave(ctx, accountName, func(acc *config.Account) {
		acc.LoginDisabled = loginDisabled
	})
	xcheckf(ctx, err, "saving login disabled account")

	err = acc.SessionsClear(ctx, log)
	xcheckf(ctx, err, "removing current sessions")
}

// AccountTOTPDisable turns two-factor authentication off for an account, e.g.
// after the user lost both the authenticator and the recovery codes.
func (Admin) AccountTOTPDisable(ctx context.Context, accountName string) {
	log := pkglog.WithContext(ctx)
	acc, closeAccount := xopenAccount(ctx, accountName)
	defer closeAccount()
	err := acc.TOTPDisable(ctx, log)
	xcheckf(ctx, err, "disable two-factor authentication")
	err = acc.SessionsClear(ctx, log)
	xcheckf(ctx, err, "ending sessions")
}

// AccountSessionsEnd ends all web sessions of an account (webmail, account and
// admin pages) and its live logins (IMAP and SMTP connections, webmail event
// streams). Clients with valid credentials log in again. With
// removeAppPasswords, the account's app passwords are removed first, so devices
// using them cannot.
func (Admin) AccountSessionsEnd(ctx context.Context, accountName string, removeAppPasswords bool) {
	log := pkglog.WithContext(ctx)
	acc, closeAccount := xopenAccount(ctx, accountName)
	defer closeAccount()
	if removeAppPasswords {
		err := acc.AppPasswordRemoveAll(ctx, log)
		xcheckf(ctx, err, "removing app passwords")
	}
	err := acc.SessionsClear(ctx, log)
	xcheckf(ctx, err, "ending sessions")
	log.Info("sessions ended by admin", slog.String("account", accountName), slog.Bool("appPasswordsRemoved", removeAppPasswords))
}

// AccountAppPasswords returns the app passwords of an account, without their
// secrets, with their number of open connections.
func (Admin) AccountAppPasswords(ctx context.Context, accountName string) []store.AppPassword {
	acc, closeAccount := xopenAccount(ctx, accountName)
	defer closeAccount()
	l, err := acc.AppPasswordList(ctx)
	xcheckf(ctx, err, "listing app passwords")
	return l
}

// AccountAppPasswordRemove removes an app password of an account, and closes the
// connections logged in with it.
func (Admin) AccountAppPasswordRemove(ctx context.Context, accountName string, id int64) {
	log := pkglog.WithContext(ctx)
	acc, closeAccount := xopenAccount(ctx, accountName)
	defer closeAccount()
	err := acc.AppPasswordRemove(ctx, log, id)
	xcheckf(ctx, err, "removing app password")
	log.Info("app password removed by admin", slog.String("account", accountName), slog.Int64("id", id))
}

// ClientConfigsDomain returns configurations for email clients, IMAP and
// Submission (SMTP) for the domain.
func (Admin) ClientConfigsDomain(ctx context.Context, domain string) admin.ClientConfigs {
	d := xparseDomain(ctx, domain)

	cc, err := admin.ClientConfigsDomain(d)
	xcheckf(ctx, err, "client config for domain")
	return cc
}

// QueueSize returns the number of messages currently in the outgoing queue.
func (Admin) QueueSize(ctx context.Context) int {
	n, err := queue.Count(ctx)
	xcheckf(ctx, err, "listing messages in queue")
	return n
}

// QueueHoldRuleList lists the hold rules.
func (Admin) QueueHoldRuleList(ctx context.Context) []queue.HoldRule {
	l, err := queue.HoldRuleList(ctx)
	xcheckf(ctx, err, "listing queue hold rules")
	return l
}

// QueueHoldRuleAdd adds a hold rule. Newly submitted and existing messages
// matching the hold rule will be marked "on hold".
func (Admin) QueueHoldRuleAdd(ctx context.Context, hr queue.HoldRule) queue.HoldRule {
	var err error
	hr.SenderDomain, err = dns.ParseDomain(hr.SenderDomainStr)
	xcheckuserf(ctx, err, "parsing sender domain %q", hr.SenderDomainStr)
	hr.RecipientDomain, err = dns.ParseDomain(hr.RecipientDomainStr)
	xcheckuserf(ctx, err, "parsing recipient domain %q", hr.RecipientDomainStr)

	log := pkglog.WithContext(ctx)
	hr, err = queue.HoldRuleAdd(ctx, log, hr)
	xcheckf(ctx, err, "adding queue hold rule")
	return hr
}

// QueueHoldRuleRemove removes a hold rule. The Hold field of messages in
// the queue are not changed.
func (Admin) QueueHoldRuleRemove(ctx context.Context, holdRuleID int64) {
	log := pkglog.WithContext(ctx)
	err := queue.HoldRuleRemove(ctx, log, holdRuleID)
	xcheckf(ctx, err, "removing queue hold rule")
}

// QueueList returns the messages currently in the outgoing queue.
func (Admin) QueueList(ctx context.Context, filter queue.Filter, sort queue.Sort) []queue.Msg {
	l, err := queue.List(ctx, filter, sort)
	xcheckf(ctx, err, "listing messages in queue")
	return l
}

// QueueNextAttemptSet sets a new time for next delivery attempt of matching
// messages from the queue.
func (Admin) QueueNextAttemptSet(ctx context.Context, filter queue.Filter, minutes int) (affected int) {
	n, err := queue.NextAttemptSet(ctx, filter, time.Now().Add(time.Duration(minutes)*time.Minute))
	xcheckf(ctx, err, "setting new next delivery attempt time for matching messages in queue")
	return n
}

// QueueNextAttemptAdd adds a duration to the time of next delivery attempt of
// matching messages from the queue.
func (Admin) QueueNextAttemptAdd(ctx context.Context, filter queue.Filter, minutes int) (affected int) {
	n, err := queue.NextAttemptAdd(ctx, filter, time.Duration(minutes)*time.Minute)
	xcheckf(ctx, err, "adding duration to next delivery attempt for matching messages in queue")
	return n
}

// QueueHoldSet sets the Hold field of matching messages in the queue.
func (Admin) QueueHoldSet(ctx context.Context, filter queue.Filter, onHold bool) (affected int) {
	n, err := queue.HoldSet(ctx, filter, onHold)
	xcheckf(ctx, err, "changing onhold for matching messages in queue")
	return n
}

// QueueFail fails delivery for matching messages, causing DSNs to be sent.
func (Admin) QueueFail(ctx context.Context, filter queue.Filter) (affected int) {
	log := pkglog.WithContext(ctx)
	n, err := queue.Fail(ctx, log, filter)
	xcheckf(ctx, err, "drop messages from queue")
	return n
}

// QueueDrop removes matching messages from the queue.
func (Admin) QueueDrop(ctx context.Context, filter queue.Filter) (affected int) {
	log := pkglog.WithContext(ctx)
	n, err := queue.Drop(ctx, log, filter)
	xcheckf(ctx, err, "drop messages from queue")
	return n
}

// QueueRequireTLSSet updates the requiretls field for matching messages in the
// queue, to be used for the next delivery.
func (Admin) QueueRequireTLSSet(ctx context.Context, filter queue.Filter, requireTLS *bool) (affected int) {
	n, err := queue.RequireTLSSet(ctx, filter, requireTLS)
	xcheckf(ctx, err, "update requiretls for messages in queue")
	return n
}

// QueueTransportSet initiates delivery of a message from the queue and sets the transport
// to use for delivery.
func (Admin) QueueTransportSet(ctx context.Context, filter queue.Filter, transport string) (affected int) {
	n, err := queue.TransportSet(ctx, filter, transport)
	xcheckf(ctx, err, "changing transport for messages in queue")
	return n
}

// RetiredList returns messages retired from the queue (delivery could
// have succeeded or failed).
func (Admin) RetiredList(ctx context.Context, filter queue.RetiredFilter, sort queue.RetiredSort) []queue.MsgRetired {
	l, err := queue.RetiredList(ctx, filter, sort)
	xcheckf(ctx, err, "listing retired messages")
	return l
}

// HookQueueSize returns the number of webhooks still to be delivered.
func (Admin) HookQueueSize(ctx context.Context) int {
	n, err := queue.HookQueueSize(ctx)
	xcheckf(ctx, err, "get hook queue size")
	return n
}

// HookList lists webhooks still to be delivered.
func (Admin) HookList(ctx context.Context, filter queue.HookFilter, sort queue.HookSort) []queue.Hook {
	l, err := queue.HookList(ctx, filter, sort)
	xcheckf(ctx, err, "listing hook queue")
	return l
}

// HookNextAttemptSet sets a new time for next delivery attempt of matching
// hooks from the queue.
func (Admin) HookNextAttemptSet(ctx context.Context, filter queue.HookFilter, minutes int) (affected int) {
	n, err := queue.HookNextAttemptSet(ctx, filter, time.Now().Add(time.Duration(minutes)*time.Minute))
	xcheckf(ctx, err, "setting new next delivery attempt time for matching webhooks in queue")
	return n
}

// HookNextAttemptAdd adds a duration to the time of next delivery attempt of
// matching hooks from the queue.
func (Admin) HookNextAttemptAdd(ctx context.Context, filter queue.HookFilter, minutes int) (affected int) {
	n, err := queue.HookNextAttemptAdd(ctx, filter, time.Duration(minutes)*time.Minute)
	xcheckf(ctx, err, "adding duration to next delivery attempt for matching webhooks in queue")
	return n
}

// HookRetiredList lists retired webhooks.
func (Admin) HookRetiredList(ctx context.Context, filter queue.HookRetiredFilter, sort queue.HookRetiredSort) []queue.HookRetired {
	l, err := queue.HookRetiredList(ctx, filter, sort)
	xcheckf(ctx, err, "listing retired hooks")
	return l
}

// HookCancel prevents further delivery attempts of matching webhooks.
func (Admin) HookCancel(ctx context.Context, filter queue.HookFilter) (affected int) {
	log := pkglog.WithContext(ctx)
	n, err := queue.HookCancel(ctx, log, filter)
	xcheckf(ctx, err, "cancel hooks in queue")
	return n
}

// LogLevels returns the current log levels.
func (Admin) LogLevels(ctx context.Context) map[string]string {
	m := map[string]string{}
	for pkg, level := range mox.Conf.LogLevels() {
		s, ok := mlog.LevelStrings[level]
		if !ok {
			s = level.String()
		}
		m[pkg] = s
	}
	return m
}

// LogLevelSet sets a log level for a package.
func (Admin) LogLevelSet(ctx context.Context, pkg string, levelStr string) {
	level, ok := mlog.Levels[levelStr]
	if !ok {
		xcheckuserf(ctx, errors.New("unknown"), "lookup level")
	}
	mox.Conf.LogLevelSet(pkglog.WithContext(ctx), pkg, level)
}

// LogLevelRemove removes a log level for a package, which cannot be the empty string.
func (Admin) LogLevelRemove(ctx context.Context, pkg string) {
	mox.Conf.LogLevelRemove(pkglog.WithContext(ctx), pkg)
}

// RspamdStatus is the status of rspamd, for the admin index page.
type RspamdStatus struct {
	Configured bool   // Whether rspamd is configured in mox.conf. Other fields are only set if configured.
	URL        string // Configured ControllerURL of the rspamd controller, which serves its web interface.
	Version    string // Version of rspamd, empty if not reachable or not in its answer.
	TooOld     bool   // Whether the version is older than MinVersion.
	MinVersion string

	// Checks go to the controller with a Password because CheckURL is not set, so
	// rspamd treats them as manual tests and skips modules such as greylisting.
	ChecksWithPassword bool

	// If CheckURL is set and rspamd does not answer there, checks fail and mox's own
	// checks decide, while the controller can still be fine.
	CheckError string

	Error      string // If rspamd is not reachable.
	LearnQueue int    // Messages waiting to be sent for training.
	Bayes      []RspamdBayes
}

// RspamdBayes is the training state of a binary classifier of rspamd, which
// only classifies once both Spam and Ham reach MinLearns. With PerUser, the counts
// are for all users together.
type RspamdBayes struct {
	Name      string
	PerUser   bool
	MinLearns int64
	Spam      int64
	Ham       int64
}

// RspamdStatus returns the status of rspamd.
func (Admin) RspamdStatus(ctx context.Context) (s RspamdStatus) {
	conf := mox.Conf.Static.Rspamd
	if conf == nil {
		return
	}
	s = RspamdStatus{
		Configured:         true,
		URL:                conf.ControllerURL,
		MinVersion:         rspamd.MinVersion,
		ChecksWithPassword: conf.ChecksWithPassword(),
		LearnQueue:         rspamd.LearnQueueLength(),
	}
	if conf.CheckURL != "" {
		if err := rspamd.Ping(ctx, *conf, conf.CheckURL); err != nil {
			s.CheckError = err.Error()
		}
	}
	st, err := rspamd.GetStat(ctx, *conf)
	if err != nil {
		s.Error = err.Error()
		return
	}
	s.Version = st.Version
	// Without a version in the answer, it is unknown, not too old.
	s.TooOld = st.Version != "" && rspamd.TooOld(st.Version)
	for _, b := range st.Bayes {
		s.Bayes = append(s.Bayes, RspamdBayes(b))
	}
	return
}

// WebserverConfig is the combination of WebDomainRedirects and WebHandlers
// from the domains.conf configuration file.
type WebserverConfig struct {
	WebDNSDomainRedirects [][2]dns.Domain // From server to frontend.
	WebDomainRedirects    [][2]string     // From frontend to server, it's not convenient to create dns.Domain in the frontend.
	WebHandlers           []config.WebHandler
}

// WebserverConfig returns the current webserver config
func (Admin) WebserverConfig(ctx context.Context) (conf WebserverConfig) {
	return webserverConfig(mox.Conf.DynamicConfig())
}

func webserverConfig(conf config.Dynamic) WebserverConfig {
	redirects := make([][2]dns.Domain, 0, len(conf.WebDNSDomainRedirects))
	for from, to := range conf.WebDNSDomainRedirects {
		redirects = append(redirects, [2]dns.Domain{from, to})
	}
	slices.SortFunc(redirects, func(a, b [2]dns.Domain) int { return strings.Compare(a[0].ASCII, b[0].ASCII) })
	return WebserverConfig{WebDNSDomainRedirects: redirects, WebHandlers: conf.WebHandlers}
}

// WebserverConfigSave saves a new webserver config. If oldConf is not equal to
// the current config, an error is returned.
func (Admin) WebserverConfigSave(ctx context.Context, oldConf, newConf WebserverConfig) (savedConf WebserverConfig) {
	// Convert to map, check that there are no duplicates here. The canonicalized
	// dns.Domain are checked again for uniqueness when parsing the config before
	// storing.
	domainRedirects := map[string]string{}
	for _, x := range newConf.WebDomainRedirects {
		if _, ok := domainRedirects[x[0]]; ok {
			xusererrorf(ctx, "duplicate redirect for domain %s", x[0])
		}
		domainRedirects[x[0]] = x[1]
	}

	err := admin.ConfigSave(ctx, func(conf *config.Dynamic) error {
		current := webserverConfig(*conf)
		if !slices.Equal(oldConf.WebDNSDomainRedirects, current.WebDNSDomainRedirects) || !slices.EqualFunc(oldConf.WebHandlers, current.WebHandlers, config.WebHandler.Equal) {
			return fmt.Errorf("%w: config has changed", admin.ErrRequest)
		}
		conf.WebDomainRedirects = domainRedirects
		conf.WebHandlers = newConf.WebHandlers
		return nil
	})
	xcheckf(ctx, err, "saving webserver config")

	return Admin{}.WebserverConfig(ctx)
}

// Transports returns the configured transports, for sending email.
func (Admin) Transports(ctx context.Context) map[string]config.Transport {
	return mox.Conf.Static.Transports
}

// DMARCEvaluationStats returns a map of all domains with evaluations to a count of
// the evaluations and whether those evaluations will cause a report to be sent.
func (Admin) DMARCEvaluationStats(ctx context.Context) map[string]dmarcdb.EvaluationStat {
	stats, err := dmarcdb.EvaluationStats(ctx)
	xcheckf(ctx, err, "get evaluation stats")
	return stats
}

// DMARCEvaluationsDomain returns all evaluations for aggregate reports for the
// domain, sorted from oldest to most recent.
func (Admin) DMARCEvaluationsDomain(ctx context.Context, domain string) (dns.Domain, []dmarcdb.Evaluation) {
	dom := xparseDomain(ctx, domain)

	evals, err := dmarcdb.EvaluationsDomain(ctx, dom)
	xcheckf(ctx, err, "get evaluations for domain")
	return dom, evals
}

// DMARCRemoveEvaluations removes evaluations for a domain.
func (Admin) DMARCRemoveEvaluations(ctx context.Context, domain string) {
	dom := xparseDomain(ctx, domain)

	err := dmarcdb.RemoveEvaluationsDomain(ctx, dom)
	xcheckf(ctx, err, "removing evaluations for domain")
}

// DMARCSuppressAdd adds a reporting address to the suppress list. Outgoing
// reports will be suppressed for a period.
func (Admin) DMARCSuppressAdd(ctx context.Context, reportingAddress string, until time.Time, comment string) {
	addr, err := smtp.ParseAddress(reportingAddress)
	xcheckuserf(ctx, err, "parsing reporting address")

	ba := dmarcdb.SuppressAddress{ReportingAddress: addr.String(), Until: until, Comment: comment}
	err = dmarcdb.SuppressAdd(ctx, &ba)
	xcheckf(ctx, err, "adding address to suppresslist")
}

// DMARCSuppressList returns all reporting addresses on the suppress list.
func (Admin) DMARCSuppressList(ctx context.Context) []dmarcdb.SuppressAddress {
	l, err := dmarcdb.SuppressList(ctx)
	xcheckf(ctx, err, "listing reporting addresses in suppresslist")
	return l
}

// DMARCSuppressRemove removes a reporting address record from the suppress list.
func (Admin) DMARCSuppressRemove(ctx context.Context, id int64) {
	err := dmarcdb.SuppressRemove(ctx, id)
	xcheckf(ctx, err, "removing reporting address from suppresslist")
}

// DMARCSuppressExtend updates the until field of a suppressed reporting address record.
func (Admin) DMARCSuppressExtend(ctx context.Context, id int64, until time.Time) {
	err := dmarcdb.SuppressUpdate(ctx, id, until)
	xcheckf(ctx, err, "updating reporting address in suppresslist")
}

// TLSRPTResults returns all TLSRPT results in the database.
func (Admin) TLSRPTResults(ctx context.Context) []tlsrptdb.TLSResult {
	results, err := tlsrptdb.Results(ctx)
	xcheckf(ctx, err, "get results")
	return results
}

// TLSRPTResultsPolicyDomain returns the TLS results for a domain.
func (Admin) TLSRPTResultsDomain(ctx context.Context, isRcptDom bool, policyDomain string) (dns.Domain, []tlsrptdb.TLSResult) {
	dom := xparseDomain(ctx, policyDomain)

	if isRcptDom {
		results, err := tlsrptdb.ResultsRecipientDomain(ctx, dom)
		xcheckf(ctx, err, "get result for recipient domain")
		return dom, results
	}
	results, err := tlsrptdb.ResultsPolicyDomain(ctx, dom)
	xcheckf(ctx, err, "get result for policy domain")
	return dom, results
}

// LookupTLSRPTRecord looks up a TLSRPT record and returns the parsed form, original txt
// form from DNS, and error with the TLSRPT record as a string.
func (Admin) LookupTLSRPTRecord(ctx context.Context, domain string) (record *TLSRPTRecord, txt string, errstr string) {
	log := pkglog.WithContext(ctx)
	dom := xparseDomain(ctx, domain)

	resolver := dns.StrictResolver{Pkg: "webadmin", Log: log.Logger}
	r, txt, err := tlsrpt.Lookup(ctx, log.Logger, resolver, dom)
	if err != nil && (errors.Is(err, tlsrpt.ErrNoRecord) || errors.Is(err, tlsrpt.ErrMultipleRecords) || errors.Is(err, tlsrpt.ErrRecordSyntax) || errors.Is(err, tlsrpt.ErrDNS)) {
		errstr = err.Error()
		err = nil
	}
	xcheckf(ctx, err, "fetching tlsrpt record")

	if r != nil {
		record = &TLSRPTRecord{Record: *r}
	}

	return record, txt, errstr
}

// TLSRPTRemoveResults removes the TLS results for a domain for the given day. If
// day is empty, all results are removed.
func (Admin) TLSRPTRemoveResults(ctx context.Context, isRcptDom bool, domain string, day string) {
	dom := xparseDomain(ctx, domain)

	if isRcptDom {
		err := tlsrptdb.RemoveResultsRecipientDomain(ctx, dom, day)
		xcheckf(ctx, err, "removing tls results")
	} else {
		err := tlsrptdb.RemoveResultsPolicyDomain(ctx, dom, day)
		xcheckf(ctx, err, "removing tls results")
	}
}

// TLSRPTSuppressAdd adds a reporting address to the suppress list. Outgoing
// reports will be suppressed for a period.
func (Admin) TLSRPTSuppressAdd(ctx context.Context, reportingAddress string, until time.Time, comment string) {
	addr, err := smtp.ParseAddress(reportingAddress)
	xcheckuserf(ctx, err, "parsing reporting address")

	ba := tlsrptdb.SuppressAddress{ReportingAddress: addr.String(), Until: until, Comment: comment}
	err = tlsrptdb.SuppressAdd(ctx, &ba)
	xcheckf(ctx, err, "adding address to suppresslist")
}

// TLSRPTSuppressList returns all reporting addresses on the suppress list.
func (Admin) TLSRPTSuppressList(ctx context.Context) []tlsrptdb.SuppressAddress {
	l, err := tlsrptdb.SuppressList(ctx)
	xcheckf(ctx, err, "listing reporting addresses in suppresslist")
	return l
}

// TLSRPTSuppressRemove removes a reporting address record from the suppress list.
func (Admin) TLSRPTSuppressRemove(ctx context.Context, id int64) {
	err := tlsrptdb.SuppressRemove(ctx, id)
	xcheckf(ctx, err, "removing reporting address from suppresslist")
}

// TLSRPTSuppressExtend updates the until field of a suppressed reporting address record.
func (Admin) TLSRPTSuppressExtend(ctx context.Context, id int64, until time.Time) {
	err := tlsrptdb.SuppressUpdate(ctx, id, until)
	xcheckf(ctx, err, "updating reporting address in suppresslist")
}

// LookupCid turns an ID from a Received header into a cid as used in logging.
func (Admin) LookupCid(ctx context.Context, recvID string) (cid string) {
	v, err := mox.ReceivedToCid(recvID)
	xcheckuserf(ctx, err, "received id to cid")
	return fmt.Sprintf("%x", v)
}

// Config returns the dynamic config.
func (Admin) Config(ctx context.Context) config.Dynamic {
	return mox.Conf.DynamicConfig()
}

// AccountRoutesSave saves routes for an account.
func (Admin) AccountRoutesSave(ctx context.Context, accountName string, routes []config.Route) {
	err := admin.AccountSave(ctx, accountName, func(acc *config.Account) {
		acc.Routes = routes
	})
	xcheckf(ctx, err, "saving account routes")
}

// DomainRoutesSave saves routes for a domain.
func (Admin) DomainRoutesSave(ctx context.Context, domainName string, routes []config.Route) {
	err := admin.DomainSave(ctx, domainName, func(domain *config.Domain) error {
		domain.Routes = routes
		return nil
	})
	xcheckf(ctx, err, "saving domain routes")
}

// RoutesSave saves global routes.
func (Admin) RoutesSave(ctx context.Context, routes []config.Route) {
	err := admin.ConfigSave(ctx, func(config *config.Dynamic) error {
		config.Routes = routes
		return nil
	})
	xcheckf(ctx, err, "saving global routes")
}

// DomainDescriptionSave saves the description for a domain.
func (Admin) DomainDescriptionSave(ctx context.Context, domainName, descr string) {
	err := admin.DomainSave(ctx, domainName, func(domain *config.Domain) error {
		domain.Description = descr
		return nil
	})
	xcheckf(ctx, err, "saving domain description")
}

// DomainClientSettingsDomainSave saves the client settings domain for a domain.
func (Admin) DomainClientSettingsDomainSave(ctx context.Context, domainName, clientSettingsDomain string) {
	err := admin.DomainSave(ctx, domainName, func(domain *config.Domain) error {
		domain.ClientSettingsDomain = clientSettingsDomain
		return nil
	})
	xcheckf(ctx, err, "saving client settings domain")
}

// DomainLocalpartConfigSave saves the localpart catchall and case-sensitive
// settings for a domain.
func (Admin) DomainLocalpartConfigSave(ctx context.Context, domainName string, localpartCatchallSeparators []string, localpartCaseSensitive bool) {
	err := admin.DomainSave(ctx, domainName, func(domain *config.Domain) error {
		// We don't allow introducing new catchall separators that are used in DMARC/TLS
		// reporting. Can occur in existing configs for backwards compatibility.
		containsSep := func(seps []string) bool {
			for _, sep := range seps {
				if domain.DMARC != nil && strings.Contains(domain.DMARC.Localpart, sep) {
					return true
				}
				if domain.TLSRPT != nil && strings.Contains(domain.TLSRPT.Localpart, sep) {
					return true
				}
			}
			return false
		}
		if !containsSep(domain.LocalpartCatchallSeparatorsEffective) && containsSep(localpartCatchallSeparators) {
			xusererrorf(ctx, "cannot add localpart catchall separators that are used in dmarc and/or tls reporting addresses, change reporting addresses first")
		}

		domain.LocalpartCatchallSeparatorsEffective = localpartCatchallSeparators
		// If there is a single separator, we prefer the non-list form, it's easier to
		// read/edit and should suffice for most setups.
		domain.LocalpartCatchallSeparator = ""
		domain.LocalpartCatchallSeparators = nil
		if len(localpartCatchallSeparators) == 1 {
			domain.LocalpartCatchallSeparator = localpartCatchallSeparators[0]
		} else {
			domain.LocalpartCatchallSeparators = localpartCatchallSeparators
		}

		domain.LocalpartCaseSensitive = localpartCaseSensitive
		return nil
	})
	xcheckf(ctx, err, "saving localpart settings for domain")
}

// xcheckReportLocalpart checks the localpart of a new reporting address. These can
// contain a localpart catchall separator for backwards compatibility (hence not
// enforced when parsing the config files), but we don't allow creating them.
func xcheckReportLocalpart(ctx context.Context, d config.Domain, localpart string) {
	for _, sep := range d.LocalpartCatchallSeparatorsEffective {
		if strings.Contains(localpart, sep) {
			xusererrorf(ctx, "reporting address cannot contain catchall separator %q in localpart (%q)", sep, localpart)
		}
	}
}

// DomainDMARCAddressSave saves the DMARC reporting address/processing
// configuration for a domain. If localpart is empty, processing reports is
// disabled.
func (Admin) DomainDMARCAddressSave(ctx context.Context, domainName, localpart, domain, account, mailbox string) {
	err := admin.DomainSave(ctx, domainName, func(d *config.Domain) error {
		if d.DMARC == nil || d.DMARC.Localpart != localpart {
			xcheckReportLocalpart(ctx, *d, localpart)
		}

		if localpart == "" {
			d.DMARC = nil
		} else {
			d.DMARC = &config.DMARC{
				Localpart: localpart,
				Domain:    domain,
				Account:   account,
				Mailbox:   mailbox,
			}
		}
		return nil
	})
	xcheckf(ctx, err, "saving dmarc reporting address/settings for domain")
}

// DomainTLSRPTAddressSave saves the TLS reporting address/processing
// configuration for a domain. If localpart is empty, processing reports is
// disabled.
func (Admin) DomainTLSRPTAddressSave(ctx context.Context, domainName, localpart, domain, account, mailbox string) {
	err := admin.DomainSave(ctx, domainName, func(d *config.Domain) error {
		if d.TLSRPT == nil || d.TLSRPT.Localpart != localpart {
			xcheckReportLocalpart(ctx, *d, localpart)
		}

		if localpart == "" {
			d.TLSRPT = nil
		} else {
			d.TLSRPT = &config.TLSRPT{
				Localpart: localpart,
				Domain:    domain,
				Account:   account,
				Mailbox:   mailbox,
			}
		}
		return nil
	})
	xcheckf(ctx, err, "saving tls reporting address/settings for domain")
}

// DomainMTASTSSave saves the MTASTS policy for a domain. If policyID is empty,
// no MTASTS policy is served.
func (Admin) DomainMTASTSSave(ctx context.Context, domainName, policyID string, mode mtasts.Mode, maxAge time.Duration, mx []string) {
	err := admin.DomainSave(ctx, domainName, func(d *config.Domain) error {
		if policyID == "" {
			d.MTASTS = nil
		} else {
			d.MTASTS = &config.MTASTS{
				PolicyID: policyID,
				Mode:     mode,
				MaxAge:   maxAge,
				MX:       mx,
			}
		}
		return nil
	})
	xcheckf(ctx, err, "saving mtasts policy for domain")
}

// DomainDKIMAdd adds a DKIM selector for a domain, generating a new private
// key. The selector is not enabled for signing.
func (Admin) DomainDKIMAdd(ctx context.Context, domainName, selector, algorithm, hash string, headerRelaxed, bodyRelaxed, seal bool, headers []string, lifetime time.Duration) {
	d := xparseDomain(ctx, domainName)
	s, err := dns.ParseDomain(selector)
	xcheckuserf(ctx, err, "parsing selector")
	err = admin.DKIMAdd(ctx, d, s, algorithm, hash, headerRelaxed, bodyRelaxed, seal, headers, lifetime)
	xcheckf(ctx, err, "adding dkim key")
}

// DomainDKIMRemove removes a DKIM selector for a domain.
func (Admin) DomainDKIMRemove(ctx context.Context, domainName, selector string) {
	d := xparseDomain(ctx, domainName)
	s, err := dns.ParseDomain(selector)
	xcheckuserf(ctx, err, "parsing selector")
	err = admin.DKIMRemove(ctx, d, s)
	xcheckf(ctx, err, "removing dkim key")
}

// DomainDKIMSave saves the settings of selectors, and which to enable for
// signing, for a domain. All currently configured selectors must be present,
// selectors cannot be added/removed with this function.
func (Admin) DomainDKIMSave(ctx context.Context, domainName string, selectors map[string]config.Selector, sign []string) {
	for _, s := range sign {
		if _, ok := selectors[s]; !ok {
			xcheckuserf(ctx, fmt.Errorf("cannot sign unknown selector %q", s), "checking selectors")
		}
	}

	err := admin.DomainSave(ctx, domainName, func(d *config.Domain) error {
		if len(selectors) != len(d.DKIM.Selectors) {
			xcheckuserf(ctx, fmt.Errorf("cannot add/remove dkim selectors with this function"), "checking selectors")
		}
		for s := range selectors {
			if _, ok := d.DKIM.Selectors[s]; !ok {
				xcheckuserf(ctx, fmt.Errorf("unknown selector %q", s), "checking selectors")
			}
		}
		// At least the selectors are the same.

		// Build up new selectors.
		sels := map[string]config.Selector{}
		for name, nsel := range selectors {
			osel := d.DKIM.Selectors[name]
			xsel := config.Selector{
				Hash:             nsel.Hash,
				Canonicalization: nsel.Canonicalization,
				DontSealHeaders:  nsel.DontSealHeaders,
				Expiration:       nsel.Expiration,

				PrivateKeyFile: osel.PrivateKeyFile,
			}
			if !slices.Equal(osel.HeadersEffective, nsel.Headers) {
				xsel.Headers = nsel.Headers
			}
			sels[name] = xsel
		}

		// Enable the new selector settings.
		d.DKIM = config.DKIM{
			Selectors: sels,
			Sign:      sign,
		}
		return nil
	})
	xcheckf(ctx, err, "saving dkim selector for domain")
}

// DomainDisabledSave saves the Disabled field of a domain. A disabled domain
// rejects incoming/outgoing messages involving the domain and does not request new
// TLS certificats with ACME.
func (Admin) DomainDisabledSave(ctx context.Context, domainName string, disabled bool) {
	err := admin.DomainSave(ctx, domainName, func(d *config.Domain) error {
		d.Disabled = disabled
		return nil
	})
	xcheckf(ctx, err, "saving disabled setting for domain")
}

// DomainExternalMXSave saves the ExternalMX setting for a domain. An external MX domain
// does not receive email on this host.
func (Admin) DomainExternalMXSave(ctx context.Context, domainName string, externalMX bool) {
	err := admin.DomainSave(ctx, domainName, func(d *config.Domain) error {
		d.ExternalMX = externalMX
		return nil
	})
	xcheckf(ctx, err, "saving external MX setting for domain")
}

func xparseAddress(ctx context.Context, lp, domain string) smtp.Address {
	xlp, err := smtp.ParseLocalpart(lp)
	xcheckuserf(ctx, err, "parsing localpart")
	d := xparseDomain(ctx, domain)
	return smtp.NewAddress(xlp, d)
}

// AliasAdd adds an alias.
func (Admin) AliasAdd(ctx context.Context, aliaslp string, domainName string, alias config.Alias) {
	addr := xparseAddress(ctx, aliaslp, domainName)
	err := admin.AliasAdd(ctx, addr, alias)
	xcheckf(ctx, err, "adding alias")
}

// AliasUpdate changes the settings of an alias, not its members.
func (Admin) AliasUpdate(ctx context.Context, aliaslp string, domainName string, postPublic, listMembers, allowMsgFrom bool) {
	addr := xparseAddress(ctx, aliaslp, domainName)
	alias := config.Alias{
		PostPublic:   postPublic,
		ListMembers:  listMembers,
		AllowMsgFrom: allowMsgFrom,
	}
	err := admin.AliasUpdate(ctx, addr, alias)
	xcheckf(ctx, err, "saving alias")
}

// AliasRemove removes an alias.
func (Admin) AliasRemove(ctx context.Context, aliaslp string, domainName string) {
	addr := xparseAddress(ctx, aliaslp, domainName)
	err := admin.AliasRemove(ctx, addr)
	xcheckf(ctx, err, "removing alias")
}

// AliasAddressesAdd adds members to an alias.
func (Admin) AliasAddressesAdd(ctx context.Context, aliaslp string, domainName string, addresses []string) {
	addr := xparseAddress(ctx, aliaslp, domainName)
	err := admin.AliasAddressesAdd(ctx, addr, addresses)
	xcheckf(ctx, err, "adding address to alias")
}

// AliasAddressesRemove removes members from an alias.
func (Admin) AliasAddressesRemove(ctx context.Context, aliaslp string, domainName string, addresses []string) {
	addr := xparseAddress(ctx, aliaslp, domainName)
	err := admin.AliasAddressesRemove(ctx, addr, addresses)
	xcheckf(ctx, err, "removing address from alias")
}

// TLSPublicKeys returns the TLS public keys for logins of an account, or of all
// accounts if accountOpt is empty.
func (Admin) TLSPublicKeys(ctx context.Context, accountOpt string) ([]store.TLSPublicKey, error) {
	return store.TLSPublicKeyList(ctx, accountOpt)
}

// LoginAttempts returns the most recent login attempts of an account, or of all
// accounts if accountName is empty.
func (Admin) LoginAttempts(ctx context.Context, accountName string, limit int) []store.LoginAttempt {
	l, err := store.LoginAttemptList(ctx, accountName, limit)
	xcheckf(ctx, err, "listing login attempts")
	return l
}
