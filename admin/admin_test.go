package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webapi"
)

var ctxbg = context.Background()

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", msg, err)
	}
}

func trefused(t *testing.T, err error, substr string) {
	t.Helper()
	if !errors.Is(err, ErrRequest) || !strings.Contains(err.Error(), substr) {
		t.Fatalf("got error %v, expected ErrRequest with %q", err, substr)
	}
}

// setup loads a config in a temporary directory, with a domain with catchall
// separator, and starts the databases.
func setup(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	for name, data := range map[string]string{
		"config/mox.conf": `DataDir: ../data
User: 1000
LogLevel: error
Hostname: mail.mox.example
Listeners:
	local:
		IPs:
			- 127.0.0.1
		IMAP:
			Enabled: true
			Port: 1143
		IMAPS:
			Enabled: false
			Port: 1993
Postmaster:
	Account: mjl
	Mailbox: postmaster
`,
		"config/domains.conf": `Domains:
	mail.mox.example: nil
	mox.example:
		LocalpartCatchallSeparator: +
	other.example: nil
Accounts:
	mjl:
		Domain: mox.example
		Destinations:
			mjl@mox.example: nil
			mjl@other.example: nil
			@other.example: nil
	two:
		Domain: mox.example
		FromIDLoginAddresses:
			- two+x@mox.example
		Destinations:
			two@mox.example: nil
			three@mox.example: nil
`} {
		p := filepath.Join(dir, name)
		tcheck(t, os.MkdirAll(filepath.Dir(p), 0o700), "mkdir")
		tcheck(t, os.WriteFile(p, []byte(data), 0o600), "write config")
	}
	mox.ConfigStaticPath = filepath.Join(dir, "config/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(dir, "config/domains.conf")
	mox.MustLoadConfig(true, false)
	tcheck(t, store.Init(ctxbg), "store init")
	tcheck(t, queue.Init(), "queue init")
	t.Cleanup(func() {
		queue.Shutdown()
		tcheck(t, store.Close(), "store close")
	})
	return dir
}

func xaddr(t *testing.T, s string) smtp.Address {
	t.Helper()
	a, err := smtp.ParseAddress(s)
	tcheck(t, err, "parse address")
	return a
}

func files(t *testing.T, dir string) (l []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			l = append(l, e.Name())
		}
	}
	return l
}

func TestDomains(t *testing.T) {
	dir := setup(t)
	keyDir := filepath.Join(dir, "config/dkim")
	dom := dns.Domain{ASCII: "new.example"}

	trefused(t, DomainAdd(ctxbg, false, dns.Domain{ASCII: "mox.example"}, "mjl", ""), "already present")
	trefused(t, DomainAdd(ctxbg, false, dom, "mjl", "x"), "account already exists")
	trefused(t, DomainAdd(ctxbg, false, dom, "newacc", ""), "account does not yet exist")
	trefused(t, DomainAdd(ctxbg, false, dom, "../x", "info"), "account name")
	// Refused when checking the new config, after writing the keys.
	if err := DomainAdd(ctxbg, false, dom, "newacc", "a+b"); !errors.Is(err, mox.ErrConfig) {
		t.Fatalf("adding domain with separator in address: got %v, expected ErrConfig", err)
	}
	if l := files(t, keyDir); len(l) != 0 {
		t.Fatalf("key files after refused domains: %v", l)
	}
	if _, ok := mox.Conf.Account("newacc"); ok {
		t.Fatalf("account present after refused domain")
	}
	tcheck(t, DomainAdd(ctxbg, false, dom, "newacc", "info"), "adding domain")
	conf, ok := mox.Conf.Domain(dom)
	if !ok || conf.DMARC == nil || len(conf.DKIM.Selectors) == 0 {
		t.Fatalf("domain config %v %v", ok, conf)
	}
	nkeys := len(conf.DKIM.Selectors)
	if l := files(t, keyDir); len(l) != nkeys {
		t.Fatalf("got key files %v, expected %d", l, nkeys)
	}

	// For an existing account that is not the postmaster account, the postmaster
	// address is added to it.
	tcheck(t, DomainAdd(ctxbg, true, dns.Domain{ASCII: "second.example"}, "two", ""), "adding domain to account")
	if acc, _ := mox.Conf.Account("two"); acc.Destinations["postmaster@second.example"].Mailbox != "" || len(acc.Destinations) != 3 {
		t.Fatalf("destinations %v", acc.Destinations)
	}
	tcheck(t, AddressRemove(ctxbg, "postmaster@second.example"), "removing address")
	tcheck(t, DomainRemove(ctxbg, dns.Domain{ASCII: "second.example"}), "removing domain")
	if l := files(t, keyDir); len(l) != nkeys {
		t.Fatalf("got key files %v, expected %d", l, nkeys)
	}
	if l := files(t, filepath.Join(keyDir, "old")); len(l) != nkeys {
		t.Fatalf("got old key files %v, expected %d", l, nkeys)
	}

	// Selectors.
	sel := dns.Domain{ASCII: "sel"}
	add := func(d, sel dns.Domain, alg, hash string) error {
		return DKIMAdd(ctxbg, d, sel, alg, hash, true, true, true, nil, 0)
	}
	tcheck(t, add(dom, sel, "ed25519", "sha256"), "add selector")
	trefused(t, add(dom, sel, "ed25519", "sha256"), "selector already exists")
	trefused(t, add(dom, dns.Domain{ASCII: "sel2"}, "ed25519", "md5"), "unknown hash")
	trefused(t, add(dom, dns.Domain{ASCII: "sel2"}, "dsa", "sha256"), "unknown algorithm")
	trefused(t, add(dns.Domain{ASCII: "unknown.example"}, sel, "ed25519", "sha256"), "domain does not exist")
	trefused(t, add(dom, dns.Domain{ASCII: "sel2"}, "rsa", "sha1"), "unknown hash")
	if l := files(t, keyDir); len(l) != nkeys+1 {
		t.Fatalf("got key files %v, expected %d", l, nkeys+1)
	}
	tcheck(t, DKIMRemove(ctxbg, dom, sel), "remove selector")
	trefused(t, DKIMRemove(ctxbg, dom, sel), "selector does not exist")
	if l := files(t, keyDir); len(l) != nkeys {
		t.Fatalf("got key files %v, expected %d", l, nkeys)
	}

	// The file on disk has the same.
	if _, errs := mox.ParseConfig(ctxbg, pkglog, mox.ConfigStaticPath, true, false, false); len(errs) > 0 {
		t.Fatalf("loading written config: %v", errs)
	}
}

// TestDKIMRecordHash checks that the suggested record allows the hash the selector
// signs with: for sha1 it said h=sha256, with which verification fails.
func TestDKIMRecordHash(t *testing.T) {
	setup(t)
	dom := dns.Domain{ASCII: "mox.example"}
	tcheck(t, DKIMAdd(ctxbg, dom, dns.Domain{ASCII: "old"}, "rsa", "sha256", true, true, true, nil, 0), "add selector")
	conf, _ := mox.Conf.Domain(dom)
	// Can no longer be added, but older configurations have it.
	sel := conf.DKIM.Selectors["old"]
	sel.HashEffective = "sha1"
	conf.DKIM.Selectors["old"] = sel
	records, err := DomainRecords(conf, dom, false, "", "")
	tcheck(t, err, "records")
	if s := strings.Join(records, "\n"); !strings.Contains(s, "old._domainkey.mox.example.") || !strings.Contains(s, "h=sha1;") {
		t.Fatalf("got records %q, expected h=sha1", s)
	}
}

// Whether TLSA records are suggested depends on DNSSEC. A failing lookup is not
// taken as "no DNSSEC".
func TestDomainRecordsLookup(t *testing.T) {
	setup(t)
	dom := dns.Domain{ASCII: "mox.example"}
	conf, _ := mox.Conf.Domain(dom)
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	tcheck(t, err, "generate key")
	orig := mox.Conf.Static.Listeners
	defer func() { mox.Conf.Static.Listeners = orig }()
	mox.Conf.Static.Listeners = map[string]config.Listener{
		"public": {TLS: &config.TLS{HostPrivateECDSAP256Keys: []crypto.Signer{key}}},
	}
	const hint = "does not appear to be DNSSEC-signed"

	records, err := DomainRecordsLookup(ctxbg, pkglog, dns.MockResolver{AllAuthentic: true}, conf, dom)
	tcheck(t, err, "records")
	if strings.Contains(strings.Join(records, "\n"), hint) {
		t.Fatalf("got records %q, not expecting text about missing dnssec", records)
	}
	records, err = DomainRecordsLookup(ctxbg, pkglog, dns.MockResolver{}, conf, dom)
	tcheck(t, err, "records")
	if !strings.Contains(strings.Join(records, "\n"), hint) {
		t.Fatalf("got records %q, expected text about missing dnssec", records)
	}
	if _, err := DomainRecordsLookup(ctxbg, pkglog, dns.MockResolver{Fail: []string{"txt mox.example."}}, conf, dom); err == nil {
		t.Fatalf("no error for failing lookup")
	}
}

func TestAccounts(t *testing.T) {
	dir := setup(t)

	for _, name := range []string{"", ".", "..", "../x", "a/b", `a\b`, "a\nb", " a", "a ", ".hidden", strings.Repeat("a", 201)} {
		trefused(t, AccountAdd(ctxbg, name, "new@mox.example"), "account name")
	}
	trefused(t, AccountAdd(ctxbg, "two", "new@mox.example"), "already present")
	trefused(t, AccountAdd(ctxbg, "new", "mjl@mox.example"), "address not available")
	trefused(t, AccountAdd(ctxbg, "new", "new@unknown.example"), "address not available")
	trefused(t, AccountAdd(ctxbg, "new", "bad"), "")
	tcheck(t, os.MkdirAll(filepath.Join(dir, "data/accounts/leftover"), 0o700), "mkdir")
	trefused(t, AccountAdd(ctxbg, "leftover", "new@mox.example"), "already/still exists")

	tcheck(t, AccountAdd(ctxbg, "nëw", "new@mox.example"), "add account")
	if acc, ok := mox.Conf.Account("nëw"); !ok || acc.JunkMailbox == nil {
		t.Fatalf("new account: %v, %v", ok, acc)
	}
	tcheck(t, AccountRemove(ctxbg, "nëw"), "remove account")
	if _, ok := mox.Conf.Account("nëw"); ok {
		t.Fatalf("account still present")
	}
	trefused(t, AccountRemove(ctxbg, "nëw"), "")

	trefused(t, AccountSave(ctxbg, "unknown", func(acc *config.Account) {}), "account not present")
	trefused(t, AccountSave(ctxbg, "two", func(acc *config.Account) {
		acc.FullName = strings.Repeat("a", accountSettingsMax)
	}), "larger than maximum")
	tcheck(t, AccountSave(ctxbg, "two", func(acc *config.Account) { acc.FullName = "Two" }), "save account")
	if acc, _ := mox.Conf.Account("two"); acc.FullName != "Two" {
		t.Fatalf("full name not saved")
	}

	// A refused save changes nothing, also not in maps of the active config.
	err := AccountSave(ctxbg, "two", func(acc *config.Account) {
		acc.Destinations["two@mox.example"] = config.Destination{FullName: "Changed"}
		acc.RejectsMailbox = "Inbox"
	})
	if !errors.Is(err, mox.ErrConfig) {
		t.Fatalf("saving account with bad rejects mailbox: got %v, expected ErrConfig", err)
	}
	if acc, _ := mox.Conf.Account("two"); acc.Destinations["two@mox.example"].FullName != "" {
		t.Fatalf("active config changed by a refused save")
	}

	// A cleared mailbox regexp is no longer used.
	saveRegexp := func(s string) config.Account {
		t.Helper()
		tcheck(t, AccountSave(ctxbg, "two", func(acc *config.Account) { acc.AutomaticJunkFlags.JunkMailboxRegexp = s }), "save account")
		acc, _ := mox.Conf.Account("two")
		return acc
	}
	if acc := saveRegexp("^junk"); acc.JunkMailbox == nil {
		t.Fatalf("no junk mailbox regexp after saving it")
	}
	if acc := saveRegexp(""); acc.JunkMailbox != nil {
		t.Fatalf("junk mailbox regexp still used after clearing it")
	}
}

func TestAddresses(t *testing.T) {
	setup(t)
	log := mlog.New("admin", nil)

	trefused(t, AddressAdd(ctxbg, "mjl@mox.example", "two"), "address not available")
	trefused(t, AddressAdd(ctxbg, "x@mox.example", "unknown"), "account does not exist")
	trefused(t, AddressAdd(ctxbg, "x@unknown.example", "two"), "")
	trefused(t, AddressAdd(ctxbg, "@other.example", "two"), "")
	tcheck(t, AddressAdd(ctxbg, "@mox.example", "two"), "add catchall")
	tcheck(t, AddressAdd(ctxbg, "four@mox.example", "two"), "add address")

	trefused(t, AddressRemove(ctxbg, "bad"), "address does not exist")
	trefused(t, AddressRemove(ctxbg, "@unknown.example"), "address does not exist")
	// Not the catchall address, which mail for it goes to.
	trefused(t, AddressRemove(ctxbg, "unknown@mox.example"), "address does not exist")

	// A key logging in with an address keeps only that address from being removed:
	// only the localpart was compared.
	tpk := store.TLSPublicKey{Fingerprint: "fp", Name: "test", Type: "ecdsa-p256", CertDER: []byte{1}, Account: "mjl", LoginAddress: "mjl+x@mox.example"}
	tcheck(t, store.AuthDB.Insert(ctxbg, &tpk), "insert tls public key")
	trefused(t, AddressRemove(ctxbg, "mjl@mox.example"), "tls public key")
	tcheck(t, AddressRemove(ctxbg, "mjl@other.example"), "remove address with same localpart at other domain")
	tpk.LoginAddress = "any@other.example"
	tcheck(t, store.AuthDB.Update(ctxbg, &tpk), "update tls public key")
	trefused(t, AddressRemove(ctxbg, "@other.example"), "tls public key")
	tcheck(t, store.AuthDB.Delete(ctxbg, &tpk), "delete tls public key")
	tcheck(t, AddressRemove(ctxbg, "@other.example"), "remove catchall")

	// Members of aliases are removed, but not the last one.
	alias := xaddr(t, "list@mox.example")
	tcheck(t, AliasAdd(ctxbg, alias, config.Alias{Addresses: []string{"two@mox.example", "mjl@mox.example"}}), "add alias")
	tcheck(t, AddressRemove(ctxbg, "Two+x@mox.example"), "remove address, given with catchall separator")
	conf, _ := mox.Conf.Domain(dns.Domain{ASCII: "mox.example"})
	if l := conf.Aliases["list"].Addresses; !slices.Equal(l, []string{"mjl@mox.example"}) {
		t.Fatalf("alias members %v", l)
	}
	if acc, _ := mox.Conf.Account("two"); len(acc.FromIDLoginAddresses) != 0 || len(acc.Destinations) != 3 {
		t.Fatalf("account after removing address: %v", acc)
	}
	trefused(t, AddressRemove(ctxbg, "mjl@mox.example"), "last member of alias")

	// A message in the queue needs its sender address, unless there is a catchall
	// address.
	sender := xaddr(t, "three@mox.example").Path()
	msg, err := store.CreateMessageTemp(log, "admintest")
	tcheck(t, err, "temp message")
	defer store.CloseRemoveTempFile(log, msg, "message")
	_, err = msg.WriteString("From: <three@mox.example>\r\n\r\ntest\r\n")
	tcheck(t, err, "write message")
	size, err := msg.Seek(0, 1)
	tcheck(t, err, "message size")
	qm := queue.MakeMsg(sender, xaddr(t, "remote@remote.example").Path(), false, false, size, "<id@mox.example>", nil, nil, time.Now(), "test")
	tcheck(t, queue.Add(ctxbg, log, "two", msg, qm), "queue message")
	tcheck(t, AddressRemove(ctxbg, "three@mox.example"), "remove sender address with catchall")
	trefused(t, AddressRemove(ctxbg, "@mox.example"), "message delivery queue")
}

// TestClientConfigsPort checks the port of plain IMAP: it was the one of IMAPS.
func TestClientConfigsPort(t *testing.T) {
	setup(t)
	cc, err := ClientConfigsDomain(dns.Domain{ASCII: "mox.example"})
	tcheck(t, err, "client configs")
	if len(cc.Entries) != 1 || cc.Entries[0].Protocol != "IMAP" || cc.Entries[0].Port != 1143 {
		t.Fatalf("got %v, expected imap at port 1143", cc.Entries)
	}
}

// Removing an account drops what it has in the queue, but not if it is refused.
func TestAccountRemoveQueue(t *testing.T) {
	setup(t)
	defer store.Switchboard()()

	check := func(account string, exp int) {
		t.Helper()
		msgs, err := queue.List(ctxbg, queue.Filter{Account: account}, queue.Sort{})
		tcheck(t, err, "list queue")
		sups, err := queue.SuppressionList(ctxbg, account)
		tcheck(t, err, "list suppressions")
		rules, err := queue.HoldRuleList(ctxbg)
		tcheck(t, err, "list hold rules")
		rules = slices.DeleteFunc(rules, func(hr queue.HoldRule) bool { return hr.Account != account })
		if len(msgs) != exp || len(sups) != exp || len(rules) != exp {
			t.Fatalf("account %s has %d queued messages, %d suppressions and %d hold rules, expected %d", account, len(msgs), len(sups), len(rules), exp)
		}
	}

	const msg = "Subject: test\r\n\r\ntest\r\n"
	f, err := store.CreateMessageTemp(pkglog, "accountremove")
	tcheck(t, err, "create message")
	defer store.CloseRemoveTempFile(pkglog, f, "message")
	_, err = f.Write([]byte(msg))
	tcheck(t, err, "write message")
	rcpt := xaddr(t, "x@remote.example").Path()
	for _, account := range []string{"mjl", "two"} {
		qm := queue.MakeMsg(xaddr(t, account+"@mox.example").Path(), rcpt, false, false, int64(len(msg)), "<"+account+"@localhost>", nil, nil, time.Now().Add(time.Hour), "test")
		tcheck(t, queue.Add(ctxbg, pkglog, account, f, qm), "queue message")
		// With an IP, which cannot be parsed as an address again.
		suppressed := smtp.Path{Localpart: "x", IPDomain: dns.IPDomain{IP: net.ParseIP("192.0.2.1")}}
		tcheck(t, queue.SuppressionAdd(ctxbg, suppressed, &webapi.Suppression{Account: account, Manual: true}), "add suppression")
		_, err := queue.HoldRuleAdd(ctxbg, pkglog, queue.HoldRule{Account: account})
		tcheck(t, err, "add hold rule")
		tcheck(t, queue.DB.Insert(ctxbg, &queue.Hook{Account: account, URL: "http://localhost/", NextAttempt: time.Now().Add(time.Hour)}), "queue webhook")
	}

	ended := map[string]bool{}
	for _, account := range []string{"mjl", "two"} {
		defer store.LiveLoginAdd(account, time.Now(), true, 0, "", "", func() { ended[account] = true })()
	}

	if err := AccountRemove(ctxbg, "mjl"); !errors.Is(err, mox.ErrConfig) {
		t.Fatalf("removing postmaster account: got error %v, expected ErrConfig", err)
	}
	check("mjl", 1)
	tcheck(t, AccountRemove(ctxbg, "two"), "remove account")
	check("two", 0)
	if ended["mjl"] || !ended["two"] {
		t.Fatalf("ended logins of accounts %v, expected only two", ended)
	}
	retired, err := queue.RetiredList(ctxbg, queue.RetiredFilter{Account: "two"}, queue.RetiredSort{})
	tcheck(t, err, "list retired messages")
	hooks, err := queue.HookList(ctxbg, queue.HookFilter{Account: "two"}, queue.HookSort{})
	tcheck(t, err, "list webhooks")
	hooksRetired, err := queue.HookRetiredList(ctxbg, queue.HookRetiredFilter{Account: "two"}, queue.HookRetiredSort{})
	tcheck(t, err, "list retired webhooks")
	if len(retired) != 0 || len(hooks) != 0 || len(hooksRetired) != 0 {
		t.Fatalf("removed account still has %d retired messages, %d webhooks and %d retired webhooks", len(retired), len(hooks), len(hooksRetired))
	}
	check("mjl", 1)
}

// The admin page reads the lifetime of a selector back from the config: Go's
// "72h0m0s" made it refuse to save the domain's DKIM settings.
func TestDKIMAddExpiration(t *testing.T) {
	setup(t)
	dom := dns.Domain{ASCII: "mox.example"}
	for sel, exp := range map[string]string{"h": "72h", "m": "90m", "hm": "1h30m", "s": "45s", "zero": "0s"} {
		lifetime, err := time.ParseDuration(exp)
		tcheck(t, err, "parse duration")
		if exp == "90m" {
			exp = "1h30m"
		}
		tcheck(t, DKIMAdd(ctxbg, dom, dns.Domain{ASCII: sel}, "ed25519", "sha256", true, true, true, nil, lifetime), "add selector")
		conf, _ := mox.Conf.Domain(dom)
		if got := conf.DKIM.Selectors[sel]; got.Expiration != exp || got.ExpirationSeconds != int(lifetime/time.Second) {
			t.Fatalf("lifetime %v stored as %q, %d seconds, expected %q", lifetime, got.Expiration, got.ExpirationSeconds, exp)
		}
	}
}
