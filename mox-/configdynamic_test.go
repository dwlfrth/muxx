package mox

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/mjl-/autocert"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
)

// loadTestConfig loads a config with all kinds of settings in a temporary directory.
func loadTestConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	key, err := os.ReadFile("../testdata/webmail/testsel.rsakey.pkcs8.pem")
	tcheck(t, err, "read key")
	for name, data := range map[string]string{
		"key.pem": string(key),
		"mox.conf": `DataDir: data
User: 1000
LogLevel: error
Hostname: mox.example
Listeners:
	local:
		IPs:
			- 127.0.0.1
		WebserverHTTP:
			Enabled: true
Transports:
	direct:
		Direct:
			DisableIPv6: true
Postmaster:
	Account: mjl
	Mailbox: postmaster
`,
		"domains.conf": `Domains:
	mox.example:
		LocalpartCatchallSeparators:
			- +
		DKIM:
			Selectors:
				testsel:
					PrivateKeyFile: key.pem
			Sign:
				- testsel
		DMARC:
			Localpart: dmarc
			Account: mjl
			Mailbox: DMARC
		Aliases:
			list:
				Addresses:
					- mjl@mox.example
					- other@mox.example
Accounts:
	mjl:
		Domain: mox.example
		Destinations:
			mjl@mox.example:
				Rulesets:
					-
						HeadersRegexp:
							subject: test
						Mailbox: Test
		AutomaticJunkFlags:
			Enabled: true
			JunkMailboxRegexp: ^junk
	other:
		Domain: mox.example
		Destinations:
			other@mox.example: nil
WebDomainRedirects:
	from.example: mox.example
WebHandlers:
	-
		LogName: redir
		Domain: mox.example
		PathRegexp: ^/
		WebRedirect:
			BaseURL: https://www.example
Routes:
	-
		Transport: direct
`,
	} {
		tcheck(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600), "write config")
	}
	s, d := ConfigStaticPath, ConfigDynamicPath
	t.Cleanup(func() { ConfigStaticPath, ConfigDynamicPath = s, d })
	ConfigStaticPath = filepath.Join(dir, "mox.conf")
	ConfigDynamicPath = filepath.Join(dir, "domains.conf")
	MustLoadConfig(true, false)
}

// changeAll changes everything maps, slices and pointers of the config refer to.
func changeAll(d *config.Dynamic) {
	acc := d.Accounts["mjl"]
	acc.Destinations["mjl@mox.example"].Rulesets[0].Mailbox = "Changed"
	acc.Destinations["mjl@mox.example"].Rulesets[0].HeadersRegexp["subject"] = "changed"
	acc.Destinations["new@mox.example"] = config.Destination{}
	delete(d.Accounts, "other")
	dom := d.Domains["mox.example"]
	dom.LocalpartCatchallSeparators[0] = "-"
	dom.LocalpartCatchallSeparatorsEffective[0] = "-"
	dom.DMARC.Mailbox = "Changed"
	dom.DKIM.Selectors["new"] = config.Selector{}
	dom.DKIM.Sign[0] = "new"
	dom.Aliases["list"].Addresses[0] = "changed@mox.example"
	dom.Aliases["list"].ParsedAddresses[0].AccountName = "changed"
	d.WebDomainRedirects["new.example"] = "mox.example"
	d.WebHandlers[0].WebRedirect.BaseURL = "https://changed.example"
	d.WebHandlers[0].LogName = "changed"
	d.Routes[0].Transport = "changed"
}

// TestDynamicSaveCopy checks that modifying the config in a save never changes the
// active config: a refused save left its changes active, and other goroutines read
// the maps being changed.
func TestDynamicSaveCopy(t *testing.T) {
	loadTestConfig(t)
	log := mlog.New("mox", nil)
	before := Conf.DynamicConfig()
	want := copyConfig(before, true)

	errStop := errors.New("stop")
	modifies := map[string]func(d *config.Dynamic) error{
		"error": func(d *config.Dynamic) error {
			changeAll(d)
			return errStop
		},
		"invalid": func(d *config.Dynamic) error {
			changeAll(d)
			return nil
		},
		"panic": func(d *config.Dynamic) error {
			changeAll(d)
			panic(errStop)
		},
	}
	for name, modify := range modifies {
		func() {
			defer func() {
				if x := recover(); x != nil && x != errStop {
					panic(x)
				}
			}()
			if err := Conf.DynamicSave(context.Background(), log, modify); err == nil {
				t.Fatalf("%s: save succeeded", name)
			}
		}()
		if !reflect.DeepEqual(before, want) || !reflect.DeepEqual(Conf.DynamicConfig(), want) {
			t.Fatalf("%s: active config changed by a refused save", name)
		}
	}

	// With readers during saves, for the race detector.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	stopReaders := sync.OnceFunc(func() {
		close(stop)
		wg.Wait()
	})
	defer stopReaders()
	for range 2 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, acc := range Conf.DynamicConfig().Accounts {
					for _, dest := range acc.Destinations {
						for _, rs := range dest.Rulesets {
							_ = rs.HeadersRegexp["subject"]
						}
					}
				}
			}
		})
	}
	for i := range 20 {
		err := Conf.DynamicSave(context.Background(), log, func(d *config.Dynamic) error {
			d.Accounts["mjl"].Destinations["mjl@mox.example"].Rulesets[0].HeadersRegexp["subject"] = strings.Repeat("a", i+1)
			return nil
		})
		tcheck(t, err, "save")
	}
	stopReaders()
	if !reflect.DeepEqual(before, want) {
		t.Fatalf("earlier returned config changed by a save")
	}
}

// TestDynamicSaveDerived checks that the config after a save is that of loading the
// written file: a mailbox regexp that was cleared kept being used until a restart.
func TestDynamicSaveDerived(t *testing.T) {
	loadTestConfig(t)
	log := mlog.New("mox", nil)
	if acc, _ := Conf.Account("mjl"); acc.JunkMailbox == nil {
		t.Fatalf("no junk mailbox regexp")
	}
	err := Conf.DynamicSave(context.Background(), log, func(d *config.Dynamic) error {
		acc := d.Accounts["mjl"]
		acc.AutomaticJunkFlags.JunkMailboxRegexp = ""
		d.Accounts["mjl"] = acc
		return nil
	})
	tcheck(t, err, "save")
	if acc, _ := Conf.Account("mjl"); acc.JunkMailbox != nil {
		t.Fatalf("junk mailbox regexp still used after clearing it")
	}
	loaded, errs := ParseConfig(context.Background(), log, ConfigStaticPath, true, false, false)
	if len(errs) > 0 {
		t.Fatalf("loading written config: %v", errs)
	}
	if !reflect.DeepEqual(Conf.DynamicConfig(), loaded.Dynamic) {
		t.Fatalf("active config differs from written config\ngot: %#v\nexpected: %#v", Conf.DynamicConfig(), loaded.Dynamic)
	}
	if !reflect.DeepEqual(Conf.AccountDestinationsLocked, loaded.AccountDestinationsLocked) || !reflect.DeepEqual(Conf.aliases, loaded.aliases) {
		t.Fatalf("active addresses differ from written config")
	}
}

// TestDynamicRefused checks settings that are refused, and that errors do not
// quote URLs, which can have credentials.
func TestDynamicRefused(t *testing.T) {
	loadTestConfig(t)
	log := mlog.New("mox", nil)

	domain := func(fn func(d *config.Domain)) func(d *config.Dynamic) {
		return func(d *config.Dynamic) {
			dom := d.Domains["mox.example"]
			fn(&dom)
			d.Domains["mox.example"] = dom
		}
	}
	account := func(fn func(a *config.Account)) func(d *config.Dynamic) {
		return func(d *config.Dynamic) {
			acc := d.Accounts["mjl"]
			fn(&acc)
			d.Accounts["mjl"] = acc
		}
	}
	const badURL = "http://user:secret@host.example:bad/"
	tests := []struct {
		exp    string
		modify func(d *config.Dynamic)
	}{
		{"empty localpart catchall separator", domain(func(d *config.Domain) { d.LocalpartCatchallSeparators = []string{""} })},
		{"must not be negative", domain(func(d *config.Domain) {
			sel := d.DKIM.Selectors["testsel"]
			sel.Expiration = "-1h"
			d.DKIM.Selectors["testsel"] = sel
		})},
		{"unknown selector", domain(func(d *config.Domain) { d.DKIM.Sign = []string{"other"} })},
		{"account \"unknown\" does not exist", domain(func(d *config.Domain) { d.DMARC.Account = "unknown" })},
		{"non-existent address", domain(func(d *config.Domain) {
			a := d.Aliases["list"]
			a.Addresses = []string{"unknown@mox.example"}
			d.Aliases["list"] = a
		})},
		{"incoming hook url", account(func(a *config.Account) { a.IncomingWebhook = &config.IncomingWebhook{URL: badURL} })},
		{"outgoing hook url", account(func(a *config.Account) { a.OutgoingWebhook = &config.OutgoingWebhook{URL: badURL} })},
		{"scheme must be http", account(func(a *config.Account) {
			a.IncomingWebhook = &config.IncomingWebhook{URL: "ftp://user:secret@host.example/"}
		})},
		{"JunkMailboxRegexp", account(func(a *config.Account) { a.AutomaticJunkFlags.JunkMailboxRegexp = "(" })},
		{"redirect: parsing BaseURL", func(d *config.Dynamic) { d.WebHandlers[0].WebRedirect.BaseURL = badURL }},
		{"forward", func(d *config.Dynamic) {
			d.WebHandlers[0].WebRedirect = nil
			d.WebHandlers[0].WebForward = &config.WebForward{URL: badURL}
		}},
		{"base path", func(d *config.Dynamic) {
			d.WebHandlers[0].WebRedirect = nil
			d.WebHandlers[0].WebInternal = &config.WebInternal{BasePath: "", Service: "admin"}
		}},
		{"unknown service", func(d *config.Dynamic) {
			d.WebHandlers[0].WebRedirect = nil
			d.WebHandlers[0].WebInternal = &config.WebInternal{BasePath: "/x/", Service: "bogus"}
		}},
	}
	for _, tc := range tests {
		err := Conf.DynamicSave(context.Background(), log, func(d *config.Dynamic) error {
			tc.modify(d)
			return nil
		})
		if !errors.Is(err, ErrConfig) || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.exp)) || strings.Contains(err.Error(), "secret") {
			t.Errorf("got error %v, expected ErrConfig with %q, without password", err, tc.exp)
		}
	}
}

// TestACMEHostPrivateKey checks that a listener's own host private key is used for
// its host name: only the keys of listeners with the global host name were.
func TestACMEHostPrivateKey(t *testing.T) {
	newKey := func() crypto.Signer {
		k, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
		tcheck(t, err, "generate key")
		return k
	}
	global := dns.Domain{ASCII: "mox.example"}
	own := dns.Domain{ASCII: "own.example"}
	listener := func(host dns.Domain, acme string, key crypto.Signer) config.Listener {
		return config.Listener{HostnameDomain: host, TLS: &config.TLS{ACME: acme, HostPrivateECDSAP256Keys: []crypto.Signer{key}}}
	}
	ownKey, publicKey, otherKey := newKey(), newKey(), newKey()
	c := &config.Static{HostnameDomain: global, Listeners: map[string]config.Listener{
		"own":    listener(own, "le", ownKey),
		"public": listener(dns.Domain{}, "le", publicKey),
		"other":  listener(dns.Domain{ASCII: "z.example"}, "other", otherKey),
		"plain":  {},
	}}
	for _, tc := range []struct {
		acme, host string
		keyType    autocert.KeyType
		exp        crypto.Signer
	}{
		{"le", "own.example", autocert.KeyECDSAP256, ownKey},
		{"le", "mox.example", autocert.KeyECDSAP256, publicKey},
		{"other", "mox.example", autocert.KeyECDSAP256, otherKey},
		{"le", "autoconfig.mox.example", autocert.KeyECDSAP256, nil},
		{"le", "own.example", autocert.KeyRSA2048, nil},
	} {
		if got := acmeHostPrivateKey(c, tc.acme, tc.host, tc.keyType); got != tc.exp {
			t.Errorf("key for %v: got %v, expected %v", tc, got, tc.exp)
		}
	}
}

// A FromIDLoginAddresses address must be one of the account's own, in whichever
// order the accounts are prepared.
func TestFromIDLoginAddressOwnAccount(t *testing.T) {
	loadTestConfig(t) // For the static config.
	log := mlog.New("mox", nil)
	p := filepath.Join(t.TempDir(), "domains.conf")

	check := func(dests, fromid string, expOK bool) {
		t.Helper()
		conf := `Domains:
	mox.example:
		LocalpartCatchallSeparators:
			- +
Accounts:
	mjl:
		Domain: mox.example
		Destinations:
			mjl@mox.example: nil
	a:
		Domain: mox.example
		Destinations:
			` + dests + `: nil
		FromIDLoginAddresses:
			- ` + fromid + `
	b:
		Domain: mox.example
		Destinations:
			b@mox.example: nil
`
		tcheck(t, os.WriteFile(p, []byte(conf), 0o600), "write config")
		// Accounts are prepared in map order: many runs see both orders.
		for range 100 {
			_, _, _, _, errs := ParseDynamicConfig(log, p, Conf.Static)
			if (len(errs) == 0) != expOK {
				t.Fatalf("destination %s, fromid login address %s: got errors %v, expected ok %v", dests, fromid, errs, expOK)
			}
		}
	}
	check("a@mox.example", "a@mox.example", true)
	check("@mox.example", "other@mox.example", true)
	check("a@mox.example", "nobody@mox.example", false)
	check("a@mox.example", "b@mox.example", false)
}
