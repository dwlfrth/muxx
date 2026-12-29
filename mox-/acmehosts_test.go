package mox

import (
	"context"
	"crypto"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/mjl-/autocert"

	"github.com/dwlfrth/muxx/autotls"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
)

// External MX domains have no autoconfig DNS records, so no TLS certificate is
// requested for their autoconfig host name.
func TestAllowACMEHostsExternalMX(t *testing.T) {
	log := mlog.New("mox", nil)
	shutdown := make(chan struct{})
	defer close(shutdown)
	getPrivateKey := func(host string, keyType autocert.KeyType) (crypto.Signer, error) {
		return nil, fmt.Errorf("not used")
	}
	m, err := autotls.Load(log, "test", t.TempDir(), "mox@localhost", "https://localhost/", 0, "", nil, getPrivateKey, true, shutdown)
	if err != nil {
		t.Fatalf("load acme manager: %v", err)
	}

	var l config.Listener
	l.TLS = &config.TLS{ACME: "test"}
	l.AutoconfigHTTPS.Enabled = true
	c := &Config{
		Static: config.Static{
			HostnameDomain: dns.Domain{ASCII: "mail.mox.example"},
			Listeners:      map[string]config.Listener{"public": l},
			ACME:           map[string]config.ACME{"test": {Manager: m}},
		},
		Dynamic: config.Dynamic{
			Domains: map[string]config.Domain{
				"receive.example":    {Domain: dns.Domain{ASCII: "receive.example"}},
				"externalmx.example": {Domain: dns.Domain{ASCII: "externalmx.example"}, ExternalMX: true},
			},
		},
	}
	c.allowACMEHosts(log, false)

	hosts := map[string]bool{}
	for _, d := range m.Hostnames() {
		hosts[d.ASCII] = true
	}
	if !hosts["autoconfig.receive.example"] {
		t.Fatalf("missing autoconfig host for regular domain, got %v", hosts)
	}
	if hosts["autoconfig.externalmx.example"] {
		t.Fatalf("got autoconfig host for external MX domain: %v", hosts)
	}
}

// The configured time to renew a certificate before it expires reaches the ACME
// manager: the option was documented, but not used.
func TestACMERenewBefore(t *testing.T) {
	var conf Config
	conf.Static.LogLevel = "info"
	conf.Static.DataDir = t.TempDir()
	conf.Static.ACME = map[string]config.ACME{
		"test": {DirectoryURL: "https://localhost/", ContactEmail: "mox@localhost", RenewBefore: 240 * time.Hour},
	}
	origShutdown := Shutdown
	var cancel func()
	Shutdown, cancel = context.WithCancel(context.Background())
	defer func() {
		cancel()
		Shutdown = origShutdown
	}()

	// The config is not complete, only the ACME manager matters here.
	PrepareStaticConfig(mlog.New("mox", nil), filepath.Join(t.TempDir(), "muxx.conf"), &conf, false, false)
	m := conf.Static.ACME["test"].Manager
	if m == nil {
		t.Fatalf("no acme manager")
	}
	if got := m.Manager.RenewBefore; got != 240*time.Hour {
		t.Fatalf("got RenewBefore %v, expected 240h", got)
	}
}
