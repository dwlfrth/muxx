package queue

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/mox-"
)

// Webhooks to internal addresses are refused, unless the host is listed in
// WebhookInternalHosts: account users set their own webhook URLs.
func TestHookInternal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	origHosts := mox.Conf.Static.WebhookInternalHosts
	defer func() { mox.Conf.Static.WebhookInternalHosts = origHosts }()

	mox.Conf.Static.WebhookInternalHosts = nil
	if _, _, err := HookPost(ctxbg, pkglog, 1, 1, srv.URL, "", "{}"); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Fatalf("webhook to %s: got err %v, expected internal address refused", srv.URL, err)
	}
	// By name too: localhost resolves to an internal address.
	localhostURL := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	if _, _, err := HookPost(ctxbg, pkglog, 1, 1, localhostURL, "", "{}"); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Fatalf("webhook to %s: got err %v, expected internal address refused", localhostURL, err)
	}

	mox.Conf.Static.WebhookInternalHosts = []string{"127.0.0.1"}
	if _, _, err := HookPost(ctxbg, pkglog, 1, 1, srv.URL, "", "{}"); err != nil {
		t.Fatalf("webhook to listed host %s: %v", srv.URL, err)
	}

	// Listed with port: only that port is open.
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	mox.Conf.Static.WebhookInternalHosts = []string{hostPort}
	hookClient.CloseIdleConnections()
	if _, _, err := HookPost(ctxbg, pkglog, 1, 1, srv.URL, "", "{}"); err != nil {
		t.Fatalf("webhook to listed host and port %s: %v", hostPort, err)
	}
	mox.Conf.Static.WebhookInternalHosts = []string{"127.0.0.1:1"}
	hookClient.CloseIdleConnections() // The check is on connecting.
	if _, _, err := HookPost(ctxbg, pkglog, 1, 1, srv.URL, "", "{}"); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Fatalf("webhook to %s with other port listed: got err %v, expected internal address refused", srv.URL, err)
	}

	for _, s := range []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "fd00::1", "169.254.169.254", "fe80::1", "0.0.0.0", "::", "100.64.0.1", "::ffff:127.0.0.1", "224.0.0.1"} {
		if !hookInternalAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s not internal, expected internal", s)
		}
	}
	for _, s := range []string{"192.0.2.1", "2001:db8::1", "8.8.8.8", "100.128.0.1"} {
		if hookInternalAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s internal, expected not internal", s)
		}
	}
}
