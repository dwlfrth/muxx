package autotls

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/mjl-/autocert"
	dto "github.com/prometheus/client_model/go"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
)

func TestAutotls(t *testing.T) {
	log := mlog.New("autotls", nil)
	os.RemoveAll("../testdata/autotls")
	os.MkdirAll("../testdata/autotls", 0770)

	shutdown := make(chan struct{})

	getPrivateKey := func(host string, keyType autocert.KeyType) (crypto.Signer, error) {
		return nil, fmt.Errorf("not used")
	}
	m, err := Load(log, "test", "../testdata/autotls", "mox@localhost", "https://localhost/", 0, "", nil, getPrivateKey, true, shutdown)
	if err != nil {
		t.Fatalf("load manager: %v", err)
	}
	l := m.Hostnames()
	if len(l) != 0 {
		t.Fatalf("hostnames, got %v, expected empty list", l)
	}
	if err := m.HostPolicy(context.Background(), "mox.example"); err == nil || !errors.Is(err, errHostNotAllowed) {
		t.Fatalf("hostpolicy, got err %v, expected errHostNotAllowed", err)
	}
	m.SetAllowedHostnames(log, dns.MockResolver{}, map[dns.Domain]struct{}{{ASCII: "mox.example"}: {}}, nil, false)
	l = m.Hostnames()
	if !reflect.DeepEqual(l, []dns.Domain{{ASCII: "mox.example"}}) {
		t.Fatalf("hostnames, got %v, expected single mox.example", l)
	}
	if err := m.HostPolicy(context.Background(), "mox.example"); err != nil {
		t.Fatalf("hostpolicy, got err %v, expected no error", err)
	}
	if err := m.HostPolicy(context.Background(), "mox.example:80"); err != nil {
		t.Fatalf("hostpolicy, got err %v, expected no error", err)
	}
	if err := m.HostPolicy(context.Background(), "other.mox.example"); err == nil || !errors.Is(err, errHostNotAllowed) {
		t.Fatalf("hostpolicy, got err %v, expected errHostNotAllowed", err)
	}

	ctx := context.Background()
	cache := m.Manager.Cache
	if _, err := cache.Get(ctx, "mox.example"); err == nil || !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("cache get for absent entry: got err %v, expected autocert.ErrCacheMiss", err)
	}
	if err := cache.Put(ctx, "mox.example", []byte("test")); err != nil {
		t.Fatalf("cache put for absent entry: got err %v, expected error", err)
	}
	if data, err := cache.Get(ctx, "mox.example"); err != nil || string(data) != "test" {
		t.Fatalf("cache get: got err %v data %q, expected nil, 'test'", err, data)
	}
	if err := cache.Put(ctx, "mox.example", []byte("test2")); err != nil {
		t.Fatalf("cache put for absent entry: got err %v, expected error", err)
	}
	if data, err := cache.Get(ctx, "mox.example"); err != nil || string(data) != "test2" {
		t.Fatalf("cache get: got err %v data %q, expected nil, 'test2'", err, data)
	}
	if err := cache.Delete(ctx, "mox.example"); err != nil {
		t.Fatalf("cache delete: got err %v, expected no error", err)
	}
	if _, err := cache.Get(ctx, "mox.example"); err == nil || !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("cache get for absent entry: got err %v, expected autocert.ErrCacheMiss", err)
	}

	testGetCertificate(t, m)

	close(shutdown)
	if err := m.HostPolicy(context.Background(), "mox.example"); err == nil {
		t.Fatalf("hostpolicy, got err %v, expected error due to shutdown", err)
	}

	key0 := m.Manager.Client.Key

	m, err = Load(log, "test", "../testdata/autotls", "mox@localhost", "https://localhost/", 0, "", nil, getPrivateKey, true, shutdown)
	if err != nil {
		t.Fatalf("load manager again: %v", err)
	}
	if !reflect.DeepEqual(m.Manager.Client.Key, key0) {
		t.Fatalf("private key changed after reload")
	}
	m.shutdown = make(chan struct{})
	m.SetAllowedHostnames(log, dns.MockResolver{}, map[dns.Domain]struct{}{{ASCII: "mox.example"}: {}}, nil, false)
	if err := m.HostPolicy(context.Background(), "mox.example"); err != nil {
		t.Fatalf("hostpolicy, got err %v, expected no error", err)
	}

	m2, err := Load(log, "test2", "../testdata/autotls", "mox@localhost", "https://localhost/", 0, "", nil, nil, true, shutdown)
	if err != nil {
		t.Fatalf("load another manager: %v", err)
	}
	if reflect.DeepEqual(m.Manager.Client.Key, m2.Manager.Client.Key) {
		t.Fatalf("private key reused between managers")
	}

	// Only remove in case of success.
	os.RemoveAll("../testdata/autotls")
}

// testGetCertificate checks which names get a certificate, m allows mox.example. A
// name we don't serve must not reach autocert: its error was logged and counted as
// a failed certificate request, for names made up by clients.
func testGetCertificate(t *testing.T, m *Manager) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotAfter: time.Now().Add(1000 * time.Hour)}
	certDER, err := x509.CreateCertificate(cryptorand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key}
	host := dns.Domain{ASCII: "example.com"}
	m.SetAllowedHostnames(mlog.New("autotls", nil), dns.MockResolver{}, map[dns.Domain]struct{}{host: {}}, nil, false)
	ctx := context.Background()
	if avail, err := m.CertAvailable(ctx, mlog.New("autotls", nil), host); err != nil || avail {
		t.Fatalf("certificate available %v, err %v, expected not available", avail, err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})...)
	if err := m.Manager.Cache.Put(ctx, host.ASCII, data); err != nil {
		t.Fatalf("put certificate: %v", err)
	}
	if avail, err := m.CertAvailable(ctx, mlog.New("autotls", nil), host); err != nil || !avail {
		t.Fatalf("certificate available %v, err %v, expected available", avail, err)
	}

	errorCount := func() float64 {
		var c dto.Metric
		if err := metricCertRequestErrors.Write(&c); err != nil {
			t.Fatalf("read metric: %v", err)
		}
		return c.GetCounter().GetValue()
	}
	before := errorCount()

	// From an actual connection, for the fields we cannot set.
	var clientHello *tls.ClientHelloInfo
	cconn, sconn := net.Pipe()
	defer cconn.Close()
	defer sconn.Close()
	go tls.Client(cconn, &tls.Config{InsecureSkipVerify: true}).Handshake()
	err = tls.Server(sconn, &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		clientHello = hello
		return &cert, nil
	}}).Handshake()
	if err != nil {
		t.Fatalf("tls handshake: %v", err)
	}

	test := func(name string, fallbackNoSNI, fallbackUnknownSNI, expCert bool) {
		t.Helper()
		hello := *clientHello
		hello.ServerName = name
		got, err := m.TLSConfig(host, fallbackNoSNI, fallbackUnknownSNI).GetCertificate(&hello)
		if err != nil || (got != nil) != expCert {
			t.Fatalf("name %q: got certificate %v, err %v, expected certificate %v", name, got != nil, err, expCert)
		}
	}
	test("example.com", false, false, true)
	test("EXAMPLE.com", false, false, true)
	test("", false, true, false)
	test("", true, false, true)
	for _, name := range []string{"other.example", "443", "10.0.0.1", "::1", "a..b", "a_b/../c.example", "\xff.example", "xn--a.example"} {
		test(name, true, false, false)
		test(name, false, true, true)
	}

	hello := *clientHello
	hello.ServerName = "example.com"
	hello.SupportedProtos = []string{acme.ALPNProto}
	if _, err := m.ACMETLSConfig.GetCertificate(&hello); err == nil {
		t.Fatalf("got certificate for challenge that isn't pending")
	}
	if n := errorCount() - before; n != 0 {
		t.Fatalf("%v failed certificate requests counted, expected none", n)
	}
}
