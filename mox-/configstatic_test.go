package mox

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/smtp"
)

// Certificates, host keys, ACME and the minimum TLS version in a listener's TLS
// section.
func TestConfigListenerTLS(t *testing.T) {
	orig := FilesImmediate
	defer func() { FilesImmediate = orig }()
	FilesImmediate = true
	dir := t.TempDir()
	write := func(name, typ string, buf []byte) {
		t.Helper()
		err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: buf}), 0600)
		tcheck(t, err, "write file")
	}
	pkcs8 := func(name string, key crypto.Signer) {
		t.Helper()
		buf, err := x509.MarshalPKCS8PrivateKey(key)
		tcheck(t, err, "marshal key")
		write(name, "PRIVATE KEY", buf)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	tcheck(t, err, "generate key")
	p384, err := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	tcheck(t, err, "generate key")
	rsa2048, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	tcheck(t, err, "generate key")
	_, ed, err := ed25519.GenerateKey(cryptorand.Reader)
	tcheck(t, err, "generate key")
	pkcs8("p256.pem", p256)
	pkcs8("p384.pem", p384)
	pkcs8("ed25519.pem", ed)
	write("rsa.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa2048))
	sec1, err := x509.MarshalECPrivateKey(p256)
	tcheck(t, err, "marshal key")
	write("sec1.pem", "EC PRIVATE KEY", sec1)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"mox.example"}, NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(cryptorand.Reader, template, template, p256.Public(), p256)
	tcheck(t, err, "make certificate")
	write("cert.pem", "CERTIFICATE", cert)
	tcheck(t, os.WriteFile(filepath.Join(dir, "notpem.pem"), []byte("secret text"), 0600), "write")

	listener := func(tlsLines string) string {
		return `Listeners:
	public:
		IPs:
			- 127.0.0.1
		TLS:
` + tlsLines + `		SMTP:
			Enabled: true
`
	}
	const keyCerts = `			KeyCerts:
				-
					CertFile: cert.pem
					KeyFile: p256.pem
`
	const acme = `ACME:
	le:
		DirectoryURL: https://acme.example/dir
		ContactEmail: mjl@mox.example
`
	path := filepath.Join(dir, "mox.conf")
	parse := func(extra string) (*config.Static, string) {
		t.Helper()
		conf := "DataDir: data\nUser: 1000\nLogLevel: error\nHostname: mox.example\nPostmaster:\n\tAccount: mjl\n\tMailbox: postmaster\n" + extra
		tcheck(t, os.WriteFile(path, []byte(conf), 0600), "write config")
		tcheck(t, os.WriteFile(filepath.Join(dir, "domains.conf"), []byte("Domains:\n\tmox.example: nil\nAccounts:\n\tmjl:\n\t\tDomain: mox.example\n\t\tDestinations:\n\t\t\tmjl@mox.example: nil\n"), 0600), "write config")
		c, errs := ParseConfig(context.Background(), mlog.New("test", nil), path, true, true, false)
		var l []string
		for _, err := range errs {
			l = append(l, err.Error())
		}
		if len(errs) > 0 {
			return nil, strings.Join(l, "; ")
		}
		return &c.Static, ""
	}

	for _, tc := range []struct{ conf, exp string }{
		{listener("			ACME: le\n"), "unknown ACME provider"},
		{acme + listener("			ACME: le\n"+keyCerts), "cannot have ACME and static"},
		{listener("			MinVersion: TLSv1.3\n"), "without ACME and without static keys"},
		{listener(keyCerts + "			MinVersion: TLSv9\n"), "unknown TLS minimum version"},
		{listener(strings.Replace(keyCerts, "p256.pem", "missing.pem", 1)), "reading tls key"},
		{listener(strings.Replace(keyCerts, "p256.pem", "rsa.pem", 1)), "parsing x509 key pair"},
		{listener(keyCerts + "			HostPrivateKeyFiles:\n				- notpem.pem\n"), "no pem block"},
		{listener(keyCerts + "			HostPrivateKeyFiles:\n				- cert.pem\n"), "unknown pem type"},
		{"Transports:\n	f:\n		Fail:\n			SMTPCode: 250\n" + listener(keyCerts), "must be 4xx or 5xx"},
	} {
		if _, s := parse(tc.conf); !strings.Contains(s, tc.exp) || strings.Contains(s, "secret") {
			t.Errorf("got errors %q, expected %q, without data from the file", s, tc.exp)
		}
	}

	// Keys of other types are ignored, with an error in the log.
	c, s := parse("Transports:\n	f:\n		Fail:\n			SMTPCode: 451\n" + listener(keyCerts+"			HostPrivateKeyFiles:\n				- p256.pem\n				- sec1.pem\n				- rsa.pem\n				- p384.pem\n				- ed25519.pem\n"))
	if s != "" {
		t.Fatalf("errors parsing valid config: %s", s)
	}
	l := c.Listeners["public"].TLS
	if len(l.Config.Certificates) != 1 || l.Config.MinVersion != tls.VersionTLS12 || l.ConfigFallback.MinVersion != tls.VersionTLS12 {
		t.Fatalf("got tls config %v, expected one certificate and minimum TLS 1.2", l.Config)
	}
	if len(l.HostPrivateECDSAP256Keys) != 2 || len(l.HostPrivateRSA2048Keys) != 1 {
		t.Fatalf("got %d ecdsa and %d rsa host keys, expected 2 and 1", len(l.HostPrivateECDSAP256Keys), len(l.HostPrivateRSA2048Keys))
	}
	if f := c.Transports["f"].Fail; f.Code != 451 || f.Message == "" {
		t.Fatalf("got fail transport %v", f)
	}

	c, s = parse("Transports:\n	f:\n		Fail:\n			SMTPMessage: no\n" + acme + listener("			ACME: le\n			MinVersion: TLSv1.3\n"))
	if s != "" {
		t.Fatalf("errors parsing valid config: %s", s)
	}
	if v := c.Listeners["public"].TLS.Config.MinVersion; v != tls.VersionTLS13 {
		t.Fatalf("got minimum version %x, expected TLS 1.3", v)
	}
	if f := c.Transports["f"].Fail; f.Code != smtp.C554TransactionFailed || f.Message != "no" {
		t.Fatalf("got fail transport %v", f)
	}
}
