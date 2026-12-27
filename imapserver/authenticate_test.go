package imapserver

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/imapclient"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

func TestAuthenticateLogin(t *testing.T) {
	// NFD username and PRECIS-cleaned password.
	tc := start(t, false)
	tc.client.Login("mo\u0301x@mox.example", password1)
	tc.close()
}

func TestAuthenticatePlain(t *testing.T) {
	tc := start(t, false)

	tc.transactf("no", "authenticate bogus ")
	tc.transactf("bad", "authenticate plain not base64...")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000baduser\u0000badpass")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000badpass")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl\u0000badpass"))) // Need email, not account.
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000test")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000test"+password0)))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.transactf("bad", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000")))
	tc.xcode(nil)
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("other\u0000mjl@mox.example\u0000"+password0)))
	tc.xcodeWord("AUTHORIZATIONFAILED")
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
	tc.close()

	tc = start(t, false)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("mjl@mox.example\u0000mjl@mox.example\u0000"+password0)))
	tc.close()

	// NFD username and PRECIS-cleaned password.
	tc = start(t, false)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("mo\u0301x@mox.example\u0000mo\u0301x@mox.example\u0000"+password1)))
	tc.close()

	tc = start(t, false)
	tc.client.AuthenticatePlain("mjl@mox.example", password0)
	tc.close()

	tc = start(t, false)
	defer tc.close()

	tc.cmdf("", "authenticate plain")
	tc.readprefixline("+ ")
	tc.writelinef("*") // Aborts.
	tc.readstatus("bad")

	tc.cmdf("", "authenticate plain")
	tc.readprefixline("+ ")
	tc.writelinef("%s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
	tc.readstatus("ok")
}

func TestLoginDisabled(t *testing.T) {
	tc := start(t, false)
	defer tc.close()

	acc, err := store.OpenAccount(pkglog, "disabled", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(pkglog, "test1234")
	tcheck(t, err, "set password")
	err = acc.Close()
	tcheck(t, err, "close account")

	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000disabled@mox.example\u0000test1234")))
	tc.xcode(nil)
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000disabled@mox.example\u0000bogus")))
	tc.xcodeWord("AUTHENTICATIONFAILED")

	tc.transactf("no", "login disabled@mox.example test1234")
	tc.xcode(nil)
	tc.transactf("no", "login disabled@mox.example bogus")
	tc.xcodeWord("AUTHENTICATIONFAILED")
}

// muxx offers no CRAM-MD5 or SCRAM: not in the capabilities, and refused even
// with the right password.
func TestAuthenticateRemovedMechanisms(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.transactf("ok", "capability")
	for _, mech := range []string{"CRAM-MD5", "SCRAM-SHA-1", "SCRAM-SHA-256", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-256-PLUS"} {
		if slices.Contains(tc.client.CapAvailable, imapclient.Capability("AUTH="+mech)) {
			t.Fatalf("capability AUTH=%s offered", mech)
		}
	}
	initial := base64.StdEncoding.EncodeToString([]byte("n,,n=mjl@mox.example,r=abcdefgh"))
	tc.transactf("no", "authenticate CRAM-MD5")
	for _, mech := range []string{"SCRAM-SHA-1", "SCRAM-SHA-256", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-256-PLUS"} {
		tc.transactf("no", "authenticate %s %s", mech, initial)
	}
	tc.transactf("ok", `login mjl@mox.example "%s"`, password0)
}

func TestAuthenticateTLSClientCert(t *testing.T) {
	tc := startArgsMore(t, false, true, true, nil, nil, true, true, "mjl", nil)
	tc.transactf("no", "authenticate external ") // No TLS auth.
	tc.close()

	// Create a certificate, register its public key with account, and make a tls
	// client config that sends the certificate.
	clientCert0 := fakeCert(t, true)
	clientConfig := tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{clientCert0},
	}

	tlspubkey, err := store.ParseTLSPublicKeyCert(clientCert0.Certificate[0])
	tcheck(t, err, "parse certificate")
	tlspubkey.Account = "mjl"
	tlspubkey.LoginAddress = "mjl@mox.example"
	tlspubkey.NoIMAPPreauth = true

	addClientCert := func() error {
		return store.TLSPublicKeyAdd(ctxbg, &tlspubkey)
	}

	// No preauth, explicit authenticate with TLS.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	if tc.client.Preauth {
		t.Fatalf("preauthentication while not configured for tls public key")
	}
	tc.transactf("ok", "authenticate external ")
	tc.close()

	// External with explicit username.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	if tc.client.Preauth {
		t.Fatalf("preauthentication while not configured for tls public key")
	}
	tc.transactf("ok", "authenticate external %s", base64.StdEncoding.EncodeToString([]byte("mjl@mox.example")))
	tc.close()

	// External with unknown username is a failed login, not a server error.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.transactf("no", "authenticate external %s", base64.StdEncoding.EncodeToString([]byte("unknown@mox.example")))
	tc.xcodeWord("AUTHENTICATIONFAILED")
	tc.close()

	// No preauth, also allow other mechanisms.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))
	tc.close()

	// No preauth, also allow other username for same account.
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000móx@mox.example\u0000"+password0)))
	tc.close()

	// No preauth, other mechanism must be for same account.
	acc, err := store.OpenAccount(pkglog, "other", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(pkglog, "test1234")
	tcheck(t, err, "set password")
	err = acc.Close()
	tcheck(t, err, "close account")
	tc = startArgsMore(t, false, true, true, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000other@mox.example\u0000test1234")))
	tc.close()

	// Starttls and external auth.
	tc = startArgsMore(t, false, true, false, nil, &clientConfig, false, true, "mjl", addClientCert)
	tc.client.StartTLS(&clientConfig)
	tc.transactf("ok", "authenticate external =")
	tc.close()

	tlspubkey.NoIMAPPreauth = false
	err = store.TLSPublicKeyUpdate(ctxbg, &tlspubkey)
	tcheck(t, err, "update tls public key")

	// With preauth, no authenticate command needed/allowed.
	// Already set up tls session ticket cache, for next test.
	serverConfig := tls.Config{
		Certificates: []tls.Certificate{fakeCert(t, false)},
	}
	ctx, cancel := context.WithCancel(ctxbg)
	defer cancel()
	mox.StartTLSSessionTicketKeyRefresher(ctx, pkglog, &serverConfig)
	clientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(10)
	tc = startArgsMore(t, false, true, true, &serverConfig, &clientConfig, false, true, "mjl", addClientCert)
	if !tc.client.Preauth {
		t.Fatalf("not preauthentication while configured for tls public key")
	}
	cs := tc.conn.(*tls.Conn).ConnectionState()
	if cs.DidResume {
		t.Fatalf("tls connection was resumed")
	}
	tc.transactf("no", "authenticate external ") // Not allowed, already in authenticated state.
	tc.close()

	// Authentication works with TLS resumption.
	tc = startArgsMore(t, false, true, true, &serverConfig, &clientConfig, false, true, "mjl", addClientCert)
	if !tc.client.Preauth {
		t.Fatalf("not preauthentication while configured for tls public key")
	}
	cs = tc.conn.(*tls.Conn).ConnectionState()
	if !cs.DidResume {
		t.Fatalf("tls connection was not resumed")
	}
	// Check that operations that require an account work.
	tc.client.Enable(imapclient.CapIMAP4rev2)
	received, err := time.Parse(time.RFC3339, "2022-11-16T10:01:00+01:00")
	tc.check(err, "parse time")
	tc.client.Append("inbox", makeAppendTime(exampleMsg, received))
	tc.client.Select("inbox")
	tc.close()

	// Authentication with unknown key should fail.
	// todo: less duplication, change startArgs so this can be merged into it.
	err = store.Close()
	tcheck(t, err, "store close")
	os.RemoveAll("../testdata/imap/data")
	err = store.Init(ctxbg)
	tcheck(t, err, "store init")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/imap/mox.conf")
	mox.MustLoadConfig(true, false)
	switchStop := store.Switchboard()
	defer switchStop()

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	done := make(chan struct{})
	defer func() { <-done }()
	connCounter++
	cid := connCounter
	go func() {
		defer serverConn.Close()
		serve("test", cid, &serverConfig, serverConn, true, false, false, false, "")
		close(done)
	}()

	clientConfig.ClientSessionCache = nil
	clientConn = tls.Client(clientConn, &clientConfig)
	buf, err := io.ReadAll(clientConn)
	tcheck(t, err, "read response")
	if exp := "* BYE [ALERT] tls client certificate not accepted\r\n"; string(buf) != exp {
		t.Fatalf("got %q for unknown client certificate, expected %q", buf, exp)
	}
}

// TestTLSClientCertWithoutKey checks that a client with a copy of the certificate of
// a user, but without its private key, does not count as a successful login: it
// cleared the failed logins of its address, and was logged as a success.
func TestTLSClientCertWithoutKey(t *testing.T) {
	cert, other := fakeCert(t, true), fakeCert(t, true)
	clientConfig := tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{{Certificate: cert.Certificate, PrivateKey: other.PrivateKey}},
	}
	serverConfig := tls.Config{Certificates: []tls.Certificate{fakeCert(t, false)}}

	tc := start(t, false)
	defer tc.close()
	tlspubkey, err := store.ParseTLSPublicKeyCert(cert.Certificate[0])
	tcheck(t, err, "parse certificate")
	tlspubkey.Account = "mjl"
	tlspubkey.LoginAddress = "mjl@mox.example"
	err = store.TLSPublicKeyAdd(ctxbg, &tlspubkey)
	tcheck(t, err, "add tls public key")

	ip := net.ParseIP("127.0.0.10")
	mox.LimitersInit()
	defer mox.LimitersInit()
	mox.LimiterFailedAuth.Add(ip, time.Now(), 5)

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	done := make(chan struct{})
	defer func() { <-done }()
	connCounter++
	cid := connCounter
	go func() {
		defer close(done)
		defer serverConn.Close()
		serve("test", cid, &serverConfig, serverConn, true, false, false, false, "")
	}()
	if buf, err := io.ReadAll(tls.Client(clientConn, &clientConfig)); err == nil {
		t.Fatalf("got %q for certificate without its private key, expected error", buf)
	}
	n := 0
	for mox.LimiterFailedAuth.Add(ip, time.Now(), 1) {
		n++
	}
	if n != 5 {
		t.Fatalf("got %d more failed logins until limit, expected 5", n)
	}
}

func TestAuthenticateAppPassword(t *testing.T) {
	// Cleanups, not defer: they run last-registered first, so connections still open
	// after a failed check close before tc waits for the account to close.
	tc := start(t, false)
	t.Cleanup(tc.close)
	imapPassword, err := tc.account.AppPasswordAdd(ctxbg, pkglog, &store.AppPassword{Name: "phone", IMAP: true})
	tcheck(t, err, "add app password")
	smtpPassword, err := tc.account.AppPasswordAdd(ctxbg, pkglog, &store.AppPassword{Name: "laptop", SMTP: true})
	tcheck(t, err, "add app password")

	// More connections while tc keeps the switchboard running. Without setting the
	// password again: that removes app passwords.
	conn := func() *testconn {
		c := startArgs(t, false, false, false, true, false, "mjl")
		t.Cleanup(c.closeNoWait)
		return c
	}
	for _, pw := range []string{imapPassword, strings.ReplaceAll(imapPassword, "-", "")} {
		tc2 := conn()
		tc2.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+pw)))
		tc2.closeNoWait()

		tc2 = conn()
		tc2.transactf("ok", "login mjl@mox.example %s", pw)
		tc2.closeNoWait()

	}

	// An app password for SMTP only is refused for IMAP.
	tc2 := conn()
	tc2.transactf("no", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+smtpPassword)))
	tc2.xcodeWord("AUTHENTICATIONFAILED")
	tc2.closeNoWait()
}

// With two-factor authentication enabled, the account password is refused over
// IMAP right away, also before any app password exists: the password alone would
// otherwise bypass the second factor.
func TestAuthenticateTOTPNoAppPassword(t *testing.T) {
	// Cleanups, not defer: they run last-registered first, so connections still open
	// after a failed check close before tc waits for the account to close.
	tc := start(t, false)
	t.Cleanup(tc.close)
	conn := func() *testconn {
		c := startArgs(t, false, false, false, true, false, "mjl")
		t.Cleanup(c.closeNoWait)
		return c
	}
	plain := base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000" + password0))

	tc2 := conn()
	tc2.transactf("ok", "authenticate plain %s", plain)
	tc2.closeNoWait()

	err := tc.account.DB.Insert(ctxbg, &store.TOTP{ID: 1, Secret: []byte("x"), Enabled: true})
	tcheck(t, err, "enable totp")

	tc2 = conn()
	tc2.transactf("no", "authenticate plain %s", plain)
	tc2.xcodeWord("AUTHENTICATIONFAILED")
	tc2.closeNoWait()

	tc2 = conn()
	tc2.transactf("no", `login mjl@mox.example "%s"`, password0)
	tc2.xcodeWord("AUTHENTICATIONFAILED")
	tc2.closeNoWait()

}

// A logged-in connection is closed when its credentials change: here when the
// account's sessions are cleared, as on a password change, and when the app
// password it used is removed.
func TestAuthenticateLiveLoginEnded(t *testing.T) {
	tc := start(t, false)
	t.Cleanup(tc.close)
	conn := func() *testconn {
		c := startArgs(t, false, false, false, true, false, "mjl")
		t.Cleanup(c.closeNoWait)
		return c
	}
	xclosed := func(c *testconn, what string) {
		t.Helper()
		c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := c.conn.Read(make([]byte, 1))
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: connection not closed by server: %v", what, err)
		}
	}

	tc2 := conn()
	tc2.transactf("ok", `login mjl@mox.example "%s"`, password0)
	err := tc.account.SessionsClear(ctxbg, pkglog)
	tcheck(t, err, "sessions clear")
	xclosed(tc2, "sessions cleared")

	// Removing an app password closes only the connections logged in with it, by
	// any login command; the list counts them.
	phone, err := tc.account.AppPasswordAdd(ctxbg, pkglog, &store.AppPassword{Name: "phone", IMAP: true})
	tcheck(t, err, "add app password")
	laptop, err := tc.account.AppPasswordAdd(ctxbg, pkglog, &store.AppPassword{Name: "laptop", IMAP: true})
	tcheck(t, err, "add app password")
	// All connections first: starting one resets the global login rate limiter,
	// which a server may still update after sending its OK to a login.
	phoneLogin, phonePlain, phoneLogin2, laptopConn, passwordConn := conn(), conn(), conn(), conn(), conn()
	phoneLogin.transactf("ok", "login mjl@mox.example %s", phone)
	_, err = phonePlain.client.AuthenticatePlain("mjl@mox.example", phone)
	tcheck(t, err, "authenticate plain with app password")
	phoneLogin2.transactf("ok", "login mjl@mox.example %s", strings.ReplaceAll(phone, "-", ""))
	_, err = laptopConn.client.AuthenticatePlain("mjl@mox.example", laptop)
	tcheck(t, err, "authenticate plain with other app password")
	passwordConn.transactf("ok", `login mjl@mox.example "%s"`, password0)
	l, err := tc.account.AppPasswordList(ctxbg)
	tcheck(t, err, "list app passwords")
	if len(l) != 2 || l[0].Connections != 3 || l[1].Connections != 1 {
		t.Fatalf("app passwords %+v, expected phone with 3 connections and laptop with 1", l)
	}
	err = tc.account.AppPasswordRemove(ctxbg, pkglog, l[0].ID)
	tcheck(t, err, "remove app password")
	xclosed(phoneLogin, "app password removed, login")
	xclosed(phonePlain, "app password removed, authenticate plain")
	xclosed(phoneLogin2, "app password removed, second login")
	laptopConn.transactf("ok", "noop")   // Another app password's connection stays.
	passwordConn.transactf("ok", "noop") // The account password connection stays.
}

// Removing a TLS public key closes the connections logged in with it, with or
// without preauth, and not those of another key or a password login.
func TestAuthenticateTLSKeyRemoved(t *testing.T) {
	tc := start(t, false)
	t.Cleanup(tc.close)
	key := func(preauth bool) (*tls.Config, string) {
		cert := fakeCert(t, true)
		pk, err := store.ParseTLSPublicKeyCert(cert.Certificate[0])
		tcheck(t, err, "parse certificate")
		pk.Account, pk.LoginAddress, pk.NoIMAPPreauth = "mjl", "mjl@mox.example", !preauth
		err = store.TLSPublicKeyAdd(ctxbg, &pk)
		tcheck(t, err, "add tls public key")
		return &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}}, pk.Fingerprint
	}
	preauthConfig, preauthFP := key(true)
	externalConfig, externalFP := key(false)
	conn := func(clientConfig *tls.Config) *testconn {
		c := startArgsMore(t, false, false, true, nil, clientConfig, false, false, "mjl", nil)
		t.Cleanup(c.closeNoWait)
		return c
	}
	xclosed := func(c *testconn, what string) {
		t.Helper()
		c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := c.conn.Read(make([]byte, 1))
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: connection not closed by server: %v", what, err)
		}
	}

	preauth := conn(preauthConfig)
	if !preauth.client.Preauth {
		t.Fatalf("no preauth with tls public key")
	}
	external := conn(externalConfig)
	external.transactf("ok", "authenticate external ")
	password := conn(externalConfig) // Same key, but logged in with the password.
	password.transactf("ok", "authenticate plain %s", base64.StdEncoding.EncodeToString([]byte("\u0000mjl@mox.example\u0000"+password0)))

	err := store.TLSPublicKeyRemove(ctxbg, externalFP)
	tcheck(t, err, "remove tls public key")
	xclosed(external, "key removed, external")
	preauth.transactf("ok", "noop")  // Another key's connection stays.
	password.transactf("ok", "noop") // A password login stays.

	err = store.TLSPublicKeyRemove(ctxbg, preauthFP)
	tcheck(t, err, "remove tls public key")
	xclosed(preauth, "key removed, preauth")
}
