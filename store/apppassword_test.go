package store

import (
	"crypto/md5"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

func TestAppPassword(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()
	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()

	// CRAM-MD5 and SCRAM secrets stored by mox are cleared when the account is
	// opened, and SetPassword no longer stores them.
	err = acc.DB.Insert(ctxbg, &Password{Hash: "x", CRAMMD5: CRAMMD5{md5.New(), md5.New()}, SCRAMSHA1: SCRAM{Salt: []byte("s")}, SCRAMSHA256: SCRAM{Salt: []byte("s")}})
	tcheck(t, err, "insert password with derived secrets")
	err = acc.DB.Insert(ctxbg, &AppPassword{Name: "old", IMAP: true, Hash: []byte("x"), SCRAMSHA1: [][]byte{{1}}, SCRAMSHA256: [][]byte{{1}}})
	tcheck(t, err, "insert app password with scram secrets")
	err = acc.Close()
	tcheck(t, err, "close account")
	acc.WaitClosed()
	acc, err = OpenAccount(log, "mjl", false)
	tcheck(t, err, "reopen account")
	noDerived := func() {
		t.Helper()
		pw, err := bstore.QueryDB[Password](ctxbg, acc.DB).Get()
		tcheck(t, err, "get password")
		if pw.CRAMMD5.Ipad != nil || pw.CRAMMD5.Opad != nil || pw.SCRAMSHA1.Salt != nil || pw.SCRAMSHA256.Salt != nil {
			t.Fatalf("password has derived secrets: %#v", pw)
		}
		aps, err := bstore.QueryDB[AppPassword](ctxbg, acc.DB).List()
		tcheck(t, err, "list app passwords")
		for _, ap := range aps {
			if ap.SCRAMSHA1 != nil || ap.SCRAMSHA256 != nil {
				t.Fatalf("app password %q has scram secrets", ap.Name)
			}
		}
	}
	noDerived()
	err = acc.SetPassword(log, "testtest")
	tcheck(t, err, "set password")
	noDerived()

	_, err = acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: "none"})
	if err == nil {
		t.Fatalf("app password added without protocols")
	}

	shown, err := acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: "phone", IMAP: true})
	tcheck(t, err, "add app password")
	if !regexp.MustCompile(`^[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}$`).MatchString(shown) {
		t.Fatalf("app password %q not in form xxxx-xxxx-xxxx-xxxx", shown)
	}
	letters := strings.ReplaceAll(shown, "-", "")

	auth := func(password, protocol string, expErr error) {
		t.Helper()
		// Twice, for the authentication cache.
		for range 2 {
			acc2, _, _, err := OpenEmailAuth(log, "mjl@mox.example", password, false, protocol)
			if err == nil {
				// Before any failure: an open account makes the deferred WaitClosed hang.
				cerr := acc2.Close()
				tcheck(t, cerr, "close account")
			}
			if !errors.Is(err, expErr) {
				t.Fatalf("auth %q for %s: got err %v, expected %v", password, protocol, err, expErr)
			}
		}
	}
	for _, s := range []string{shown, letters, strings.ToUpper(shown), letters[:4] + " " + letters[4:8] + " " + letters[8:12] + " " + letters[12:]} {
		auth(s, ProtocolIMAP, nil)
	}
	// Right after a success, so a cached success would show.
	auth(shown, ProtocolIMAP, nil)
	auth(shown, ProtocolSMTP, ErrUnknownCredentials)
	auth(shown, ProtocolWebAPI, ErrUnknownCredentials)
	auth(shown, ProtocolWeb, ErrUnknownCredentials)
	wrong := letters[:15] + "z"
	if letters[15] == 'z' { // Else it is the right password, 1 in 26 runs.
		wrong = letters[:15] + "a"
	}
	auth(wrong, ProtocolIMAP, ErrUnknownCredentials)
	auth("testtest", ProtocolIMAP, nil) // Account password still works.

	l, err := acc.AppPasswordList(ctxbg)
	tcheck(t, err, "list")
	if len(l) != 1 || l[0].LastUsed.IsZero() {
		t.Fatalf("got %v, expected one app password with last used set", l)
	}

	auth(shown, ProtocolIMAP, nil)
	err = acc.AppPasswordRemove(ctxbg, log, l[0].ID)
	tcheck(t, err, "remove")
	auth(shown, ProtocolIMAP, ErrUnknownCredentials)

	// Changing the account password removes all app passwords.
	shown, err = acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: "laptop", SMTP: true})
	tcheck(t, err, "add app password")
	auth(shown, ProtocolSMTP, nil)

	err = acc.SetPassword(log, "testtest2")
	tcheck(t, err, "set password")
	auth(shown, ProtocolSMTP, ErrUnknownCredentials)
	l, err = acc.AppPasswordList(ctxbg)
	tcheck(t, err, "list")
	if len(l) != 0 {
		t.Fatalf("got %d app passwords after password change, expected 0", len(l))
	}

	// Limits: each login with what may be an app password reads all of them, and
	// TLS public keys of all accounts share a database; neither had a limit.
	if _, err := acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: strings.Repeat("x", appPasswordNameMax+1), IMAP: true}); !errors.Is(err, ErrAppPasswordLimit) {
		t.Fatalf("adding app password with long name: got %v, expected ErrAppPasswordLimit", err)
	}
	for i := range appPasswordsMax {
		_, err := acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: fmt.Sprintf("device%d", i), IMAP: true})
		tcheck(t, err, "add app password")
	}
	if _, err := acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: "one too many", IMAP: true}); !errors.Is(err, ErrAppPasswordLimit) {
		t.Fatalf("adding app password past limit: got %v, expected ErrAppPasswordLimit", err)
	}
	for i := range TLSPublicKeysMax {
		err := TLSPublicKeyAdd(ctxbg, &TLSPublicKey{Name: "key", Fingerprint: fmt.Sprintf("fp%d", i), Type: "ed25519", CertDER: []byte("x"), Account: acc.Name, LoginAddress: "mjl@mox.example"})
		tcheck(t, err, "add tls public key")
	}
	err = TLSPublicKeyAdd(ctxbg, &TLSPublicKey{Name: "key", Fingerprint: "fp-last", Type: "ed25519", CertDER: []byte("x"), Account: acc.Name, LoginAddress: "mjl@mox.example"})
	if !errors.Is(err, ErrTLSPublicKeyLimit) {
		t.Fatalf("adding tls public key past limit: got %v, expected ErrTLSPublicKeyLimit", err)
	}
}
