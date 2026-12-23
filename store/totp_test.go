package store

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

func TestTOTPCode(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, last 6 of the 8 digits.
	secret := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		code string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}, {20000000000, "353130"}} {
		if c := totpCode(secret, v.unix/totpPeriod); c != v.code {
			t.Fatalf("time %d: got %s, expected %s", v.unix, c, v.code)
		}
	}
}

func TestTOTP(t *testing.T) {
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
	err = acc.SetPassword(log, "testtest")
	tcheck(t, err, "set password")

	// Without TOTP, no code is needed.
	err = acc.TOTPVerify(ctxbg, log, "")
	tcheck(t, err, "verify without totp")

	key, uri, err := acc.TOTPSetupStart(ctxbg, "mail.mox.example", "mjl@mox.example")
	tcheck(t, err, "setup start")
	if !strings.HasPrefix(uri, "otpauth://totp/mail.mox.example:mjl@mox.example?") || !strings.Contains(uri, "secret="+key) {
		t.Fatalf("bad otpauth uri %q for key %q", uri, key)
	}
	secret := func() TOTP {
		tt := TOTP{ID: 1}
		err := acc.DB.Get(ctxbg, &tt)
		tcheck(t, err, "get totp")
		return tt
	}
	step := time.Now().Unix() / totpPeriod
	codeAt := func(s int64) string { return totpCode(secret().Secret, s) }

	// Not enabled until confirmed.
	if enabled, _, err := acc.TOTPStatus(ctxbg); err != nil || enabled {
		t.Fatalf("enabled %v, err %v before confirm", enabled, err)
	}
	_, err = acc.TOTPSetupConfirm(ctxbg, log, "000000"+"x")
	if !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("confirm with bad code: got %v, expected ErrTOTPInvalid", err)
	}
	recoveryCodes, err := acc.TOTPSetupConfirm(ctxbg, log, codeAt(step))
	tcheck(t, err, "setup confirm")
	if len(recoveryCodes) != totpRecoveryCodes || !regexp.MustCompile(`^[a-z]{5}-[a-z]{5}$`).MatchString(recoveryCodes[0]) {
		t.Fatalf("bad recovery codes %v", recoveryCodes)
	}
	if _, _, err := acc.TOTPSetupStart(ctxbg, "x", "y"); err == nil {
		t.Fatalf("setup start while enabled succeeded")
	}

	verify := func(code string, expErr error) {
		t.Helper()
		if err := acc.TOTPVerify(ctxbg, log, code); !errors.Is(err, expErr) {
			t.Fatalf("verify %q: got %v, expected %v", code, err, expErr)
		}
	}
	verify("", ErrTOTPRequired)
	verify(codeAt(step), ErrTOTPInvalid) // Used for confirm, not again.
	verify(codeAt(step+1), nil)          // Clock skew allowed.
	verify(codeAt(step+1), ErrTOTPInvalid)
	verify(codeAt(step+5), ErrTOTPInvalid)
	verify(strings.ToUpper(strings.ReplaceAll(recoveryCodes[0], "-", "")), nil)
	verify(recoveryCodes[0], ErrTOTPInvalid) // Used up.
	verify("abcde-fghij", ErrTOTPInvalid)

	// Wrong codes are limited per account: past the limit, a valid code is refused,
	// a recovery code still works. Without it, 1000 addresses could try about 50,000
	// codes a day.
	unuse := func() { // Makes codeAt(step) valid again.
		t.Helper()
		tt := secret()
		tt.LastStep = step - 2
		err := acc.DB.Update(ctxbg, &tt)
		tcheck(t, err, "update totp")
	}
	totpFails.m = map[string]totpFail{}
	for range totpFailLimit {
		verify("000000", ErrTOTPInvalid)
	}
	unuse()
	verify(codeAt(step), ErrTOTPLimited)
	verify(recoveryCodes[1], nil)
	f := totpFails.m["mjl"]
	f.start = f.start.Add(-totpFailWindow - time.Second)
	totpFails.m["mjl"] = f
	verify(codeAt(step), nil) // The limit has passed.

	if _, n, _ := acc.TOTPStatus(ctxbg); n != totpRecoveryCodes-2 {
		t.Fatalf("got %d recovery codes, expected %d", n, totpRecoveryCodes-2)
	}

	auth := func(password, protocol string, expErr error) {
		t.Helper()
		for range 2 { // Twice, for the authentication cache.
			acc2, _, _, err := OpenEmailAuth(log, "mjl@mox.example", password, false, protocol)
			if err == nil {
				cerr := acc2.Close()
				tcheck(t, cerr, "close account")
			}
			if !errors.Is(err, expErr) {
				t.Fatalf("auth for %s: got %v, expected %v", protocol, err, expErr)
			}
		}
	}
	// TOTP enabled, no app password yet: the account password is refused for
	// everything but the web right away, or IMAP would bypass the second factor.
	for _, p := range []string{ProtocolIMAP, ProtocolSMTP, ProtocolWebAPI} {
		auth("testtest", p, ErrUnknownCredentials)
	}
	auth("testtest", ProtocolWeb, nil)

	// App passwords work.
	shown, err := acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: "phone", IMAP: true, SMTP: true, WebAPI: true})
	tcheck(t, err, "add app password")
	for _, p := range []string{ProtocolIMAP, ProtocolSMTP, ProtocolWebAPI} {
		auth("testtest", p, ErrUnknownCredentials)
		auth(shown, p, nil)
	}
	auth("testtest", ProtocolWeb, nil)

	// Disabling TOTP allows the account password again, and forgets wrong codes,
	// guesses against a secret no longer used.
	for range totpFailLimit {
		verify("000000", ErrTOTPInvalid)
	}
	err = acc.TOTPDisable(ctxbg, log)
	tcheck(t, err, "disable")
	if _, ok := totpFails.m["mjl"]; ok {
		t.Fatalf("wrong codes kept after disabling two-factor authentication")
	}
	auth("testtest", ProtocolIMAP, nil)
	verify("", nil)
}
