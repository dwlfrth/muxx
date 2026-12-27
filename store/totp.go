package store

import (
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/smtp"

	"github.com/dwlfrth/muxx/mlog"
)

// TOTP is the account's second factor for web logins, RFC 6238 with the
// parameters every authenticator app supports: HMAC-SHA1, 6 digits, 30 seconds.
// A single record, ID 1. Once enabled, the account password is refused for IMAP,
// SMTP and the web API, which cannot ask for a code: they need app passwords.
type TOTP struct {
	ID      int
	Secret  []byte `json:"-"`
	Enabled bool   // False during setup, until a code confirmed the authenticator has the secret.

	LastStep      int64    `json:"-"` // Last accepted time step, a code is accepted only once.
	RecoveryCodes [][]byte `json:"-"` // SHA-256 of unused recovery codes.
}

var (
	ErrTOTPRequired = errors.New("two-factor authentication code required")
	ErrTOTPInvalid  = errors.New("invalid two-factor authentication code")
)

const (
	totpPeriod         = 30
	totpRecoveryCodes  = 10
	totpRecoveryLength = 10 // Letters, shown as xxxxx-xxxxx.
)

func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	v := binary.BigEndian.Uint32(h[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

func randomLetters(n int) (string, error) {
	var b strings.Builder
	for range n {
		v, err := cryptorand.Int(cryptorand.Reader, big.NewInt(26))
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('a' + v.Int64()))
	}
	return b.String(), nil
}

// normalizeLetters returns s lowercased without hyphens and spaces if it is n
// letters, otherwise "".
func normalizeLetters(s string, n int) string {
	s = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(s))
	if len(s) != n || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz") != "" {
		return ""
	}
	return s
}

func totpGet(tx *bstore.Tx) (TOTP, error) {
	t := TOTP{ID: 1}
	err := tx.Get(&t)
	if err == bstore.ErrAbsent {
		return TOTP{}, nil
	}
	return t, err
}

// TOTPStatus returns whether two-factor authentication is enabled, and how many
// recovery codes are left.
func (a *Account) TOTPStatus(ctx context.Context) (enabled bool, recoveryCodes int, rerr error) {
	rerr = a.DB.Read(ctx, func(tx *bstore.Tx) error {
		t, err := totpGet(tx)
		enabled, recoveryCodes = t.Enabled, len(t.RecoveryCodes)
		return err
	})
	return
}

// TOTPSetupStart generates a new secret, not yet enabled, and returns it in
// base32 and as otpauth:// URI for authenticator apps.
func (a *Account) TOTPSetupStart(ctx context.Context, issuer, loginAddress string) (secret, uri string, rerr error) {
	buf := make([]byte, 20)
	cryptorand.Read(buf)
	err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
		t, err := totpGet(tx)
		if err != nil {
			return err
		}
		if t.Enabled {
			return errors.New("two-factor authentication is already enabled")
		}
		if err := tx.Delete(&TOTP{ID: 1}); err != nil && err != bstore.ErrAbsent {
			return err
		}
		return tx.Insert(&TOTP{ID: 1, Secret: buf})
	})
	if err != nil {
		return "", "", err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
	label := url.PathEscape(issuer) + ":" + url.PathEscape(loginAddress)
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return secret, "otpauth://totp/" + label + "?" + q.Encode(), nil
}

// TOTPSetupConfirm enables two-factor authentication if code is valid for the
// secret from TOTPSetupStart, and returns new recovery codes, shown only now.
func (a *Account) TOTPSetupConfirm(ctx context.Context, log mlog.Log, code string) (recoveryCodes []string, rerr error) {
	err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
		t, err := totpGet(tx)
		if err != nil {
			return err
		}
		if t.Enabled || len(t.Secret) == 0 {
			return errors.New("no two-factor authentication setup in progress")
		}
		if !totpCheckCode(&t, code, time.Now()) {
			return ErrTOTPInvalid
		}
		t.Enabled = true
		for range totpRecoveryCodes {
			s, err := randomLetters(totpRecoveryLength)
			if err != nil {
				return err
			}
			recoveryCodes = append(recoveryCodes, s[:5]+"-"+s[5:])
			t.RecoveryCodes = append(t.RecoveryCodes, appPasswordHash(s))
		}
		return tx.Update(&t)
	})
	if err != nil {
		return nil, err
	}
	totpFailsClear(a.Name)
	log.Info("two-factor authentication enabled", slog.String("account", a.Name))
	return recoveryCodes, nil
}

// TOTPDisable turns two-factor authentication off. The caller checks a code
// first, unless an admin is doing it.
func (a *Account) TOTPDisable(ctx context.Context, log mlog.Log) error {
	err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
		err := tx.Delete(&TOTP{ID: 1})
		if err == bstore.ErrAbsent {
			return nil
		}
		return err
	})
	if err == nil {
		totpFailsClear(a.Name)
		log.Info("two-factor authentication disabled", slog.String("account", a.Name))
	}
	return err
}

// Wrong codes per account, besides the limit per address for all logins: with the
// password, 1000 addresses could otherwise try about 50,000 codes a day. Past the
// limit only recovery codes are accepted, which cannot be guessed, so whoever has
// the password can block the account's 6-digit codes for a while, not its logins.
// In memory: a restart, which no client can cause, clears it.
const (
	totpFailLimit  = 10
	totpFailWindow = 15 * time.Minute
)

var totpFails = struct {
	sync.Mutex
	m map[string]totpFail // By account name.
}{m: map[string]totpFail{}}

type totpFail struct {
	start time.Time
	n     int
}

// ErrTOTPLimited is returned by TOTPVerify for a code that is not a recovery code
// while the account is past its limit of wrong codes.
var ErrTOTPLimited = fmt.Errorf("%w: too many wrong codes, try again later or use a recovery code", ErrTOTPInvalid)

// totpFailsClear forgets the account's wrong codes, when two-factor
// authentication is turned on with a new secret or turned off: they were guesses
// against the old one.
func totpFailsClear(accName string) {
	totpFails.Lock()
	defer totpFails.Unlock()
	delete(totpFails.m, accName)
}

// totpLimited returns whether the account is past its limit of wrong codes, and
// with fail set, counts one more.
func totpLimited(accName string, now time.Time, fail bool) bool {
	totpFails.Lock()
	defer totpFails.Unlock()
	f := totpFails.m[accName]
	if now.Sub(f.start) > totpFailWindow {
		f = totpFail{start: now}
	}
	if fail {
		f.n++
		totpFails.m[accName] = f
		for k, v := range totpFails.m {
			if now.Sub(v.start) > totpFailWindow {
				delete(totpFails.m, k)
			}
		}
	}
	return f.n >= totpFailLimit
}

// TOTPVerify checks a second factor if the account has one enabled: nil if none
// is enabled or code is valid, ErrTOTPRequired if code is empty, ErrTOTPInvalid
// otherwise. Code is a current 6-digit code, accepted once, or an unused
// recovery code, which is used up. Past the account's limit of wrong codes, only
// recovery codes are accepted, and others get ErrTOTPLimited.
func (a *Account) TOTPVerify(ctx context.Context, log mlog.Log, code string) error {
	return a.DB.Write(ctx, func(tx *bstore.Tx) error {
		t, err := totpGet(tx)
		if err != nil || !t.Enabled {
			return err
		}
		code = strings.TrimSpace(code)
		if code == "" {
			return ErrTOTPRequired
		}
		now := time.Now()
		limited := totpLimited(a.Name, now, false)
		if !limited && totpCheckCode(&t, code, now) {
			return tx.Update(&t)
		}
		if s := normalizeLetters(code, totpRecoveryLength); s != "" {
			h := appPasswordHash(s)
			for i, rc := range t.RecoveryCodes {
				if subtle.ConstantTimeCompare(rc, h) == 1 {
					t.RecoveryCodes = append(t.RecoveryCodes[:i], t.RecoveryCodes[i+1:]...)
					log.Info("recovery code used", slog.String("account", a.Name), slog.Int("left", len(t.RecoveryCodes)))
					return tx.Update(&t)
				}
			}
		}
		if limited {
			return ErrTOTPLimited
		}
		if totpLimited(a.Name, now, true) {
			log.Info("too many wrong two-factor authentication codes, accepting only recovery codes for a while", slog.String("account", a.Name))
		}
		return ErrTOTPInvalid
	})
}

// totpCheckCode checks code against the steps around now, allowing for clock
// skew, and records the step so the code is not accepted again.
func totpCheckCode(t *TOTP, code string, now time.Time) bool {
	code = strings.ReplaceAll(code, " ", "")
	if len(code) != 6 {
		return false
	}
	step := now.Unix() / totpPeriod
	for _, s := range []int64{step - 1, step, step + 1} {
		if s > t.LastStep && subtle.ConstantTimeCompare([]byte(totpCode(t.Secret, s)), []byte(code)) == 1 {
			t.LastStep = s
			return true
		}
	}
	return false
}

// LoginOIDC returns whether the account logs in through the identity provider:
// OIDC is configured and any of the account's addresses is at a domain with
// LoginOIDC. For the whole account, not by login address: logging in with an
// address at another domain must not get around it. Not by the account's default
// domain either: it can be empty.
func LoginOIDC(accName string) bool {
	if mox.Conf.Static.OIDC == nil {
		return false
	}
	acc, ok := mox.Conf.Account(accName)
	if !ok {
		return false
	}
	// Keys are full addresses, or "@domain" for catchalls, once the config is loaded.
	for k := range acc.Destinations {
		var d dns.Domain
		if strings.HasPrefix(k, "@") {
			var err error
			if d, err = dns.ParseDomain(k[1:]); err != nil {
				continue
			}
		} else if a, err := smtp.ParseAddress(k); err != nil {
			continue
		} else {
			d = a.Domain
		}
		if dom, ok := mox.Conf.Domain(d); ok && dom.LoginOIDC {
			return true
		}
	}
	return false
}

// MainPasswordAllowed returns whether the account password may be used for
// protocol. Once two-factor authentication is enabled, it is only accepted for
// web logins, where the second factor is asked; elsewhere the password alone
// would bypass it. Decided 2026-12-04, like Google and Apple, replacing the rule
// that also waited for an app password: that left IMAP open with the password
// alone after enabling two-factor authentication. An account that logs in through
// the identity provider (LoginOIDC) has its second factor there: its password is
// refused everywhere, the web included.
func MainPasswordAllowed(tx *bstore.Tx, accName, protocol string) (bool, error) {
	if LoginOIDC(accName) {
		return false, nil
	}
	if protocol == ProtocolWeb {
		return true, nil
	}
	t, err := totpGet(tx)
	return err == nil && !t.Enabled, err
}
