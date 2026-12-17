package webaccount

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"rsc.io/qr"

	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webauth"
)

// TOTPStatus returns whether two-factor authentication is enabled, the number
// of unused recovery codes, and whether the account logs in through single
// sign-on instead, which is its second factor.
func (Account) TOTPStatus(ctx context.Context) (enabled bool, recoveryCodes int, singleSignOn bool) {
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		pkglog.WithContext(ctx).Check(err, "closing account")
	}()
	enabled, recoveryCodes, err := acc.TOTPStatus(ctx)
	xcheckf(ctx, err, "get two-factor authentication status")
	return enabled, recoveryCodes, store.LoginOIDC(acc.Name)
}

// TOTPSetupStart starts enabling two-factor authentication with a new secret,
// returned as base32 key for typing, as otpauth:// URI and as QR code PNG data
// URL for authenticator apps. It takes effect with TOTPSetupConfirm.
func (Account) TOTPSetupStart(ctx context.Context) (key, uri, qrCodeDataURL string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		pkglog.WithContext(ctx).Check(err, "closing account")
	}()
	key, uri, err := acc.TOTPSetupStart(ctx, mox.Conf.Static.HostnameDomain.ASCII, reqInfo.LoginAddress)
	xcheckuserf(ctx, err, "start two-factor authentication setup")
	code, err := qr.Encode(uri, qr.M)
	xcheckf(ctx, err, "generating qr code")
	return key, uri, "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
}

// TOTPSetupConfirm enables two-factor authentication if code from the
// authenticator app is valid, and returns recovery codes, shown only now.
//
// Other sessions and connections of the account end: they logged in without a
// code. The current session is kept.
func (Account) TOTPSetupConfirm(ctx context.Context, code string) (recoveryCodes []string) {
	log := pkglog.WithContext(ctx)
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	recoveryCodes, err := acc.TOTPSetupConfirm(ctx, log, code)
	xcheckuserf(ctx, err, "enable two-factor authentication")
	xsessionsEndOthers(ctx, log, acc)
	return recoveryCodes
}

// xsessionsEndOthers ends the account's sessions and live logins (IMAP, SMTP,
// webmail event streams), except the session of this request.
func xsessionsEndOthers(ctx context.Context, log mlog.Log, acc *store.Account) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	ls, err := store.SessionUse(ctx, log, reqInfo.AccountName, reqInfo.SessionToken, "")
	xcheckf(ctx, err, "get session")
	err = acc.SessionsClear(ctx, log)
	xcheckf(ctx, err, "ending other sessions")
	err = store.SessionAddToken(ctx, log, &ls)
	xcheckf(ctx, err, "restoring session")
}

// TOTPDisable turns two-factor authentication off, given a current code or a
// recovery code.
func (w Account) TOTPDisable(ctx context.Context, code string) {
	log := pkglog.WithContext(ctx)
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	xtotpVerify(ctx, w.isForwarded, acc, code)
	err := acc.TOTPDisable(ctx, log)
	xcheckf(ctx, err, "disable two-factor authentication")
	xsessionsEndOthers(ctx, log, acc)
}

// xtotpVerify fails with a user error if the account has two-factor
// authentication and code is not valid. Attempts count in the same rate limiter
// as logins, so a stolen session cannot guess codes.
func xtotpVerify(ctx context.Context, isForwarded bool, acc *store.Account, code string) {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	ip := webauth.ClientIP(log, isForwarded, reqInfo.Request)
	if ip == nil {
		xcheckf(ctx, errors.New("cannot find ip for rate limit check"), "checking two-factor authentication code")
	}
	start := time.Now()
	if !mox.LimiterFailedAuth.Add(ip, start, 1) {
		metrics.AuthenticationRatelimitedInc("webaccount")
		xcheckuserf(ctx, errors.New("too many authentication attempts"), "checking two-factor authentication code")
	}
	err := acc.TOTPVerify(ctx, log, code)
	if err == nil {
		mox.LimiterFailedAuth.Reset(ip, start)
	}
	if errors.Is(err, store.ErrTOTPRequired) || errors.Is(err, store.ErrTOTPInvalid) {
		xcheckuserf(ctx, err, "checking two-factor authentication code")
	}
	xcheckf(ctx, err, "checking two-factor authentication code")
}
