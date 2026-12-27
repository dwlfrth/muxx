package webauth

import (
	"context"
	"errors"
	"time"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
)

// AccountAuth is for user accounts, with username/password, and sessions stored in
// memory and in the database with lifetimes that are automatically extended.
var Accounts SessionAuth = accountSessionAuth{}

type accountSessionAuth struct{}

func (accountSessionAuth) login(ctx context.Context, log mlog.Log, username, password, code string) (valid, disabled bool, accName string, rerr error) {
	// For the message only: store refuses the account password of such accounts. By
	// the address's domain, not its account: this runs before the password check, so
	// it must not tell which addresses exist. Other addresses of such an account get
	// "invalid credentials" from store.
	if addr, err := smtp.ParseAddress(username); err == nil && OIDCEnabled() {
		if dom, ok := mox.Conf.Domain(addr.Domain); ok && dom.LoginOIDC {
			return false, true, "", errors.New("log in through single sign-on for this domain")
		}
	}
	acc, accName, _, err := store.OpenEmailAuth(log, username, password, true, store.ProtocolWeb)
	if err != nil && errors.Is(err, store.ErrUnknownCredentials) {
		return false, false, accName, nil
	} else if err != nil && errors.Is(err, store.ErrLoginDisabled) {
		return false, true, accName, err // Returning error, for its message.
	} else if err != nil {
		return false, false, accName, err
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	if err := acc.TOTPVerify(ctx, log, code); errors.Is(err, store.ErrTOTPInvalid) {
		return false, false, accName, nil
	} else if err != nil {
		return false, false, accName, err
	}
	return true, false, accName, nil
}

func (accountSessionAuth) add(ctx context.Context, log mlog.Log, accountName string, loginAddress string, groups []string, viaOIDC bool, checked time.Time) (sessionToken store.SessionToken, csrfToken store.CSRFToken, rerr error) {
	return store.SessionAdd(ctx, log, accountName, loginAddress, viaOIDC, checked)
}

func (accountSessionAuth) use(ctx context.Context, log mlog.Log, accountName string, sessionToken store.SessionToken, csrfToken store.CSRFToken) (loginAddress string, rerr error) {
	ls, err := store.SessionUse(ctx, log, accountName, sessionToken, csrfToken)
	if err != nil {
		return "", err
	}
	return ls.LoginAddress, nil
}

func (accountSessionAuth) remove(ctx context.Context, log mlog.Log, accountName string, sessionToken store.SessionToken) error {
	return store.SessionRemove(ctx, log, accountName, sessionToken)
}
