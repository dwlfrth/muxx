package webaccount

import (
	"context"

	"github.com/dwlfrth/muxx/store"
)

func xopenAccount(ctx context.Context) *store.Account {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	acc, err := store.OpenAccount(pkglog.WithContext(ctx), reqInfo.AccountName, false)
	xcheckf(ctx, err, "open account")
	return acc
}

// AppPasswords returns the app passwords of the account, without their secrets,
// with their number of open connections.
func (Account) AppPasswords(ctx context.Context) []store.AppPassword {
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		pkglog.WithContext(ctx).Check(err, "closing account")
	}()
	l, err := acc.AppPasswordList(ctx)
	xcheckf(ctx, err, "listing app passwords")
	return l
}

// AppPasswordAdd generates a new app password for one device or application,
// allowed for the given protocols. The returned password, formatted as
// xxxx-xxxx-xxxx-xxxx, is shown only this once.
func (Account) AppPasswordAdd(ctx context.Context, name string, imap, smtp, webapi bool) (password string) {
	log := pkglog.WithContext(ctx)
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	ap := store.AppPassword{Name: name, IMAP: imap, SMTP: smtp, WebAPI: webapi}
	password, err := acc.AppPasswordAdd(ctx, log, &ap)
	xcheckuserf(ctx, err, "adding app password")
	return password
}

// AppPasswordRemove removes an app password, and closes the connections logged
// in with it.
func (Account) AppPasswordRemove(ctx context.Context, id int64) {
	log := pkglog.WithContext(ctx)
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	err := acc.AppPasswordRemove(ctx, log, id)
	xcheckf(ctx, err, "removing app password")
}
