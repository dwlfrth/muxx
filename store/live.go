package store

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

// Live logins are IMAP and SMTP connections and webmail event streams that stay
// logged in after the account's credentials change. They are ended, by closing
// them, when the account's sessions are cleared (password change, two-factor
// authentication turned on or off, login disabled, ended by an admin), when an app
// password or TLS public key is removed (the connections logged in with it), and
// when the account switches to single sign-on. Clients reconnect and log in again
// under the current rules.

type liveLogin struct {
	password    bool         // Logged in with the account password, not an app password, TLS client certificate or single sign-on.
	appPassword int64        // ID of the app password logged in with, 0 for none.
	tlsKey      string       // Fingerprint of the TLS public key logged in with, empty for none.
	session     SessionToken // Of a webmail event stream, empty for IMAP and SMTP.
	end         func()
}

var live = struct {
	sync.Mutex
	accounts map[string]map[*liveLogin]struct{}
	// When all live logins of an account were last ended, e.g. by a password change.
	// A login whose credentials were checked before then may have passed with the
	// old ones, and is ended when it registers.
	endedAll map[string]time.Time
	checker  sync.Once
}{accounts: map[string]map[*liveLogin]struct{}{}, endedAll: map[string]time.Time{}}

// liveCheckInterval is how often accounts with live logins are checked for a
// switch to single sign-on, which is configuration, so has no event.
var liveCheckInterval = 30 * time.Second

// LiveLoginAdd registers a logged-in connection or event stream of the account,
// with how it logged in: with the account password, with app password
// appPasswordID if not 0, or with the TLS public key with fingerprint tlsKey if
// not empty. Checked is when its credentials were checked, taken before the
// check. End must close it, and may be called at any time from another
// goroutine, and is called before returning if the credentials changed after
// checked, or the app password or key was removed meanwhile. The returned
// function unregisters it, when it ends by itself.
func LiveLoginAdd(accName string, checked time.Time, password bool, appPasswordID int64, tlsKey string, session SessionToken, end func()) (remove func()) {
	// Only with single sign-on configured, which needs a restart to change: without,
	// the checker has nothing to do, and would read the config tests reload.
	if mox.Conf.Static.OIDC != nil {
		live.checker.Do(func() { go liveChecker() })
	}
	l := &liveLogin{password, appPasswordID, tlsKey, session, end}
	live.Lock()
	// Credentials changed during the check: it may have passed with the old ones,
	// and the change found nothing to end.
	if checked.Before(live.endedAll[accName]) {
		live.Unlock()
		end()
		return func() {}
	}
	if live.accounts[accName] == nil {
		live.accounts[accName] = map[*liveLogin]struct{}{}
	}
	live.accounts[accName][l] = struct{}{}
	live.Unlock()
	remove = func() {
		live.Lock()
		defer live.Unlock()
		delete(live.accounts[accName], l)
		if len(live.accounts[accName]) == 0 {
			delete(live.accounts, accName)
		}
	}
	// Removed after the login checked it, before it was registered here: the
	// removal found nothing to end.
	if appPasswordID != 0 && !appPasswordExists(accName, appPasswordID) || tlsKey != "" && !tlsKeyExists(tlsKey) {
		remove()
		end()
	}
	return remove
}

// tlsKeyExists returns whether the TLS public key still exists, and false on
// errors, so a connection then ends and logs in again.
func tlsKeyExists(fingerprint string) bool {
	_, err := TLSPublicKeyGet(context.Background(), fingerprint)
	if err != nil && err != bstore.ErrAbsent {
		mlog.New("store", nil).Errorx("checking tls public key", err)
	}
	return err == nil
}

// appPasswordExists returns whether the app password still exists, and false on
// errors, so a connection then ends and logs in again.
func appPasswordExists(accName string, id int64) bool {
	log := mlog.New("store", nil)
	acc, err := OpenAccount(log, accName, false)
	if err != nil {
		log.Errorx("open account to check app password", err, slog.String("account", accName))
		return false
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	err = acc.DB.Get(context.Background(), &AppPassword{ID: id})
	if err != nil && err != bstore.ErrAbsent {
		log.Errorx("checking app password", err, slog.String("account", accName))
	}
	return err == nil
}

// liveAppPasswordConnections returns the number of live logins per app password
// ID of the account.
func liveAppPasswordConnections(accName string) map[int64]int {
	m := map[int64]int{}
	live.Lock()
	defer live.Unlock()
	for l := range live.accounts[accName] {
		if l.appPassword != 0 {
			m[l.appPassword]++
		}
	}
	return m
}

// liveEndedAllSet records that all logins of the account end now. Called after the
// change of credentials is stored.
func liveEndedAllSet(accName string) {
	live.Lock()
	defer live.Unlock()
	live.endedAll[accName] = time.Now()
}

// liveEndedAllSince returns whether all logins of the account were ended after
// checked, when the credentials of a login were checked.
func liveEndedAllSince(accName string, checked time.Time) bool {
	live.Lock()
	defer live.Unlock()
	return checked.Before(live.endedAll[accName])
}

// liveLoginsEnd ends the account's live logins that match, and returns how many.
func liveLoginsEnd(accName string, match func(l *liveLogin) bool) int {
	var ends []func()
	live.Lock()
	for l := range live.accounts[accName] {
		if match(l) {
			ends = append(ends, l.end)
			delete(live.accounts[accName], l)
		}
	}
	live.Unlock()
	// Outside the lock: ending a connection runs its cleanup, which unregisters.
	for _, end := range ends {
		end()
	}
	return len(ends)
}

// liveChecker ends live logins with the account password of accounts that log in
// through single sign-on, e.g. after LoginOIDC was set on a domain. New logins
// with the password are already refused.
func liveChecker() {
	for {
		time.Sleep(liveCheckInterval)
		liveCheckOIDC()
	}
}

func liveCheckOIDC() {
	live.Lock()
	var names []string
	for name := range live.accounts {
		names = append(names, name)
	}
	live.Unlock()
	for _, name := range names {
		if LoginOIDC(name) {
			liveLoginsEnd(name, func(l *liveLogin) bool { return l.password })
		}
	}
}
