package store

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

const sessionsPerAccount = 100            // We remove the oldest when 100th is added.
const sessionLifetime = 24 * time.Hour    // Extended automatically by use.
const sessionWriteDelay = 5 * time.Minute // Per account, for coalescing writes.

var sessions = struct {
	sync.Mutex

	// For each account, we keep all sessions (with fixed maximum number) in memory. If
	// the map for an account is nil, it is initialized from the database on first use.
	accounts map[string]map[SessionToken]LoginSession

	// We flush sessions with extended expiration timestamp to disk with a delay, to
	// coalesce potentially many changes. The delay is short enough that we don't have
	// to care about flushing to disk on shutdown.
	pendingFlushes map[string]map[SessionToken]struct{}

	// Per account, held while changing sessions in its database, see
	// sessionsWriteLock.
	writing map[string]*sync.Mutex
}{
	accounts:       map[string]map[SessionToken]LoginSession{},
	pendingFlushes: map[string]map[SessionToken]struct{}{},
	writing:        map[string]*sync.Mutex{},
}

// sessionsWriteLock takes the lock for adding, removing and storing sessions of an
// account, and returns the function to release it.
//
// The sessions lock is shared by all accounts, so it is only held for changes in
// memory, never while writing to an account's database: a write waits for the
// current write transaction, which for an import lasts until the import is done,
// and no web session of any account would work until then. Take this lock before a
// write transaction, and the sessions lock last.
func sessionsWriteLock(accountName string) (unlock func()) {
	sessions.Lock()
	mu := sessions.writing[accountName]
	if mu == nil {
		mu = &sync.Mutex{}
		sessions.writing[accountName] = mu
	}
	sessions.Unlock()
	mu.Lock()
	return mu.Unlock
}

// accountSessionsOpen opens the account and ensures its sessions are in memory.
func accountSessionsOpen(ctx context.Context, log mlog.Log, accountName string) (*Account, error) {
	sessions.Lock()
	defer sessions.Unlock()
	return ensureAccountSessions(ctx, log, accountName, true)
}

// Ensure sessions for account are initialized from database. If openAccount is
// set, an account is returned on success.
//
// must be called with sessions lock held.
func ensureAccountSessions(ctx context.Context, log mlog.Log, accountName string, openAccount bool) (acc *Account, rerr error) {
	defer func() {
		if (!openAccount || rerr != nil) && acc != nil {
			if err := acc.Close(); err != nil && rerr == nil {
				rerr = fmt.Errorf("closing account: %v", err)
			}
			acc = nil
		}
	}()
	accSessions := sessions.accounts[accountName]
	if accSessions == nil {
		var err error
		acc, err = OpenAccount(log, accountName, openAccount)
		if err != nil {
			return nil, err
		}

		// We still hold the lock, not great...

		accSessions = map[SessionToken]LoginSession{}
		err = bstore.QueryDB[LoginSession](ctx, acc.DB).ForEach(func(ls LoginSession) error {
			// We keep strings around for easy comparison.
			ls.sessionToken = SessionToken(base64.RawURLEncoding.EncodeToString(ls.SessionTokenBinary[:]))
			ls.csrfToken = CSRFToken(base64.RawURLEncoding.EncodeToString(ls.CSRFTokenBinary[:]))

			accSessions[ls.sessionToken] = ls
			return nil
		})
		if err != nil {
			// Not "return nil, err": acc must still be closed.
			rerr = err
			return
		}

		sessions.accounts[accountName] = accSessions
	}
	if acc == nil && openAccount {
		acc, rerr = OpenAccount(log, accountName, true)
	}
	return
}

// SessionUse checks if a session is valid. If csrfToken is the empty string, no
// CSRF check is done. Otherwise it must be the csrf token associated with the
// session token.
func SessionUse(ctx context.Context, log mlog.Log, accountName string, sessionToken SessionToken, csrfToken CSRFToken) (LoginSession, error) {
	oidcOnly := LoginOIDC(accountName) // Before the sessions lock: it takes the config lock.

	sessions.Lock()
	defer sessions.Unlock()

	if _, err := ensureAccountSessions(ctx, log, accountName, false); err != nil {
		return LoginSession{}, err
	}

	ls, err := sessionUse(ctx, log, accountName, sessionToken, csrfToken)
	if err == nil && oidcOnly && !ls.ViaOIDC {
		// Logged in with the password before the account switched to single sign-on.
		return LoginSession{}, fmt.Errorf("session ended: account logs in through single sign-on")
	}
	return ls, err
}

// must be called with sessions lock held.
func sessionUse(ctx context.Context, log mlog.Log, accountName string, sessionToken SessionToken, csrfToken CSRFToken) (LoginSession, error) {
	// Check if valid.
	ls, ok := sessions.accounts[accountName][sessionToken]
	if !ok {
		return LoginSession{}, fmt.Errorf("unknown session token")
	} else if time.Until(ls.Expires) < 0 {
		return LoginSession{}, fmt.Errorf("session expired (after 24 hours inactivity)")
	} else if csrfToken != "" && csrfToken != ls.csrfToken {
		return LoginSession{}, fmt.Errorf("mismatch between csrf and session tokens")
	}

	// Extend lifetime.
	ls.Expires = time.Now().Add(sessionLifetime)
	sessions.accounts[accountName][sessionToken] = ls

	// If we haven't scheduled a flush to database yet, schedule one now.
	if sessions.pendingFlushes[accountName] == nil {
		sessions.pendingFlushes[accountName] = map[SessionToken]struct{}{}
		go func() {
			pkglog := mlog.New("store", nil)

			defer func() {
				x := recover()
				if x != nil {
					pkglog.Error("recover from panic", slog.Any("panic", x))
					debug.PrintStack()
					metrics.PanicInc(metrics.Store)
				}
			}()

			time.Sleep(sessionWriteDelay)
			sessionsDelayedFlush(pkglog, accountName)
		}()
	}
	sessions.pendingFlushes[accountName][ls.sessionToken] = struct{}{}

	return ls, nil
}

// wait, then flush all changed sessions for an account.
func sessionsDelayedFlush(log mlog.Log, accountName string) {
	defer sessionsWriteLock(accountName)()

	sessions.Lock()
	var l []LoginSession
	for sessionToken := range sessions.pendingFlushes[accountName] {
		// Absent if removed to make room for a new session.
		if ls, ok := sessions.accounts[accountName][sessionToken]; ok {
			l = append(l, ls)
		}
	}
	delete(sessions.pendingFlushes, accountName)
	sessions.Unlock()
	if len(l) == 0 {
		return
	}

	acc, err := OpenAccount(log, accountName, false)
	if err != nil && errors.Is(err, ErrAccountUnknown) {
		// Account may have been removed. Nothing to flush.
		log.Infox("flushing sessions for account", err, slog.String("account", accountName))
		return
	}
	if err != nil {
		log.Errorx("open account for flushing changed session tokens", err, slog.String("account", accountName))
		return
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()

	err = acc.DB.Write(mox.Context, func(tx *bstore.Tx) error {
		for _, ls := range l {
			if err := tx.Update(&ls); err != nil {
				return err
			}
		}
		return nil
	})
	log.Check(err, "flushing changed sessions for account", slog.String("account", accountName))
}

// SessionAddToken adds a prepared or pre-existing LoginSession to the database and
// cache. Can be used to restore a session token that was used to reset a password.
func SessionAddToken(ctx context.Context, log mlog.Log, ls *LoginSession) error {
	defer sessionsWriteLock(ls.AccountName)()

	acc, err := accountSessionsOpen(ctx, log, ls.AccountName)
	if err != nil {
		return err
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account after adding session token")
	}()

	return sessionAddToken(ctx, log, acc, ls)
}

// caller must hold the account's sessions write lock.
func sessionAddToken(ctx context.Context, log mlog.Log, acc *Account, ls *LoginSession) error {
	ls.ID = 0

	// If we have too many sessions, we remove the expired ones, and the oldest if
	// needed.
	var remove []LoginSession
	sessions.Lock()
	if n := len(sessions.accounts[ls.AccountName]); n >= sessionsPerAccount {
		var oldest LoginSession
		for _, ols := range sessions.accounts[ls.AccountName] {
			if time.Until(ols.Expires) < 0 {
				remove = append(remove, ols)
			} else if oldest.ID == 0 || ols.Expires.Before(oldest.Expires) {
				oldest = ols
			}
		}
		if n-len(remove) >= sessionsPerAccount {
			remove = append(remove, oldest)
		}
	}
	sessions.Unlock()

	err := acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		for _, ols := range remove {
			if err := tx.Delete(&ols); err != nil {
				return err
			}
		}
		if err := tx.Insert(ls); err != nil {
			return fmt.Errorf("insert: %v", err)
		}
		return nil
	})
	if err != nil {
		return err
	}

	sessions.Lock()
	defer sessions.Unlock()
	for _, ols := range remove {
		delete(sessions.accounts[ls.AccountName], ols.sessionToken)
	}
	sessions.accounts[ls.AccountName][ls.sessionToken] = *ls
	return nil
}

// SessionAdd creates a new session token, with csrf token, and adds it to the
// database and in-memory session cache. If there are too many sessions, the oldest
// is removed. Checked is when the credentials were checked, taken before the check:
// if all sessions were ended since, e.g. by a password change, the login may have
// passed with the old ones, and ErrUnknownCredentials is returned.
func SessionAdd(ctx context.Context, log mlog.Log, accountName, loginAddress string, viaOIDC bool, checked time.Time) (session SessionToken, csrf CSRFToken, rerr error) {
	// Prepare new LoginSession.
	ls := LoginSession{0, time.Time{}, time.Now().Add(sessionLifetime), [16]byte{}, [16]byte{}, accountName, loginAddress, viaOIDC, "", ""}
	cryptorand.Read(ls.SessionTokenBinary[:])
	cryptorand.Read(ls.CSRFTokenBinary[:])
	ls.sessionToken = SessionToken(base64.RawURLEncoding.EncodeToString(ls.SessionTokenBinary[:]))
	ls.csrfToken = CSRFToken(base64.RawURLEncoding.EncodeToString(ls.CSRFTokenBinary[:]))

	defer sessionsWriteLock(accountName)()

	acc, err := accountSessionsOpen(ctx, log, accountName)
	if err != nil {
		return "", "", err
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()

	if liveEndedAllSince(accountName, checked) {
		return "", "", fmt.Errorf("%w: credentials changed during login", ErrUnknownCredentials)
	}
	if err := sessionAddToken(ctx, log, acc, &ls); err != nil {
		return "", "", err
	}

	return ls.sessionToken, ls.csrfToken, nil
}

// SessionRemove removes a session from the database and in-memory cache. Future
// operations using the session token will fail.
func SessionRemove(ctx context.Context, log mlog.Log, accountName string, sessionToken SessionToken) error {
	defer sessionsWriteLock(accountName)()

	acc, err := accountSessionsOpen(ctx, log, accountName)
	if err != nil {
		return err
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()

	sessions.Lock()
	ls, ok := sessions.accounts[accountName][sessionToken]
	sessions.Unlock()
	if !ok {
		return fmt.Errorf("unknown session token")
	}

	if err := acc.DB.Delete(ctx, &ls); err != nil {
		return err
	}

	sessions.Lock()
	delete(sessions.accounts[accountName], sessionToken)
	delete(sessions.pendingFlushes[accountName], sessionToken)
	sessions.Unlock()

	liveLoginsEnd(accountName, func(l *liveLogin) bool { return l.session == sessionToken })
	return nil
}

// sessionsClear removes all sessions of the account, in one transaction with
// change, if not nil, e.g. setting a password. It also ends all live logins and
// returns how many. Logins whose credentials were checked before now get no
// session and no live login.
//
// The write lock is taken before the write transaction, as everywhere: in the
// other order, this and a login at the same time waited for each other forever.
func (a *Account) sessionsClear(ctx context.Context, change func(tx *bstore.Tx) error) (int, error) {
	err := func() error {
		defer sessionsWriteLock(a.Name)()

		err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
			if change != nil {
				if err := change(tx); err != nil {
					return err
				}
			}
			_, err := bstore.QueryTx[LoginSession](tx).Delete()
			return err
		})
		if err != nil {
			return err
		}
		sessions.Lock()
		defer sessions.Unlock()
		sessions.accounts[a.Name] = map[SessionToken]LoginSession{}
		if sessions.pendingFlushes[a.Name] != nil {
			sessions.pendingFlushes[a.Name] = map[SessionToken]struct{}{}
		}
		liveEndedAllSet(a.Name)
		return nil
	}()
	if err != nil {
		return 0, err
	}
	return liveLoginsEnd(a.Name, func(*liveLogin) bool { return true }), nil
}
