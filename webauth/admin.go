package webauth

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/secure/precis"

	"github.com/dwlfrth/muxx/authz"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

// Admin is for admin logins, by an account with admin rights (see package
// authz), or with the admin password unless NoAdminPassword is set. Sessions are
// stored in memory only, with lifetime 12 hour after last use, with a maximum of
// 10 active sessions. Admin rights of an account are checked again on each use.
// Rights from the identity provider's groups only until 12 hours after the login:
// the groups are those of the login, and the provider's current ones come with
// the next login. Without that limit, someone removed from the admin group at the
// provider would stay admin while using the session.
var Admin SessionAuth = &adminSessionAuth{
	sessions: map[store.SessionToken]adminSession{},
}

const adminSessionsMax = 10

// Good chance of fitting one working day.
const adminSessionLifetime = 12 * time.Hour

type adminSession struct {
	accountName string    // Or adminPasswordName.
	groups      []string  // From the identity provider, for single sign-on.
	groupsUntil time.Time // Groups count for admin rights until then.
	// For an account: its account session, which a password change, disabled login
	// or removed account ends, and with it this admin session.
	accountSession store.SessionToken

	sessionToken store.SessionToken
	csrfToken    store.CSRFToken
	expires      time.Time
}

type adminSessionAuth struct {
	sync.Mutex
	sessions map[store.SessionToken]adminSession
}

// Name for sessions and login attempts with the admin password.
const adminPasswordName = "(admin)"

func (a *adminSessionAuth) login(ctx context.Context, log mlog.Log, username, password, code string) (valid, disabled bool, name string, rerr error) {
	if username != "" {
		valid, disabled, name, rerr = Accounts.login(ctx, log, username, password, code)
		if !valid {
			return
		}
		allowed, err := authz.Check(ctx, log, authz.Request{Account: name, Action: authz.ActionAdmin})
		if err != nil {
			return false, false, name, fmt.Errorf("checking admin rights: %v", err)
		} else if !allowed {
			log.Info("admin login by account without admin rights", slog.String("account", name))
			return false, false, name, nil
		}
		return true, false, name, nil
	}

	if mox.Conf.Static.NoAdminPassword {
		return false, false, adminPasswordName, nil
	}

	// Without the session lock: bcrypt takes a while, and every admin request
	// needs that lock.
	p := mox.ConfigDirPath(mox.Conf.Static.AdminPasswordFile)
	buf, err := os.ReadFile(p)
	if err != nil {
		return false, false, "", fmt.Errorf("reading password file: %v", err)
	}
	passwordhash := strings.TrimSpace(string(buf))
	// Transform with precis, if valid. ../rfc/8265:679
	pw, err := precis.OpaqueString.String(password)
	if err == nil {
		password = pw
	}
	if err := bcrypt.CompareHashAndPassword([]byte(passwordhash), []byte(password)); err != nil {
		return false, false, "", nil
	}

	return true, false, adminPasswordName, nil
}

func (a *adminSessionAuth) add(ctx context.Context, log mlog.Log, accountName string, loginAddress string, groups []string, viaOIDC bool, checked time.Time) (sessionToken store.SessionToken, csrfToken store.CSRFToken, rerr error) {
	var accountSession store.SessionToken
	if accountName != adminPasswordName {
		var err error
		accountSession, _, err = store.SessionAdd(ctx, log, accountName, loginAddress, viaOIDC, checked)
		if err != nil {
			return "", "", fmt.Errorf("adding account session: %v", err)
		}
	}

	a.Lock()
	defer a.Unlock()

	// Cleanup expired sessions.
	for st, s := range a.sessions {
		if time.Until(s.expires) < 0 {
			delete(a.sessions, st)
		}
	}

	// Ensure we have at most 10 sessions. The account session of one removed here
	// expires by itself: its token was never handed out.
	if len(a.sessions) >= adminSessionsMax {
		var oldest *store.SessionToken
		for _, s := range a.sessions {
			if oldest == nil || s.expires.Before(a.sessions[*oldest].expires) {
				oldest = &s.sessionToken
			}
		}
		delete(a.sessions, *oldest)
	}

	// Generate new tokens.
	var sessionData, csrfData [16]byte
	cryptorand.Read(sessionData[:])
	cryptorand.Read(csrfData[:])
	sessionToken = store.SessionToken(base64.RawURLEncoding.EncodeToString(sessionData[:]))
	csrfToken = store.CSRFToken(base64.RawURLEncoding.EncodeToString(csrfData[:]))

	// Register session.
	now := time.Now()
	a.sessions[sessionToken] = adminSession{accountName, groups, now.Add(adminSessionLifetime), accountSession, sessionToken, csrfToken, now.Add(adminSessionLifetime)}
	return sessionToken, csrfToken, nil
}

func (a *adminSessionAuth) use(ctx context.Context, log mlog.Log, accountName string, sessionToken store.SessionToken, csrfToken store.CSRFToken) (loginAddress string, rerr error) {
	a.Lock()
	s, ok := a.sessions[sessionToken]
	a.Unlock()
	if !ok || s.accountName != accountName {
		return "", fmt.Errorf("unknown session (due to server restart or 10 new admin sessions)")
	} else if time.Until(s.expires) < 0 {
		return "", fmt.Errorf("session expired (after 12 hours inactivity)")
	} else if csrfToken != "" && csrfToken != s.csrfToken {
		return "", fmt.Errorf("mismatch between csrf and session tokens")
	}

	// Rights may have been taken away since login. Checked without the lock: with
	// OpenFGA it is a network call, which must not hold up other admin requests.
	allowed := true
	if s.accountName != adminPasswordName {
		_, err := store.SessionUse(ctx, log, s.accountName, s.accountSession, "")
		if err != nil {
			log.Infox("admin session ended with its account session", err, slog.String("account", s.accountName))
			allowed = false
		} else {
			groups := s.groups
			if time.Now().After(s.groupsUntil) {
				groups = nil
			}
			ok, err := authz.Check(ctx, log, authz.Request{Account: s.accountName, Groups: groups, Action: authz.ActionAdmin})
			allowed = err == nil && ok
		}
	}

	a.Lock()
	defer a.Unlock()
	if _, ok := a.sessions[sessionToken]; !ok {
		return "", fmt.Errorf("unknown session (logged out)")
	}
	if !allowed {
		delete(a.sessions, sessionToken)
		return "", fmt.Errorf("session ended: no admin rights (from the identity provider's groups: until 12 hours after login), or the account's password changed, its login was disabled or it was removed")
	}
	s.expires = time.Now().Add(adminSessionLifetime)
	a.sessions[sessionToken] = s
	return "", nil
}

func (a *adminSessionAuth) remove(ctx context.Context, log mlog.Log, accountName string, sessionToken store.SessionToken) error {
	a.Lock()
	s, ok := a.sessions[sessionToken]
	delete(a.sessions, sessionToken)
	a.Unlock()
	if !ok {
		return fmt.Errorf("unknown session")
	}
	if s.accountSession != "" {
		err := store.SessionRemove(ctx, log, s.accountName, s.accountSession)
		log.Check(err, "removing account session of admin session")
	}
	return nil
}
