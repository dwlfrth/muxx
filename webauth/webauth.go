/*
Package webauth handles authentication and session/csrf token management for
the web interfaces (admin, account, mail).

Authentication of web requests is through a session token in a cookie. For API
requests, and other requests where the frontend can send custom headers, a
header ("x-mox-csrf") with a CSRF token is also required and verified to belong
to the session token. For other form POSTS, a field "csrf" is required. Session
tokens and CSRF tokens are different randomly generated values. Session cookies
are "httponly", samesite "strict", and with the path set to the root of the
webadmin/webaccount/webmail. Cookies set over HTTPS are marked "secure".
Cookies don't have an expiration, they can be extended indefinitely by using
them.

To login, a call to LoginPrep must first be made. It sets a random login token
in a cookie, and returns it. The loginToken must be passed to the Login call,
along with login credentials. If the loginToken is missing, the login attempt
fails before checking any credentials. This should prevent third party websites
from tricking a browser into logging in.

Sessions are stored server-side, and their lifetime automatically extended each
time they are used. This makes it easy to invalidate existing sessions after a
password change, and keeps the frontend free from handling long-term vs
short-term sessions.

Sessions for the admin interface have a lifetime of 12 hours after last use,
are only stored in memory (don't survive a server restart), and only 10
sessions can exist at a time (the oldest session is dropped).

Sessions for the account and mail interfaces have a lifetime of 24 hours after
last use, are kept in memory and stored in the database (do survive a server
restart), and only 100 sessions can exist per account (the oldest session is
dropped).
*/
package webauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/mjl-/sherpa"

	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

// BadAuthDelay is the delay before responding in case of bad authentication attempt.
var BadAuthDelay = time.Second

// SessionAuth handles login and session storage, used for both account and
// admin authentication.
type SessionAuth interface {
	// Login verifies the password, and the second factor code if the account has
	// one. Valid indicates the attempt was successful. If disabled is true, the error
	// must be non-nil and contain details. A missing code is error
	// store.ErrTOTPRequired.
	login(ctx context.Context, log mlog.Log, username, password, code string) (valid bool, disabled bool, accountName string, rerr error)

	// Add a new session for account and login address. Groups are those from the
	// identity provider for single sign-on, for permission checks. Checked is a time
	// before the credentials were checked, see store.SessionAdd.
	add(ctx context.Context, log mlog.Log, accountName string, loginAddress string, groups []string, viaOIDC bool, checked time.Time) (sessionToken store.SessionToken, csrfToken store.CSRFToken, rerr error)

	// Use an existing session. If csrfToken is empty, no CSRF check must be done.
	// Otherwise the CSRF token must be associated with the session token, as returned
	// by add. If the token is not valid (e.g. expired, unknown, malformed), an error
	// must be returned.
	use(ctx context.Context, log mlog.Log, accountName string, sessionToken store.SessionToken, csrfToken store.CSRFToken) (loginAddress string, rerr error)

	// Removes a session, invalidating any future use. Must return an error if the
	// session is not valid.
	remove(ctx context.Context, log mlog.Log, accountName string, sessionToken store.SessionToken) error
}

// loginAttempt initializes a loginAttempt, for adding to the store after filling in the results and other details.
func loginAttempt(clientIP string, r *http.Request, protocol, authMech string) store.LoginAttempt {
	return store.LoginAttempt{
		RemoteIP:  clientIP,
		TLS:       store.LoginAttemptTLS(r.TLS),
		Protocol:  protocol,
		AuthMech:  authMech,
		UserAgent: r.UserAgent(),
		Result:    store.AuthError, // Replaced by caller.
	}
}

// Check authentication for a request based on session token in cookie and matching
// csrf in case requireCSRF is set (from header, unless formCSRF is set). Also
// performs rate limiting.
//
// If the returned boolean is true, the request is authenticated. If the returned
// boolean is false, an HTTP error response has already been returned. If rate
// limiting applies (after too many failed authentication attempts), an HTTP status
// 429 is returned. Otherwise, for API requests an error object with either code
// "user:noAuth" or "user:badAuth" is returned. Other unauthenticated requests
// result in HTTP status 403.
//
// sessionAuth verifies login attempts and handles session management.
//
// kind is used for the cookie name (webadmin, webaccount, webmail), and for
// logging/metrics.
func Check(ctx context.Context, log mlog.Log, sessionAuth SessionAuth, kind string, isForwarded bool, w http.ResponseWriter, r *http.Request, isAPI, requireCSRF, postFormCSRF bool) (accountName string, sessionToken store.SessionToken, loginAddress string, ok bool) {
	// Respond with an authentication error.
	respondAuthError := func(code, msg string) {
		if isAPI {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			var result = struct {
				Error sherpa.Error `json:"error"`
			}{
				sherpa.Error{Code: code, Message: msg},
			}
			err := json.NewEncoder(w).Encode(result)
			log.Check(err, "writing error response")
		} else {
			http.Error(w, "403 - forbidden - "+msg, http.StatusForbidden)
		}
	}

	// The frontends cannot inject custom headers for all requests, e.g. images loaded
	// as resources. For those, we don't require the CSRF and rely on the session
	// cookie with samesite=strict.
	// todo future: possibly get a session-tied value to use in paths for resources, and verify server-side that it matches the session token.
	var csrfValue string
	if requireCSRF && postFormCSRF {
		// Read before the session is checked, so limited: the form is small.
		LimitBody(log, w, r)
		csrfValue = r.PostFormValue("csrf")
	} else {
		csrfValue = r.Header.Get("x-mox-csrf")
	}
	csrfToken := store.CSRFToken(csrfValue)
	if requireCSRF && csrfToken == "" {
		respondAuthError("user:noAuth", "missing required csrf header")
		return "", "", "", false
	}

	// Cookies are named "webmailsession", "webaccountsession", "webadminsession".
	cookie, _ := r.Cookie(kind + "session")
	if cookie == nil {
		respondAuthError("user:noAuth", fmt.Sprintf("no session for %q web interface", strings.TrimPrefix(kind, "web")))
		return "", "", "", false
	}

	ip := ClientIP(log, isForwarded, r)
	if ip == nil {
		respondAuthError("user:noAuth", "cannot find ip for rate limit check (missing x-forwarded-for header?)")
		return "", "", "", false
	}
	start := time.Now()
	if !mox.LimiterFailedAuth.Add(ip, start, 1) {
		metrics.AuthenticationRatelimitedInc(kind)
		http.Error(w, "429 - too many auth attempts", http.StatusTooManyRequests)
		return
	}

	la := loginAttempt(ip.String(), r, kind, "websession")
	defer func() {
		store.LoginAttemptAdd(context.Background(), log, la)
	}()

	// Cookie values are of the form: token SP accountname.
	// For admin sessions, the accountname is empty (there is no login address either).
	t := strings.SplitN(cookie.Value, " ", 2)
	if len(t) != 2 {
		time.Sleep(BadAuthDelay)
		respondAuthError("user:badAuth", "malformed session")
		return "", "", "", false
	}
	sessionToken = store.SessionToken(t[0])

	var err error
	accountName, err = url.QueryUnescape(t[1])
	if err != nil {
		time.Sleep(BadAuthDelay)
		respondAuthError("user:badAuth", "malformed session account name")
		return "", "", "", false
	}
	la.AccountName = accountName

	loginAddress, err = sessionAuth.use(ctx, log, accountName, sessionToken, csrfToken)
	if err != nil {
		if _, ok := mox.Conf.Account(accountName); !ok && accountName != adminPasswordName {
			// Anyone can put any name in the cookie, and records are kept per name.
			la.AccountName = ""
		}
		la.Result = store.AuthBadCredentials
		time.Sleep(BadAuthDelay)
		respondAuthError("user:badAuth", err.Error())
		return "", "", "", false
	}
	la.LoginAddress = loginAddress

	mox.LimiterFailedAuth.Reset(ip, start)
	la.Result = store.AuthSuccess

	// Add to HTTP logging that this is an authenticated request.
	if lw, ok := w.(interface{ AddAttr(a slog.Attr) }); ok {
		lw.AddAttr(slog.String("authaccount", accountName))
	}
	return accountName, sessionToken, loginAddress, true
}

// PreLoginMaxBody is the maximum request body for API calls made before login.
const PreLoginMaxBody = 64 * 1024

// PreLogin reports whether the request is one of the API calls made before login
// (LoginPrep, Login, LoginOIDCEnabled), which need no session. For those it limits
// the request body, and the time to send it: the API reads the whole body into
// memory, and anyone can call them.
func PreLogin(log mlog.Log, w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/api/LoginPrep", "/api/Login", "/api/LoginOIDCEnabled":
	default:
		return false
	}
	LimitBody(log, w, r)
	return true
}

// LimitBody limits the request body to PreLoginMaxBody, sent within 30 seconds,
// for requests read before login, which anyone can make: without it, one request
// of 200 MB to autodiscover took 859 MB of memory, and form parsing writes file
// parts of any size to temporary files.
func LimitBody(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, PreLoginMaxBody)
	err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		log.Debugx("setting read deadline for request before login", err)
	}
}

func ClientIP(log mlog.Log, isForwarded bool, r *http.Request) net.IP {
	if isForwarded {
		return net.ParseIP(ForwardedIP(r))
	}

	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return net.ParseIP(host)
}

// ForwardedIP returns the client's address from the X-Forwarded-For header: the
// last one, added by the reverse proxy in front of muxx. The ones before it come
// from the client or from proxies before it, so anyone can make them up, e.g. to
// get a fresh rate limit with each login attempt. Header lines after the first
// count too: Get only reads the first.
func ForwardedIP(r *http.Request) string {
	l := r.Header.Values("X-Forwarded-For")
	if len(l) == 0 {
		return ""
	}
	t := strings.Split(l[len(l)-1], ",")
	return strings.TrimSpace(t[len(t)-1])
}

func isHTTPS(isForwarded bool, r *http.Request) bool {
	if isForwarded {
		return r.Header.Get("X-Forwarded-Proto") == "https"
	}
	return r.TLS != nil
}

// LoginPrep is an API call that returns a loginToken and also sets it as cookie
// with the same value. The loginToken must be passed to a subsequent call to
// Login, which will check that the loginToken and cookie are both present and
// match before checking the actual login attempt. This would prevent a third party
// site from triggering login attempts by the browser.
func LoginPrep(ctx context.Context, log mlog.Log, kind, cookiePath string, isForwarded bool, w http.ResponseWriter, r *http.Request, token string) {
	// todo future: we could sign the login token, and verify it on use, so subdomains cannot set it to known values.

	http.SetCookie(w, &http.Cookie{
		Name:     kind + "login",
		Value:    token,
		Path:     cookiePath,
		Secure:   isHTTPS(isForwarded, r),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   30, // Only for one login attempt.
	})
}

// Login handles a login attempt, checking against the rate limiter, verifying the
// credentials through sessionAuth, and setting a session token cookie on the HTTP
// response and returning the associated CSRF token.
//
// In case of a user error, a *sherpa.Error is returned that sherpa handlers can
// pass to panic. For bad credentials, the error code is "user:loginFailed".
func Login(ctx context.Context, log mlog.Log, sessionAuth SessionAuth, kind, cookiePath string, isForwarded bool, w http.ResponseWriter, r *http.Request, loginToken, username, password, code string) (store.CSRFToken, error) {
	loginCookie, _ := r.Cookie(kind + "login")
	if loginCookie == nil || loginCookie.Value != loginToken {
		msg := "missing login token cookie"
		if isForwarded && loginCookie == nil {
			msg += " (hint: reverse proxy must keep path, for login cookie)"
		}
		return "", &sherpa.Error{Code: "user:error", Message: msg}
	}

	ip := ClientIP(log, isForwarded, r)
	if ip == nil {
		return "", fmt.Errorf("cannot find ip for rate limit check (missing x-forwarded-for header?)")
	}
	start := time.Now()
	if !mox.LimiterFailedAuth.Add(ip, start, 1) {
		metrics.AuthenticationRatelimitedInc(kind)
		return "", &sherpa.Error{Code: "user:error", Message: "too many authentication attempts"}
	}

	username = norm.NFC.String(username)
	// Without username and password, which no password login has, the code completes
	// a login through single sign-on that needs the account's own second factor.
	var pending *oidcPending
	if username == "" && password == "" {
		c, _ := r.Cookie(kind + "oidc2fa")
		if c == nil {
			return "", &sherpa.Error{Code: "user:oidcExpired", Message: "single sign-on login expired, log in again"}
		}
		p, ok := oidcPendingParse(kind, c.Value, start)
		if !ok {
			return "", &sherpa.Error{Code: "user:oidcExpired", Message: "single sign-on login expired, log in again"}
		}
		pending = &p
	}
	var valid, disabled bool
	var accountName string
	var err error
	method := "weblogin"
	if pending != nil {
		valid, disabled, accountName, err = oidcSecondFactor(ctx, log, sessionAuth, *pending, code)
		username, method = pending.Email, "oidc"
	} else {
		valid, disabled, accountName, err = sessionAuth.login(ctx, log, username, password, code)
	}
	la := loginAttempt(ip.String(), r, kind, method)
	la.LoginAddress = username
	la.AccountName = accountName
	defer func() {
		store.LoginAttemptAdd(context.Background(), log, la)
	}()
	if disabled {
		la.Result = store.AuthLoginDisabled
		return "", &sherpa.Error{Code: "user:loginFailed", Message: err.Error()}
	} else if errors.Is(err, store.ErrTOTPRequired) {
		// Counts as a failed attempt for the rate limiter until the code is given.
		la.Result = store.AuthBadCredentials
		return "", &sherpa.Error{Code: "user:totpRequired", Message: err.Error()}
	} else if err != nil {
		la.Result = store.AuthError
		return "", fmt.Errorf("evaluating login attempt: %v", err)
	} else if !valid {
		time.Sleep(BadAuthDelay)
		la.Result = store.AuthBadCredentials
		return "", &sherpa.Error{Code: "user:loginFailed", Message: "invalid credentials"}
	}
	la.Result = store.AuthSuccess
	mox.LimiterFailedAuth.Reset(ip, start)

	var groups []string
	if pending != nil {
		groups = pending.Groups
	}
	sessionToken, csrfToken, err := sessionAuth.add(ctx, log, accountName, username, groups, pending != nil, start)
	if errors.Is(err, store.ErrUnknownCredentials) {
		la.Result = store.AuthBadCredentials
		return "", &sherpa.Error{Code: "user:loginFailed", Message: "invalid credentials"}
	} else if err != nil {
		la.Result = store.AuthError
		log.Errorx("adding session after login", err)
		return "", fmt.Errorf("adding session: %v", err)
	}
	setSessionCookie(w, r, kind, cookiePath, isForwarded, sessionToken, accountName)
	if pending != nil {
		http.SetCookie(w, &http.Cookie{Name: kind + "oidc2fa", Path: cookiePath, Secure: isHTTPS(isForwarded, r), HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		// For the login address, which the page does not know.
		oidcCSRFCookie(w, r, kind, cookiePath, isForwarded, csrfToken, username)
	}
	return csrfToken, nil
}

// setSessionCookie sets the session cookie and removes the login cookie.
func setSessionCookie(w http.ResponseWriter, r *http.Request, kind, cookiePath string, isForwarded bool, sessionToken store.SessionToken, accountName string) {
	// Add session cookie.
	http.SetCookie(w, &http.Cookie{
		Name: kind + "session",
		// Cookies values are ascii only, so we keep the account name query escaped.
		Value:    string(sessionToken) + " " + url.QueryEscape(accountName),
		Path:     cookiePath,
		Secure:   isHTTPS(isForwarded, r),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		// We don't set a max-age. These makes cookies per-session. Browsers are rarely
		// restarted nowadays, and they have "continue where you left off", keeping session
		// cookies. Our sessions are only valid for max 1 day. Convenience can come from
		// the browser remembering the password.
	})
	// Remove cookie used during login.
	http.SetCookie(w, &http.Cookie{
		Name:     kind + "login",
		Path:     cookiePath,
		Secure:   isHTTPS(isForwarded, r),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1, // Delete cookie
	})
}

// Logout removes the session token through sessionAuth, and clears the session
// cookie through the HTTP response.
func Logout(ctx context.Context, log mlog.Log, sessionAuth SessionAuth, kind, cookiePath string, isForwarded bool, w http.ResponseWriter, r *http.Request, accountName string, sessionToken store.SessionToken) error {
	err := sessionAuth.remove(ctx, log, accountName, sessionToken)
	if err != nil {
		return fmt.Errorf("removing session: %w", err)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     kind + "session",
		Path:     cookiePath,
		Secure:   isHTTPS(isForwarded, r),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1, // Delete cookie.
	})
	return nil
}
