package webauth

import (
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dwlfrth/muxx/authz"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

// Single sign-on with OpenID Connect, authorization code flow with PKCE, for a
// confidential client. The ID token comes directly from the token endpoint over
// TLS, so its signature is not checked, as OpenID Connect Core 1.0 section
// 3.1.3.7, item 6, allows.

// OIDCEnabled returns whether single sign-on is configured.
func OIDCEnabled() bool {
	return mox.Conf.Static.OIDC != nil
}

var oidcHTTPClient = &http.Client{Timeout: 30 * time.Second}

type oidcProvider struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
}

var oidcDiscovery struct {
	sync.Mutex
	issuer  string
	p       oidcProvider
	fetched time.Time
	// The last failed fetch, kept for a minute: each login waited for the lock and
	// then for its own fetch, up to 30 seconds, while the provider was down.
	failIssuer string
	failed     time.Time
	failErr    error
}

// oidcHTTPSRequired fails for a URL that is not https, except to localhost, for
// testing with a local provider.
func oidcHTTPSRequired(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("parsing url: %v", err)
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("url must be https")
}

// oidcProviderGet returns the provider configuration, fetched at most once an
// hour, and after a failure at most once a minute.
func oidcProviderGet(ctx context.Context, conf config.OIDC) (oidcProvider, error) {
	oidcDiscovery.Lock()
	defer oidcDiscovery.Unlock()
	if oidcDiscovery.issuer == conf.Issuer && time.Since(oidcDiscovery.fetched) < time.Hour {
		return oidcDiscovery.p, nil
	}
	if oidcDiscovery.failIssuer == conf.Issuer && time.Since(oidcDiscovery.failed) < time.Minute {
		return oidcProvider{}, oidcDiscovery.failErr
	}
	// Without the client's cancellation: the result, also a failure, is for everyone.
	// The HTTP client has a timeout.
	p, err := oidcProviderFetch(context.WithoutCancel(ctx), conf)
	if err != nil {
		oidcDiscovery.failIssuer, oidcDiscovery.failed, oidcDiscovery.failErr = conf.Issuer, time.Now(), err
		return oidcProvider{}, err
	}
	oidcDiscovery.issuer, oidcDiscovery.p, oidcDiscovery.fetched = conf.Issuer, p, time.Now()
	oidcDiscovery.failIssuer = ""
	return p, nil
}

func oidcProviderFetch(ctx context.Context, conf config.OIDC) (oidcProvider, error) {
	if err := oidcHTTPSRequired(conf.Issuer); err != nil {
		return oidcProvider{}, fmt.Errorf("issuer: %v", err)
	}
	u := strings.TrimRight(conf.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return oidcProvider{}, err
	}
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return oidcProvider{}, fmt.Errorf("fetching provider configuration: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oidcProvider{}, fmt.Errorf("fetching provider configuration: status %s", resp.Status)
	}
	var p oidcProvider
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p); err != nil {
		return oidcProvider{}, fmt.Errorf("parsing provider configuration: %v", err)
	}
	if p.Issuer != conf.Issuer {
		return oidcProvider{}, fmt.Errorf("provider configuration has issuer %q, configured is %q", p.Issuer, conf.Issuer)
	}
	if err := oidcHTTPSRequired(p.TokenEndpoint); err != nil {
		return oidcProvider{}, fmt.Errorf("token endpoint: %v", err)
	}
	if p.AuthorizationEndpoint == "" {
		return oidcProvider{}, errors.New("provider configuration has no authorization endpoint")
	}
	return p, nil
}

// How long a login at the provider may take.
const oidcLoginLifetime = 10 * time.Minute

func randomToken() string {
	buf := make([]byte, 32)
	cryptorand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func oidcRedirectURI(isForwarded bool, r *http.Request, cookiePath string) string {
	scheme := "http"
	if isHTTPS(isForwarded, r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host + cookiePath + "oidc/callback"
}

// OIDCLogin redirects to the identity provider to log in to the web interface
// of kind, e.g. "webmail".
func OIDCLogin(ctx context.Context, log mlog.Log, kind, cookiePath string, isForwarded bool, w http.ResponseWriter, r *http.Request) {
	conf := mox.Conf.Static.OIDC
	if conf == nil {
		http.NotFound(w, r)
		return
	}
	p, err := oidcProviderGet(ctx, *conf)
	if err != nil {
		log.Errorx("oidc provider configuration", err)
		http.Error(w, "500 - internal server error - identity provider not available", http.StatusInternalServerError)
		return
	}

	state, nonce, verifier := randomToken(), randomToken(), randomToken()

	// The login in progress is kept in this browser, not on the server, so
	// unfinished logins cannot fill the server's memory. It binds the callback to
	// this browser. Lax: the callback is a navigation from the provider's site.
	http.SetCookie(w, &http.Cookie{
		Name:     kind + "oidcstate",
		Value:    state + "." + nonce + "." + verifier,
		Path:     cookiePath,
		Secure:   isHTTPS(isForwarded, r),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oidcLoginLifetime / time.Second),
	})

	scopes := conf.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {conf.ClientID},
		"redirect_uri":          {oidcRedirectURI(isForwarded, r, cookiePath)},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	u := p.AuthorizationEndpoint
	if strings.Contains(u, "?") {
		u += "&"
	} else {
		u += "?"
	}
	http.Redirect(w, r, u+q.Encode(), http.StatusSeeOther)
}

// oidcPending is a login through the identity provider that still needs the
// account's own second factor: the account has two-factor authentication on, and
// no address at a domain with LoginOIDC, which would make single sign-on its
// second factor. It is kept in the browser, in cookie <kind>oidc2fa, signed with
// a key only this process has, so pending logins hold no memory on the server.
// Login completes it with the code.
type oidcPending struct {
	Kind    string   `json:"k"`
	Account string   `json:"a"`
	Email   string   `json:"e"`
	Groups  []string `json:"g"` // Only those in AdminGroups, the only ones checked, to keep the cookie small.
	Expires int64    `json:"x"`
}

// How long the code may take after the login at the provider.
const oidcPendingLifetime = 5 * time.Minute

var oidcPendingKey = func() []byte {
	buf := make([]byte, 32)
	cryptorand.Read(buf)
	return buf
}()

func oidcPendingMAC(payload []byte) []byte {
	m := hmac.New(sha256.New, oidcPendingKey)
	m.Write(payload)
	return m.Sum(nil)
}

func oidcPendingSign(p oidcPending) string {
	payload, _ := json.Marshal(p) // Cannot fail for these types.
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(oidcPendingMAC(payload))
}

// oidcPendingParse returns the pending login in cookie value s, if it is signed
// by this process, for web interface kind, and not expired.
func oidcPendingParse(kind, s string, now time.Time) (oidcPending, bool) {
	ps, ms, ok := strings.Cut(s, ".")
	if !ok {
		return oidcPending{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(ps)
	if err != nil {
		return oidcPending{}, false
	}
	mac, err := base64.RawURLEncoding.DecodeString(ms)
	if err != nil || !hmac.Equal(mac, oidcPendingMAC(payload)) {
		return oidcPending{}, false
	}
	var p oidcPending
	if json.Unmarshal(payload, &p) != nil || p.Kind != kind || now.Unix() > p.Expires {
		return oidcPending{}, false
	}
	return p, true
}

// oidcSecondFactor completes a pending login with the account's second factor
// code. What the login at the provider was checked for is checked again: the
// account, its login not disabled, and admin rights for an admin login.
func oidcSecondFactor(ctx context.Context, log mlog.Log, sessionAuth SessionAuth, p oidcPending, code string) (valid, disabled bool, accName string, rerr error) {
	acc, accName, _, err := store.OpenEmail(log, p.Email, true)
	if errors.Is(err, store.ErrLoginDisabled) {
		return false, true, accName, err // Returning error, for its message.
	} else if errors.Is(err, store.ErrUnknownCredentials) {
		return false, false, accName, nil
	} else if err != nil {
		return false, false, accName, err
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	if accName != p.Account {
		return false, false, accName, nil
	}
	if sessionAuth == Admin {
		allowed, err := authz.Check(ctx, log, authz.Request{Account: accName, Groups: p.Groups, Action: authz.ActionAdmin})
		if err != nil {
			return false, false, accName, fmt.Errorf("checking admin rights: %v", err)
		} else if !allowed {
			return false, false, accName, nil
		}
	}
	if err := acc.TOTPVerify(ctx, log, code); errors.Is(err, store.ErrTOTPInvalid) {
		return false, false, accName, nil
	} else if err != nil {
		return false, false, accName, err
	}
	return true, false, accName, nil
}

// oidcCSRFCookie passes the CSRF token of a session from a login through single
// sign-on to the page, with the login address that the login form would have
// kept, in cookie <kind>oidccsrf, read and removed by the page's JavaScript.
func oidcCSRFCookie(w http.ResponseWriter, r *http.Request, kind, cookiePath string, isForwarded bool, csrfToken store.CSRFToken, email string) {
	http.SetCookie(w, &http.Cookie{
		Name:     kind + "oidccsrf",
		Value:    url.PathEscape(string(csrfToken) + " " + email),
		Path:     cookiePath,
		Secure:   isHTTPS(isForwarded, r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   60,
	})
}

// OIDCCallback completes a login through the identity provider: it creates a
// session, passes the CSRF token to the page in a short-lived cookie
// <kind>oidccsrf, and redirects to the web interface. If the account's own
// second factor is needed (see oidcPending), it redirects to the web interface
// with "#oidc2fa" instead, whose login form asks for the code.
func OIDCCallback(ctx context.Context, log mlog.Log, sessionAuth SessionAuth, kind, cookiePath string, isForwarded bool, w http.ResponseWriter, r *http.Request) {
	conf := mox.Conf.Static.OIDC
	if conf == nil {
		http.NotFound(w, r)
		return
	}

	ip := ClientIP(log, isForwarded, r)
	la := loginAttempt(ip.String(), r, kind, "oidc")
	defer func() {
		store.LoginAttemptAdd(context.Background(), log, la)
	}()
	fail := func(status int, msg string, err error) {
		log.Infox("oidc login failed", err, slog.String("reason", msg))
		if la.Result == store.AuthError && status != http.StatusInternalServerError {
			la.Result = store.AuthBadCredentials
		}
		http.Error(w, fmt.Sprintf("%d - %s - %s", status, http.StatusText(status), msg), status)
	}

	// Remove the state cookie, whatever happens.
	http.SetCookie(w, &http.Cookie{Name: kind + "oidcstate", Path: cookiePath, Secure: isHTTPS(isForwarded, r), HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})

	q := r.URL.Query()
	state := q.Get("state")
	var cookieState, nonce, verifier string
	if c, _ := r.Cookie(kind + "oidcstate"); c != nil {
		if t := strings.Split(c.Value, "."); len(t) == 3 {
			cookieState, nonce, verifier = t[0], t[1], t[2]
		}
	}
	// The provider accepts a code only once, so a replayed callback fails there.
	if state == "" || cookieState == "" || subtle.ConstantTimeCompare([]byte(cookieState), []byte(state)) != 1 {
		fail(http.StatusBadRequest, "login was not started in this browser, or took too long", nil)
		return
	}
	if e := q.Get("error"); e != "" {
		// Only the code, a defined set of tokens: the description is free text.
		fail(http.StatusForbidden, "identity provider refused: "+url.QueryEscape(e), nil)
		return
	}
	// Counted as a failed login until it succeeds, as for password logins: each
	// callback makes a request to the provider, with a code the client chose.
	start := time.Now()
	if ip == nil {
		fail(http.StatusInternalServerError, "cannot find ip for rate limit check", nil)
		return
	} else if !mox.LimiterFailedAuth.Add(ip, start, 1) {
		metrics.AuthenticationRatelimitedInc(kind)
		fail(http.StatusTooManyRequests, "too many authentication attempts", nil)
		return
	}

	p, err := oidcProviderGet(ctx, *conf)
	if err != nil {
		fail(http.StatusInternalServerError, "identity provider not available", err)
		return
	}
	claims, err := oidcExchange(ctx, *conf, p, q.Get("code"), verifier, nonce, oidcRedirectURI(isForwarded, r, cookiePath))
	if err != nil {
		fail(http.StatusForbidden, "verifying login at identity provider", err)
		return
	}

	emailClaim := conf.EmailClaim
	if emailClaim == "" {
		emailClaim = "email"
	}
	email, _ := claims[emailClaim].(string)
	// Some providers send it as a string.
	if v, ok := claims["email_verified"]; ok && v != true && v != "true" {
		fail(http.StatusForbidden, "email address not verified at identity provider", nil)
		return
	}
	la.LoginAddress = email
	acc, accName, _, err := store.OpenEmail(log, email, true)
	la.AccountName = accName
	if err != nil {
		if errors.Is(err, store.ErrLoginDisabled) {
			la.Result = store.AuthLoginDisabled
		}
		fail(http.StatusForbidden, "no account for this login", err)
		return
	}
	// Single sign-on is the second factor only for accounts with LoginOIDC.
	var needCode bool
	if !store.LoginOIDC(accName) {
		needCode, _, err = acc.TOTPStatus(ctx)
	}
	cerr := acc.Close()
	log.Check(cerr, "closing account")
	if err != nil {
		fail(http.StatusInternalServerError, "checking two-factor authentication", err)
		return
	}

	groupsClaim := conf.GroupsClaim
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	var groups []string
	if l, ok := claims[groupsClaim].([]any); ok {
		for _, g := range l {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	}

	if sessionAuth == Admin {
		allowed, err := authz.Check(ctx, log, authz.Request{Account: accName, Groups: groups, Action: authz.ActionAdmin})
		if err != nil {
			fail(http.StatusInternalServerError, "checking admin rights", err)
			return
		} else if !allowed {
			fail(http.StatusForbidden, "no admin rights", nil)
			return
		}
	}

	if needCode {
		var adminGroups []string
		for _, g := range groups {
			if slices.Contains(conf.AdminGroups, g) {
				adminGroups = append(adminGroups, g)
			}
		}
		pending := oidcPending{kind, accName, email, adminGroups, time.Now().Add(oidcPendingLifetime).Unix()}
		http.SetCookie(w, &http.Cookie{
			Name:     kind + "oidc2fa",
			Value:    oidcPendingSign(pending),
			Path:     cookiePath,
			Secure:   isHTTPS(isForwarded, r),
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(oidcPendingLifetime / time.Second),
		})
		// Like a password login without its code: a failed attempt until the code is given.
		la.Result = store.AuthBadCredentials
		http.Redirect(w, r, cookiePath+"#oidc2fa", http.StatusSeeOther)
		return
	}

	sessionToken, csrfToken, err := sessionAuth.add(ctx, log, accName, email, groups, true, start)
	if err != nil {
		fail(http.StatusInternalServerError, "adding session", err)
		return
	}
	la.Result = store.AuthSuccess
	mox.LimiterFailedAuth.Reset(ip, start)
	setSessionCookie(w, r, kind, cookiePath, isForwarded, sessionToken, accName)
	oidcCSRFCookie(w, r, kind, cookiePath, isForwarded, csrfToken, email)
	http.Redirect(w, r, cookiePath, http.StatusSeeOther)
}

// oidcExchange exchanges the authorization code for an ID token at the token
// endpoint, and returns its verified claims.
func oidcExchange(ctx context.Context, conf config.OIDC, p oidcProvider, code, verifier, nonce, redirectURI string) (map[string]any, error) {
	if code == "" {
		return nil, errors.New("missing code")
	}
	secret, err := os.ReadFile(mox.ConfigDirPath(conf.ClientSecretFile))
	if err != nil {
		return nil, fmt.Errorf("reading client secret file: %v", err)
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", p.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// client_secret_basic, with form-encoded ID and secret (RFC 6749 section 2.3.1).
	req.SetBasicAuth(url.QueryEscape(conf.ClientID), url.QueryEscape(strings.TrimSpace(string(secret))))
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Only the status: the body may echo request details.
		return nil, fmt.Errorf("token request: status %s", resp.Status)
	}
	var tokens struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokens); err != nil {
		return nil, fmt.Errorf("parsing token response: %v", err)
	}

	parts := strings.Split(tokens.IDToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decoding id token: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parsing id token: %v", err)
	}
	return claims, oidcVerifyClaims(claims, conf, nonce, time.Now())
}

// oidcVerifyClaims checks the ID token claims of OpenID Connect Core 1.0
// section 3.1.3.7 that apply without signature check.
func oidcVerifyClaims(claims map[string]any, conf config.OIDC, nonce string, now time.Time) error {
	if iss, _ := claims["iss"].(string); iss != conf.Issuer {
		return fmt.Errorf("id token issuer %q, expected %q", iss, conf.Issuer)
	}
	var aud []string
	switch v := claims["aud"].(type) {
	case string:
		aud = []string{v}
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok {
				aud = append(aud, s)
			}
		}
	}
	if !slices.Contains(aud, conf.ClientID) {
		return errors.New("id token not for this client")
	}
	if azp, ok := claims["azp"].(string); ok && azp != conf.ClientID {
		return errors.New("id token authorized for another client")
	}
	exp, _ := claims["exp"].(float64)
	if now.After(time.Unix(int64(exp), 0)) {
		return errors.New("id token expired")
	}
	if n, _ := claims["nonce"].(string); n != nonce {
		return errors.New("id token nonce mismatch")
	}
	return nil
}

// OIDCHandle serves the single sign-on routes oidc/login and oidc/callback of
// a web interface, and returns whether r was for one of them.
func OIDCHandle(sessionAuth SessionAuth, kind, cookiePath string, isForwarded bool, w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/oidc/login" && r.URL.Path != "/oidc/callback" {
		return false
	}
	if r.Method != "GET" {
		http.Error(w, "405 - method not allowed - use get", http.StatusMethodNotAllowed)
		return true
	}
	ctx := context.WithValue(r.Context(), mlog.CidKey, mox.Cid())
	log := mlog.New("webauth", nil).WithContext(ctx)
	if r.URL.Path == "/oidc/login" {
		OIDCLogin(ctx, log, kind, cookiePath, isForwarded, w, r)
	} else {
		OIDCCallback(ctx, log, sessionAuth, kind, cookiePath, isForwarded, w, r)
	}
	return true
}
