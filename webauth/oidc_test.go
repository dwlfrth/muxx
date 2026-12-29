package webauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/sherpa"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

var ctxbg = context.Background()

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

// fakeIDP is an OpenID Connect provider issuing an ID token with the claims set
// by the test, for the code it handed out.
type fakeIDP struct {
	srv       *httptest.Server
	claims    map[string]any // Merged into the ID token; "nonce" is filled in.
	challenge string         // PKCE challenge of the last authorization request.
	nonce     string
	code      string // Handed out, accepted once, like a real provider.
	codes     int
}

func newFakeIDP(t *testing.T) *fakeIDP {
	idp := &fakeIDP{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 idp.srv.URL,
			"authorization_endpoint": idp.srv.URL + "/auth",
			"token_endpoint":         idp.srv.URL + "/token",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		verifier := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if user != "muxx" || pass != "secret" || idp.code == "" || r.PostFormValue("code") != idp.code || base64.RawURLEncoding.EncodeToString(verifier[:]) != idp.challenge {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		idp.code = ""
		claims := map[string]any{"iss": idp.srv.URL, "aud": "muxx", "exp": time.Now().Add(time.Minute).Unix(), "nonce": idp.nonce}
		for k, v := range idp.claims {
			claims[k] = v
		}
		payload, _ := json.Marshal(claims)
		json.NewEncoder(w).Encode(map[string]string{"id_token": "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"})
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func TestOIDC(t *testing.T) {
	log := mlog.New("webauth", nil)
	os.RemoveAll("../testdata/webauth/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webauth/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()
	BadAuthDelay = 0
	mox.LimitersInit()

	idp := newFakeIDP(t)
	secretPath := filepath.Join(t.TempDir(), "secret")
	err = os.WriteFile(secretPath, []byte("secret\n"), 0600)
	tcheck(t, err, "write secret")
	mox.Conf.Static.OIDC = &config.OIDC{Issuer: idp.srv.URL, ClientID: "muxx", ClientSecretFile: secretPath, AdminGroups: []string{"mail-admins"}}
	defer func() { mox.Conf.Static.OIDC = nil }()

	// login runs the flow through the fake provider and returns the callback
	// response. Mangle can change the callback request.
	login := func(sessionAuth SessionAuth, kind, cookiePath string, mangle func(r *http.Request)) *http.Response {
		t.Helper()
		rr := httptest.NewRecorder()
		OIDCHandle(sessionAuth, kind, cookiePath, false, rr, httptest.NewRequest("GET", "http://mail.mox.example/oidc/login", nil))
		resp := rr.Result()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("login start: status %d", resp.StatusCode)
		}
		loc, err := url.Parse(resp.Header.Get("Location"))
		tcheck(t, err, "parse location")
		q := loc.Query()
		if loc.Path != "/auth" || q.Get("client_id") != "muxx" || q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != "http://mail.mox.example"+cookiePath+"oidc/callback" {
			t.Fatalf("bad authorization redirect %s", loc)
		}
		idp.challenge, idp.nonce = q.Get("code_challenge"), q.Get("nonce")
		idp.codes++
		idp.code = fmt.Sprintf("code%d", idp.codes)

		req := httptest.NewRequest("GET", "http://mail.mox.example/oidc/callback?code="+idp.code+"&state="+url.QueryEscape(q.Get("state")), nil)
		for _, c := range resp.Cookies() {
			req.AddCookie(c)
		}
		if mangle != nil {
			mangle(req)
		}
		rr = httptest.NewRecorder()
		OIDCHandle(sessionAuth, kind, cookiePath, false, rr, req)
		return rr.Result()
	}
	cookie := func(resp *http.Response, name string) *http.Cookie {
		for _, c := range resp.Cookies() {
			if c.Name == name && c.MaxAge >= 0 {
				return c
			}
		}
		return nil
	}
	// sessionOK checks that the session and csrf cookies of a successful login work.
	sessionOK := func(sessionAuth SessionAuth, kind string, resp *http.Response) bool {
		t.Helper()
		session, csrf := cookie(resp, kind+"session"), cookie(resp, kind+"oidccsrf")
		if session == nil || csrf == nil || csrf.HttpOnly {
			t.Fatalf("missing session or readable csrf cookie after login, status %d", resp.StatusCode)
		}
		v, err := url.PathUnescape(csrf.Value)
		tcheck(t, err, "unescape csrf cookie")
		token, address, _ := strings.Cut(v, " ")
		if address != "mjl☺@mox.example" {
			t.Fatalf("csrf cookie has login address %q, expected mjl☺@mox.example", address)
		}
		req := httptest.NewRequest("POST", "/api/Bogus", nil)
		req.AddCookie(session)
		req.Header.Set("x-mox-csrf", token)
		_, _, _, ok := Check(ctxbg, log, sessionAuth, kind, false, httptest.NewRecorder(), req, true, true, false)
		return ok
	}
	status := func(resp *http.Response, exp int) {
		t.Helper()
		if resp.StatusCode != exp {
			t.Fatalf("callback status %d, expected %d", resp.StatusCode, exp)
		}
	}

	// Account login by email claim.
	idp.claims = map[string]any{"email": "mjl☺@mox.example"}
	resp := login(Accounts, "webaccount", "/account/", nil)
	status(resp, http.StatusSeeOther)
	if !sessionOK(Accounts, "webaccount", resp) {
		t.Fatalf("session after oidc login not valid")
	}

	// Abandoned logins hold nothing on the server, so they cannot block others.
	for range 1100 {
		rr := httptest.NewRecorder()
		OIDCHandle(Accounts, "webaccount", "/account/", false, rr, httptest.NewRequest("GET", "http://mail.mox.example/oidc/login", nil))
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("starting abandoned login: status %d", rr.Code)
		}
	}
	status(login(Accounts, "webaccount", "/account/", nil), http.StatusSeeOther)

	// Failures: not started in this browser, state used twice, unknown or unverified
	// email, wrong nonce, other audience, disabled account.
	status(login(Accounts, "webaccount", "/account/", func(r *http.Request) { r.Header.Del("Cookie") }), http.StatusBadRequest)
	var replay *http.Request
	login(Accounts, "webaccount", "/account/", func(r *http.Request) { replay = r.Clone(ctxbg) })
	rr := httptest.NewRecorder()
	OIDCHandle(Accounts, "webaccount", "/account/", false, rr, replay)
	status(rr.Result(), http.StatusForbidden) // The provider refuses the used code.
	// Another login's state cookie does not fit.
	status(login(Accounts, "webaccount", "/account/", func(r *http.Request) {
		r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "state=", "state=x", 1)
	}), http.StatusBadRequest)
	for _, claims := range []map[string]any{
		{"email": "nobody@mox.example"},
		{"email": "mjl☺@mox.example", "email_verified": false},
		{"email": "mjl☺@mox.example", "email_verified": "false"},
		{"email": "mjl☺@mox.example", "nonce": "other"},
		{"email": "mjl☺@mox.example", "aud": "other"},
		{"email": "disabled@mox.example"},
	} {
		idp.claims = claims
		status(login(Accounts, "webaccount", "/account/", nil), http.StatusForbidden)
	}

	// Callbacks count as failed logins until one succeeds: past the limit, the code
	// is not sent to the provider.
	for mox.LimiterFailedAuth.Add(net.ParseIP("192.0.2.1"), time.Now(), 1) {
	}
	idp.claims = map[string]any{"email": "mjl☺@mox.example"}
	status(login(Accounts, "webaccount", "/account/", nil), http.StatusTooManyRequests)
	if idp.code == "" {
		t.Fatalf("callback past the limit of failed logins sent its code to the provider")
	}
	mox.LimitersInit()

	// Admin: by group from the provider, checked again on use; without the group
	// refused.
	idp.claims = map[string]any{"email": "mjl☺@mox.example", "groups": []string{"users"}}
	status(login(Admin, "webadmin", "/admin/", nil), http.StatusForbidden)
	idp.claims = map[string]any{"email": "mjl☺@mox.example", "groups": []string{"users", "mail-admins"}}
	resp = login(Admin, "webadmin", "/admin/", nil)
	status(resp, http.StatusSeeOther)
	if !sessionOK(Admin, "webadmin", resp) {
		t.Fatalf("admin session after oidc login not valid")
	}
	mox.Conf.Static.OIDC.AdminGroups = []string{"other"}
	if sessionOK(Admin, "webadmin", resp) {
		t.Fatalf("admin session valid after its group lost admin rights")
	}

	// LoginOIDC on the account's domain makes single sign-on its second factor: the
	// account password is refused everywhere, also with the account's address at
	// another domain, and app passwords keep working.
	acc, err := store.OpenAccount(log, "mjl☺", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
	}()
	err = acc.SetPassword(log, "test1234")
	tcheck(t, err, "set password")
	app, err := acc.AppPasswordAdd(ctxbg, log, &store.AppPassword{Name: "phone", IMAP: true, SMTP: true, WebAPI: true})
	tcheck(t, err, "add app password")
	openAuth := func(user, password, protocol string) error {
		a, _, _, err := store.OpenEmailAuth(log, user, password, false, protocol)
		if err == nil {
			err = a.Close()
			tcheck(t, err, "close account")
		}
		return err
	}
	users := []string{"mjl☺@mox.example", "mjl@other.example"}
	protocols := []string{store.ProtocolIMAP, store.ProtocolSMTP, store.ProtocolWebAPI, store.ProtocolWeb}
	for _, user := range users {
		if valid, disabled, _, err := Accounts.login(ctxbg, log, user, "test1234", ""); !valid || disabled || err != nil {
			t.Fatalf("web login %s before LoginOIDC: valid %v, disabled %v, err %v", user, valid, disabled, err)
		}
		for _, p := range protocols {
			tcheck(t, openAuth(user, "test1234", p), "password before LoginOIDC for "+p)
		}
	}

	// On the account's default domain, and on another domain it has an address at
	// (an account's default domain can be empty).
	for _, domName := range []string{"mox.example", "other.example"} {
		origDomain := mox.Conf.Dynamic.Domains[domName]
		d := origDomain
		d.LoginOIDC = true
		mox.Conf.Dynamic.Domains[domName] = d
		// The message comes before the password check, so it must not tell whether an
		// address exists: an unknown address at the domain gets it too.
		for _, user := range append(users, "unknown@"+domName) {
			valid, disabled, _, err := Accounts.login(ctxbg, log, user, "wrong-password", "")
			atDomain := strings.HasSuffix(user, "@"+domName)
			if valid || disabled != atDomain || atDomain != (err != nil && strings.Contains(err.Error(), "single sign-on")) {
				t.Fatalf("web login %s with wrong password and LoginOIDC on %s: valid %v, disabled %v, err %v", user, domName, valid, disabled, err)
			}
		}
		for _, user := range users {
			if valid, _, _, _ := Accounts.login(ctxbg, log, user, "test1234", ""); valid {
				t.Fatalf("web login %s with password and LoginOIDC on %s: valid", user, domName)
			}
			for _, p := range protocols {
				if err := openAuth(user, "test1234", p); !errors.Is(err, store.ErrUnknownCredentials) {
					t.Fatalf("password for %s %s with LoginOIDC on %s: got %v, expected ErrUnknownCredentials", user, p, domName, err)
				}
			}
			for _, p := range []string{store.ProtocolIMAP, store.ProtocolSMTP, store.ProtocolWebAPI} {
				tcheck(t, openAuth(user, app, p), "app password with LoginOIDC for "+p)
			}
		}
		mox.Conf.Dynamic.Domains[domName] = origDomain
	}

	// With the account's own two-factor authentication on and no LoginOIDC, single
	// sign-on asks for its code too: the callback makes no session but a pending
	// login, which Login completes with the code, without username and password.
	mox.LimitersInit()
	_, uri, err := acc.TOTPSetupStart(ctxbg, "mail.mox.example", "mjl☺@mox.example")
	tcheck(t, err, "totp setup")
	uriParsed, err := url.Parse(uri)
	tcheck(t, err, "parse otpauth uri")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(uriParsed.Query().Get("secret"))
	tcheck(t, err, "decode totp secret")
	codeAt := func(offset int64) string {
		var msg [8]byte
		binary.BigEndian.PutUint64(msg[:], uint64(time.Now().Unix()/30+offset))
		m := hmac.New(sha1.New, secret)
		m.Write(msg[:])
		h := m.Sum(nil)
		o := h[len(h)-1] & 0x0f
		return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:o+4])&0x7fffffff)%1000000)
	}
	recoveryCodes, err := acc.TOTPSetupConfirm(ctxbg, log, codeAt(0))
	tcheck(t, err, "totp confirm")

	pendingLogin := func(sessionAuth SessionAuth, kind, cookiePath string) *http.Cookie {
		t.Helper()
		resp := login(sessionAuth, kind, cookiePath, nil)
		status(resp, http.StatusSeeOther)
		if loc := resp.Header.Get("Location"); loc != cookiePath+"#oidc2fa" {
			t.Fatalf("callback redirect to %q, expected %q", loc, cookiePath+"#oidc2fa")
		}
		if cookie(resp, kind+"session") != nil {
			t.Fatalf("session cookie before the code was given")
		}
		c := cookie(resp, kind+"oidc2fa")
		if c == nil || !c.HttpOnly {
			t.Fatalf("missing or readable pending login cookie")
		}
		return c
	}
	// codeLogin calls Login as the login form does in the code step.
	codeLogin := func(sessionAuth SessionAuth, kind, cookiePath string, pending *http.Cookie, code string) (*http.Response, error) {
		t.Helper()
		req := httptest.NewRequest("POST", "http://mail.mox.example"+cookiePath+"api/Login", nil)
		req.AddCookie(&http.Cookie{Name: kind + "login", Value: "logintoken"})
		if pending != nil {
			req.AddCookie(pending)
		}
		rr := httptest.NewRecorder()
		_, err := Login(ctxbg, log, sessionAuth, kind, cookiePath, false, rr, req, "logintoken", "", "", code)
		return rr.Result(), err
	}
	errCode := func(err error, exp string) {
		t.Helper()
		var serr *sherpa.Error
		if !errors.As(err, &serr) || serr.Code != exp {
			t.Fatalf("got error %v, expected code %s", err, exp)
		}
	}

	pending := pendingLogin(Accounts, "webaccount", "/account/")
	_, err = codeLogin(Accounts, "webaccount", "/account/", pending, "")
	errCode(err, "user:totpRequired")
	_, err = codeLogin(Accounts, "webaccount", "/account/", pending, "000000")
	errCode(err, "user:loginFailed")
	_, err = codeLogin(Accounts, "webaccount", "/account/", nil, codeAt(1))
	errCode(err, "user:oidcExpired")
	tampered := *pending
	tampered.Value = strings.Replace(tampered.Value, ".", "x.", 1)
	_, err = codeLogin(Accounts, "webaccount", "/account/", &tampered, codeAt(1))
	errCode(err, "user:oidcExpired")
	// Pending for another web interface.
	_, err = codeLogin(Accounts, "webmail", "/webmail/", &http.Cookie{Name: "webmailoidc2fa", Value: pending.Value}, codeAt(1))
	errCode(err, "user:oidcExpired")
	resp, err = codeLogin(Accounts, "webaccount", "/account/", pending, codeAt(1))
	tcheck(t, err, "login with code after single sign-on")
	if !sessionOK(Accounts, "webaccount", resp) {
		t.Fatalf("session after single sign-on with code not valid")
	}
	if c := cookie(resp, "webaccountoidc2fa"); c != nil {
		t.Fatalf("pending login cookie kept after completing the login")
	}
	// A code is accepted once.
	_, err = codeLogin(Accounts, "webaccount", "/account/", pendingLogin(Accounts, "webaccount", "/account/"), codeAt(1))
	errCode(err, "user:loginFailed")
	if _, ok := oidcPendingParse("webaccount", pending.Value, time.Now().Add(oidcPendingLifetime+time.Second)); ok {
		t.Fatalf("pending login valid after its lifetime")
	}

	// Admin: the code, here a recovery code, and admin rights from the provider's
	// group, checked again when the code is given.
	mox.Conf.Static.OIDC.AdminGroups = []string{"mail-admins"}
	idp.claims = map[string]any{"email": "mjl☺@mox.example", "groups": []string{"users", "mail-admins"}}
	pending = pendingLogin(Admin, "webadmin", "/admin/")
	mox.Conf.Static.OIDC.AdminGroups = []string{"other"}
	_, err = codeLogin(Admin, "webadmin", "/admin/", pending, recoveryCodes[0])
	errCode(err, "user:loginFailed")
	mox.Conf.Static.OIDC.AdminGroups = []string{"mail-admins"}
	resp, err = codeLogin(Admin, "webadmin", "/admin/", pending, recoveryCodes[1])
	tcheck(t, err, "admin login with recovery code after single sign-on")
	if !sessionOK(Admin, "webadmin", resp) {
		t.Fatalf("admin session after single sign-on with code not valid")
	}

	// With LoginOIDC, single sign-on is the second factor: no code asked.
	idp.claims = map[string]any{"email": "mjl☺@mox.example"}
	d := mox.Conf.Dynamic.Domains["mox.example"]
	d.LoginOIDC = true
	mox.Conf.Dynamic.Domains["mox.example"] = d
	resp = login(Accounts, "webaccount", "/account/", nil)
	status(resp, http.StatusSeeOther)
	if !sessionOK(Accounts, "webaccount", resp) {
		t.Fatalf("session after single sign-on with LoginOIDC not valid")
	}
	d.LoginOIDC = false
	mox.Conf.Dynamic.Domains["mox.example"] = d
	err = acc.TOTPDisable(ctxbg, log)
	tcheck(t, err, "disable totp")

	// Without OIDC configured, the domain setting does nothing.
	origDomain := mox.Conf.Dynamic.Domains["mox.example"]
	d = origDomain
	d.LoginOIDC = true
	mox.Conf.Dynamic.Domains["mox.example"] = d
	oidcConf := mox.Conf.Static.OIDC
	mox.Conf.Static.OIDC = nil
	tcheck(t, openAuth("mjl☺@mox.example", "test1234", store.ProtocolIMAP), "password with LoginOIDC but no OIDC")
	mox.Conf.Static.OIDC = oidcConf
	mox.Conf.Dynamic.Domains["mox.example"] = origDomain
}

// TestOIDCProviderFailCache checks that a failed fetch of the provider
// configuration is kept for a minute: each login fetched it again, waiting up to
// 30 seconds each, one after the other, while the provider was down.
func TestOIDCProviderFailCache(t *testing.T) {
	var fetches int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches++
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	defer func() { oidcDiscovery.failIssuer = "" }()
	for range 3 {
		if _, err := oidcProviderGet(ctxbg, config.OIDC{Issuer: srv.URL}); err == nil {
			t.Fatalf("provider configuration from a failing provider")
		}
	}
	if fetches != 1 {
		t.Fatalf("%d fetches from a failing provider, expected 1", fetches)
	}
}

// TestOIDCProviderClientGone checks that a client that disconnects while the
// provider configuration is fetched does not make the fetch fail: the failure was
// kept, and refused everyone's single sign-on for a minute.
func TestOIDCProviderClientGone(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q}`, srv.URL, srv.URL+"/auth", srv.URL+"/token")
	}))
	defer srv.Close()
	defer func() { oidcDiscovery.issuer, oidcDiscovery.failIssuer = "", "" }()
	gone, cancel := context.WithCancel(ctxbg)
	cancel()
	_, _ = oidcProviderGet(gone, config.OIDC{Issuer: srv.URL})
	_, err := oidcProviderGet(ctxbg, config.OIDC{Issuer: srv.URL})
	tcheck(t, err, "provider configuration after another client disconnected")
}
