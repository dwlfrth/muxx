package webadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/sherpa"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

// Admin login by accounts with admin rights, from the configuration or OpenFGA.
func TestAdminAccountAuth(t *testing.T) {
	log := mlog.New("webadmin", nil)
	os.RemoveAll("../testdata/webadmin/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webadmin/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()

	adminpwhash, err := bcrypt.GenerateFromPassword([]byte("moxtest123"), bcrypt.DefaultCost)
	tcheck(t, err, "generate bcrypt hash")
	path := mox.ConfigDirPath(mox.Conf.Static.AdminPasswordFile)
	err = os.WriteFile(path, adminpwhash, 0660)
	tcheck(t, err, "write password file")
	defer os.Remove(path)

	acc, err := store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(log, "test1234")
	tcheck(t, err, "set password")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}()

	setAdmin := func(v bool) {
		a := mox.Conf.Dynamic.Accounts["mjl"]
		a.Admin = v
		mox.Conf.Dynamic.Accounts["mjl"] = a
	}
	defer setAdmin(false)

	api := Admin{cookiePath: "/admin/"}
	apiHandler, err := makeSherpaHandler(api.cookiePath, false)
	tcheck(t, err, "sherpa handler")

	// login returns the session cookie and csrf token.
	login := func(username, password string) (*http.Cookie, store.CSRFToken) {
		t.Helper()
		respRec := httptest.NewRecorder()
		reqInfo := requestInfo{"", respRec, &http.Request{RemoteAddr: "127.0.0.1:1234"}}
		ctx := context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)
		loginCookie := &http.Cookie{Name: "webadminlogin", Value: api.LoginPrep(ctx)}
		reqInfo.Request.Header = http.Header{"Cookie": []string{loginCookie.String()}}
		csrfToken := api.Login(ctx, loginCookie.Value, username, password, "")
		for _, c := range respRec.Result().Cookies() {
			if c.Name == "webadminsession" {
				return c, csrfToken
			}
		}
		t.Fatalf("missing session cookie")
		return nil, ""
	}
	loginFails := func(code, username, password string) {
		t.Helper()
		tneedErrorCode(t, code, func() { login(username, password) })
	}
	// apiCall returns the sherpa error code of an authenticated API call, "" on success.
	apiCall := func(session *http.Cookie, csrfToken store.CSRFToken) string {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/Transports", strings.NewReader(`{"params":[]}`))
		req.Header.Add("Cookie", session.String())
		req.Header.Add("Content-Type", "application/json")
		req.Header.Add("x-mox-csrf", string(csrfToken))
		rr := httptest.NewRecorder()
		handle(apiHandler, false, rr, req)
		var response struct {
			Error *sherpa.Error `json:"error"`
		}
		err := json.NewDecoder(rr.Body).Decode(&response)
		tcheck(t, err, "parsing response")
		if response.Error != nil {
			return response.Error.Code
		}
		return ""
	}

	// Account without admin rights, or with a bad password.
	loginFails("user:loginFailed", "mjl@mox.example", "test1234")
	setAdmin(true)
	loginFails("user:loginFailed", "mjl@mox.example", "bad")

	// Admin rights from the configuration, checked again on each use.
	session, csrfToken := login("mjl@mox.example", "test1234")
	if code := apiCall(session, csrfToken); code != "" {
		t.Fatalf("api call by admin account: got error %q", code)
	}
	setAdmin(false)
	if code := apiCall(session, csrfToken); code == "" {
		t.Fatalf("api call after admin rights were removed succeeded")
	}

	// Admin password, unless refused by configuration.
	login("", "moxtest123")
	mox.Conf.Static.NoAdminPassword = true
	loginFails("user:loginFailed", "", "moxtest123")
	mox.Conf.Static.NoAdminPassword = false

	// Admin rights from OpenFGA.
	tokenPath := filepath.Join(t.TempDir(), "openfga-token")
	err = os.WriteFile(tokenPath, []byte("secret-token\n"), 0600)
	tcheck(t, err, "write token file")
	var allowed, fail bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TupleKey struct {
				User, Relation, Object string
			} `json:"tuple_key"`
		}
		err := json.NewDecoder(r.Body).Decode(&body)
		if fail || err != nil || r.URL.Path != "/stores/store1/check" || r.Header.Get("Authorization") != "Bearer secret-token" || body.TupleKey.User != "user:mjl" || body.TupleKey.Relation != "admin" || body.TupleKey.Object != "server:mail" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]bool{"allowed": allowed})
	}))
	defer srv.Close()
	mox.Conf.Static.OpenFGA = &config.OpenFGA{URL: srv.URL, StoreID: "store1", APITokenFile: tokenPath, Object: "server:mail"}
	defer func() { mox.Conf.Static.OpenFGA = nil }()

	loginFails("user:loginFailed", "mjl@mox.example", "test1234")
	allowed = true
	session, csrfToken = login("mjl@mox.example", "test1234")
	if code := apiCall(session, csrfToken); code != "" {
		t.Fatalf("api call by openfga admin: got error %q", code)
	}
	// OpenFGA failing denies.
	fail = true
	if code := apiCall(session, csrfToken); code == "" {
		t.Fatalf("api call succeeded while openfga fails")
	}
	loginFails("server:error", "mjl@mox.example", "test1234")

	// An admin ends an account's sessions and live logins.
	accSession, _, err := store.SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false)
	tcheck(t, err, "add account session")
	var ended bool
	store.LiveLoginAdd("mjl", time.Now(), true, 0, "", "", func() { ended = true })
	api.AccountSessionsEnd(ctxbg, "mjl", false)
	if _, err := store.SessionUse(ctxbg, log, "mjl", accSession, ""); err == nil {
		t.Fatalf("account session valid after admin ended sessions")
	}
	if !ended {
		t.Fatalf("live login not ended after admin ended sessions")
	}

	// An admin lists an account's app passwords with their connections, removes one,
	// and removes all when ending sessions.
	for _, name := range []string{"phone", "laptop"} {
		_, err := acc.AppPasswordAdd(ctxbg, log, &store.AppPassword{Name: name, IMAP: true})
		tcheck(t, err, "add app password")
	}
	aps := api.AccountAppPasswords(ctxbg, "mjl")
	var phoneEnded bool
	store.LiveLoginAdd("mjl", time.Now(), false, aps[0].ID, "", "", func() { phoneEnded = true })
	aps = api.AccountAppPasswords(ctxbg, "mjl")
	if len(aps) != 2 || aps[0].Connections != 1 || aps[1].Connections != 0 {
		t.Fatalf("app passwords: %+v, expected phone with 1 connection and laptop with 0", aps)
	}
	api.AccountAppPasswordRemove(ctxbg, "mjl", aps[0].ID)
	if aps = api.AccountAppPasswords(ctxbg, "mjl"); len(aps) != 1 || aps[0].Name != "laptop" || !phoneEnded {
		t.Fatalf("after removing phone: %+v, connection ended %v", aps, phoneEnded)
	}
	api.AccountSessionsEnd(ctxbg, "mjl", false)
	if aps = api.AccountAppPasswords(ctxbg, "mjl"); len(aps) != 1 {
		t.Fatalf("app passwords removed when ending sessions without removing them: %+v", aps)
	}
	api.AccountSessionsEnd(ctxbg, "mjl", true)
	if aps = api.AccountAppPasswords(ctxbg, "mjl"); len(aps) != 0 {
		t.Fatalf("app passwords left after ending sessions with removing them: %+v", aps)
	}
}
