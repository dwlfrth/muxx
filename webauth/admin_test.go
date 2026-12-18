package webauth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

func adminTestSetup(t *testing.T) mlog.Log {
	log := mlog.New("webauth", nil)
	os.RemoveAll("../testdata/webauth/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webauth/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	stop := store.Switchboard()
	t.Cleanup(func() {
		stop()
		err := store.Close()
		tcheck(t, err, "store close")
	})
	return log
}

// An admin session of an account ends with its account sessions: after a
// password change, or when its login is disabled.
func TestAdminSessionEndsWithAccount(t *testing.T) {
	log := adminTestSetup(t)
	mox.Conf.Static.OIDC = &config.OIDC{AdminGroups: []string{"mail-admins"}}
	defer func() { mox.Conf.Static.OIDC = nil }()
	acc, err := store.OpenAccount(log, "mjl☺", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
	}()

	use := func(token store.SessionToken) error {
		_, err := Admin.use(ctxbg, log, "mjl☺", token, "")
		return err
	}
	groups := []string{"mail-admins"}

	token, _, err := Admin.add(ctxbg, log, "mjl☺", "mjl☺@mox.example", groups, false)
	tcheck(t, err, "add admin session")
	tcheck(t, use(token), "use admin session")
	err = acc.SetPassword(log, "newpassword")
	tcheck(t, err, "set password")
	if use(token) == nil {
		t.Fatalf("admin session valid after password change")
	}

	token, _, err = Admin.add(ctxbg, log, "mjl☺", "mjl☺@mox.example", groups, false)
	tcheck(t, err, "add admin session")
	tcheck(t, use(token), "use admin session")
	err = acc.SessionsClear(ctxbg, log) // As done when the login is disabled.
	tcheck(t, err, "clear sessions")
	if use(token) == nil {
		t.Fatalf("admin session valid after account sessions were cleared")
	}

	// Logout ends the account session too.
	token, _, err = Admin.add(ctxbg, log, "mjl☺", "mjl☺@mox.example", groups, false)
	tcheck(t, err, "add admin session")
	Admin.(*adminSessionAuth).Lock()
	accountSession := Admin.(*adminSessionAuth).sessions[token].accountSession
	Admin.(*adminSessionAuth).Unlock()
	err = Admin.remove(ctxbg, log, "mjl☺", token)
	tcheck(t, err, "logout")
	if _, err := store.SessionUse(ctxbg, log, "mjl☺", accountSession, ""); err == nil {
		t.Fatalf("account session still valid after admin logout")
	}
}

// Admin rights from the identity provider's groups end 12 hours after the login,
// however often the session is used: the provider's current groups come with
// the next login. The account's own admin flag keeps working.
func TestAdminSessionGroupsExpire(t *testing.T) {
	log := adminTestSetup(t)
	mox.Conf.Static.OIDC = &config.OIDC{AdminGroups: []string{"mail-admins"}}
	defer func() { mox.Conf.Static.OIDC = nil }()

	expireGroups := func(token store.SessionToken) {
		a := Admin.(*adminSessionAuth)
		a.Lock()
		s := a.sessions[token]
		s.groupsUntil = time.Now().Add(-time.Second)
		a.sessions[token] = s
		a.Unlock()
	}

	token, _, err := Admin.add(ctxbg, log, "mjl☺", "mjl☺@mox.example", []string{"mail-admins"}, true)
	tcheck(t, err, "add admin session")
	_, err = Admin.use(ctxbg, log, "mjl☺", token, "")
	tcheck(t, err, "use admin session")
	expireGroups(token)
	if _, err := Admin.use(ctxbg, log, "mjl☺", token, ""); err == nil {
		t.Fatalf("admin session with rights from groups valid after the groups expired")
	}

	// The next test loads the configuration again.
	accConf, _ := mox.Conf.Account("mjl☺")
	accConf.Admin = true
	mox.Conf.Dynamic.Accounts["mjl☺"] = accConf
	token, _, err = Admin.add(ctxbg, log, "mjl☺", "mjl☺@mox.example", []string{"mail-admins"}, true)
	tcheck(t, err, "add admin session")
	expireGroups(token)
	_, err = Admin.use(ctxbg, log, "mjl☺", token, "")
	tcheck(t, err, "use admin session of admin account after groups expired")
}

// A slow OpenFGA check for one admin session must not hold up the others.
func TestAdminSessionCheckUnlocked(t *testing.T) {
	log := adminTestSetup(t)

	release := make(chan struct{})
	fga := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Write([]byte(`{"allowed": true}`))
	}))
	defer fga.Close()
	mox.Conf.Static.OpenFGA = &config.OpenFGA{URL: fga.URL, StoreID: "s", Object: "server:mox"}
	defer func() { mox.Conf.Static.OpenFGA = nil }()

	accToken, _, err := Admin.add(ctxbg, log, "mjl☺", "mjl☺@mox.example", nil, false)
	tcheck(t, err, "add account session")
	pwToken, _, err := Admin.add(ctxbg, log, adminPasswordName, "", nil, false)
	tcheck(t, err, "add admin password session")

	slow := make(chan error)
	go func() {
		_, err := Admin.use(ctxbg, log, "mjl☺", accToken, "")
		slow <- err
	}()
	time.Sleep(100 * time.Millisecond) // Let it reach OpenFGA.

	fast := make(chan error)
	go func() {
		_, err := Admin.use(ctxbg, log, adminPasswordName, pwToken, "")
		fast <- err
	}()
	select {
	case err := <-fast:
		tcheck(t, err, "use admin password session")
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatalf("admin session waited for another session's openfga check")
	}
	close(release)
	err = <-slow
	tcheck(t, err, "use account session after openfga allowed")
}
