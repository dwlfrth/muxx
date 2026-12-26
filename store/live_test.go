package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

// Live logins end when the account's credentials or sessions change, each event
// only the ones it must.
func TestLiveLogins(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()
	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()
	err = acc.SetPassword(log, "testtest")
	tcheck(t, err, "set password")

	// Registers a password login, logins with two app passwords, a client
	// certificate login and a webmail event stream of password session, and records
	// which have ended.
	type logins struct{ password, app, app2, cert, stream bool }
	var ended *logins
	var appID, app2ID int64 = 1001, 1002 // Set to real app passwords where it matters.
	add := func(session SessionToken) {
		ended = &logins{}
		e := ended
		LiveLoginAdd("mjl", time.Now(), true, 0, "", "", func() { e.password = true })
		LiveLoginAdd("mjl", time.Now(), false, appID, "", "", func() { e.app = true })
		LiveLoginAdd("mjl", time.Now(), false, app2ID, "", "", func() { e.app2 = true })
		LiveLoginAdd("mjl", time.Now(), false, 0, "", "", func() { e.cert = true })
		LiveLoginAdd("mjl", time.Now(), true, 0, "", session, func() { e.stream = true }) // Stream of a password session.
	}
	all := logins{true, true, true, true, true}
	expect := func(what string, exp logins) {
		t.Helper()
		if *ended != exp {
			t.Fatalf("%s: ended %+v, expected %+v", what, *ended, exp)
		}
		liveLoginsEnd("mjl", func(*liveLogin) bool { return true }) // Clean up for the next case.
	}

	session, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	add(session)
	err = acc.SessionsClear(ctxbg, log)
	tcheck(t, err, "sessions clear")
	expect("sessions clear", all)

	add(session)
	err = acc.SetPassword(log, "testtest2")
	tcheck(t, err, "set password")
	expect("password change", all)

	// Removing an app password ends only the logins with it; the list counts the
	// logins of each.
	addApps := func() {
		t.Helper()
		for _, name := range []string{"phone", "laptop"} {
			_, err = acc.AppPasswordAdd(ctxbg, log, &AppPassword{Name: name, IMAP: true})
			tcheck(t, err, "add app password")
		}
		l, err := acc.AppPasswordList(ctxbg)
		tcheck(t, err, "list app passwords")
		appID, app2ID = l[0].ID, l[1].ID
	}
	connections := func() []int {
		t.Helper()
		l, err := acc.AppPasswordList(ctxbg)
		tcheck(t, err, "list app passwords")
		var r []int
		for _, ap := range l {
			r = append(r, ap.Connections)
		}
		return r
	}
	addApps()
	add(session)
	tcompare(t, connections(), []int{1, 1})
	err = acc.AppPasswordRemove(ctxbg, log, appID)
	tcheck(t, err, "remove app password")
	tcompare(t, connections(), []int{1})
	expect("app password removed", logins{app: true})
	tcompare(t, connections(), []int{0})

	addApps()
	add(session)
	err = acc.AppPasswordRemoveAll(ctxbg, log)
	tcheck(t, err, "remove all app passwords")
	expect("all app passwords removed", logins{app: true, app2: true})
	if l, err := acc.AppPasswordList(ctxbg); err != nil || len(l) != 0 {
		t.Fatalf("app passwords after removing all: %v, %v", l, err)
	}

	// Removed after a login checked it but before it registered: ended right away.
	removedEnded := false
	LiveLoginAdd("mjl", time.Now(), false, appID, "", "", func() { removedEnded = true })
	if !removedEnded {
		t.Fatalf("login with app password removed before registering not ended")
	}
	removedEnded = false
	LiveLoginAdd("mjl", time.Now(), false, 0, "no-such-key-fingerprint", "", func() { removedEnded = true })
	if !removedEnded {
		t.Fatalf("login with tls public key removed before registering not ended")
	}
	if n := liveLoginsEnd("mjl", func(*liveLogin) bool { return true }); n != 0 {
		t.Fatalf("%d logins left registered, expected 0", n)
	}

	// Password changed while a login was being checked: the check may have passed
	// with the old password, and the change found nothing to end, so the login ends
	// when it registers. One checked after the change stays.
	checked := time.Now()
	err = acc.SetPassword(log, "testtest2")
	tcheck(t, err, "set password")
	changedEnded, laterEnded := false, false
	LiveLoginAdd("mjl", checked, true, 0, "", "", func() { changedEnded = true })
	LiveLoginAdd("mjl", time.Now(), true, 0, "", "", func() { laterEnded = true })
	if !changedEnded || laterEnded {
		t.Fatalf("after password change: login checked before ended %v (expected true), checked after ended %v (expected false)", changedEnded, laterEnded)
	}
	if n := liveLoginsEnd("mjl", func(*liveLogin) bool { return true }); n != 1 {
		t.Fatalf("%d logins left registered, expected 1", n)
	}
	addApps() // For the logins below, which must not end on their own.

	session, _, err = SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	other, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	add(other)
	err = SessionRemove(ctxbg, log, "mjl", session)
	tcheck(t, err, "logout")
	expect("logout of another session", logins{})
	add(session)
	err = SessionRemove(ctxbg, log, "mjl", other)
	tcheck(t, err, "logout")
	expect("logout of another session", logins{})
	third, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	add(third)
	err = SessionRemove(ctxbg, log, "mjl", third)
	tcheck(t, err, "logout")
	expect("logout of the stream's session", logins{stream: true})

	// Switching the account to single sign-on: password logins end, and password
	// sessions are refused; single sign-on sessions keep working.
	pwSession, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	ssoSession, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", true, time.Now())
	tcheck(t, err, "add session")
	add(pwSession)
	liveCheckOIDC()
	if *ended != (logins{}) {
		t.Fatalf("live logins ended without single sign-on: %+v", *ended)
	}
	mox.Conf.Static.OIDC = &config.OIDC{}
	defer func() { mox.Conf.Static.OIDC = nil }()
	origDomain := mox.Conf.Dynamic.Domains["mox.example"]
	defer func() { mox.Conf.Dynamic.Domains["mox.example"] = origDomain }()
	d := origDomain
	d.LoginOIDC = true
	mox.Conf.Dynamic.Domains["mox.example"] = d
	liveCheckOIDC()
	expect("switch to single sign-on", logins{password: true, stream: true})
	if _, err := SessionUse(ctxbg, log, "mjl", pwSession, ""); err == nil {
		t.Fatalf("password session valid after switch to single sign-on")
	}
	_, err = SessionUse(ctxbg, log, "mjl", ssoSession, "")
	tcheck(t, err, "single sign-on session after switch to single sign-on")
}
