package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

func sessionTestAccount(t *testing.T) *Account {
	t.Helper()
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	// Sessions of an earlier test, for its removed database, are still in memory.
	err = acc.SessionsClear(ctxbg, log)
	tcheck(t, err, "clear sessions")
	t.Cleanup(func() {
		err := acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
		err = Close()
		tcheck(t, err, "close store")
	})
	return acc
}

// TestSessionsClearConcurrent checks that sessions can be added, used and removed
// while all are cleared, as on a password change: the clearing waited for the
// sessions lock in a write transaction, while adding held that lock and waited for
// the transaction. No web session of any account worked again until a restart.
func TestSessionsClearConcurrent(t *testing.T) {
	acc := sessionTestAccount(t)
	log := mlog.New("store", nil)
	errc := make(chan error, 2)
	go func() {
		for range 40 {
			if err := acc.SessionsClear(ctxbg, log); err != nil {
				errc <- fmt.Errorf("clear sessions: %v", err)
				return
			}
		}
		errc <- nil
	}()
	go func() {
		for range 40 {
			token, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now().Add(time.Hour))
			if err != nil {
				errc <- fmt.Errorf("add session: %v", err)
				return
			}
			SessionUse(ctxbg, log, "mjl", token, "") // May have been cleared already.
			SessionRemove(ctxbg, log, "mjl", token)
		}
		errc <- nil
	}()
	for range 2 {
		select {
		case err := <-errc:
			tcheck(t, err, "concurrent sessions")
		case <-time.After(10 * time.Second):
			panic("deadlock between adding and clearing sessions")
		}
	}
}

// TestSessionAddCredentialsChanged checks that a login whose credentials were
// checked before all sessions were ended, e.g. with the old password, gets no
// session.
func TestSessionAddCredentialsChanged(t *testing.T) {
	acc := sessionTestAccount(t)
	log := mlog.New("store", nil)
	checked := time.Now()
	err := acc.SetPassword(log, "testtest2")
	tcheck(t, err, "set password")
	if _, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, checked); !errors.Is(err, ErrUnknownCredentials) {
		t.Fatalf("session for login with old password: got err %v, expected ErrUnknownCredentials", err)
	}
	_, _, err = SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session after password change")
}

// TestSessionFlushRemoved checks that extended lifetimes are stored also when one
// of the sessions was removed to make room for a new one.
func TestSessionFlushRemoved(t *testing.T) {
	acc := sessionTestAccount(t)
	log := mlog.New("store", nil)
	token, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")

	sessions.Lock()
	ls := sessions.accounts["mjl"][token]
	ls.Expires = ls.Expires.Add(time.Hour)
	sessions.accounts["mjl"][token] = ls
	sessions.pendingFlushes["mjl"] = map[SessionToken]struct{}{token: {}, "removed": {}}
	sessions.Unlock()

	sessionsDelayedFlush(log, "mjl")
	stored := LoginSession{ID: ls.ID}
	err = acc.DB.Get(ctxbg, &stored)
	tcheck(t, err, "get session")
	if !stored.Expires.Equal(ls.Expires) {
		t.Fatalf("stored session expires %v, expected %v", stored.Expires, ls.Expires)
	}
}

// TestSessionsAccountBusy checks that web sessions keep working while a write
// transaction on an account's database takes long, as during an import: storing or
// adding a session of that account waited for it with the lock all accounts share.
func TestSessionsAccountBusy(t *testing.T) {
	acc := sessionTestAccount(t)
	log := mlog.New("store", nil)
	token, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	_, err = SessionUse(ctxbg, log, "mjl", token, "") // Schedules a flush.
	tcheck(t, err, "use session")

	tx, err := acc.DB.Begin(ctxbg, true)
	tcheck(t, err, "begin transaction")
	done := make(chan error, 2)
	go func() {
		sessionsDelayedFlush(log, "mjl")
		done <- nil
	}()
	go func() {
		_, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
		done <- err
	}()
	time.Sleep(100 * time.Millisecond) // Both are waiting for the transaction now.

	used := make(chan error, 1)
	go func() {
		_, err := SessionUse(ctxbg, log, "mjl", token, "")
		used <- err
	}()
	var busy bool
	select {
	case err := <-used:
		tcheck(t, err, "use session while account is busy")
	case <-time.After(5 * time.Second):
		busy = true
	}
	tcheck(t, tx.Rollback(), "rollback")
	for range 2 {
		tcheck(t, <-done, "flush and add")
	}
	if busy {
		t.Fatalf("session could not be used while the account was busy")
	}
}

// TestSessionsMax checks that expired sessions, and otherwise the oldest, make room
// for a new one, in memory and in the database.
func TestSessionsMax(t *testing.T) {
	acc := sessionTestAccount(t)
	log := mlog.New("store", nil)
	var tokens []SessionToken
	add := func() {
		t.Helper()
		token, _, err := SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
		tcheck(t, err, "add session")
		tokens = append(tokens, token)
	}
	check := func(exp int, gone ...int) {
		t.Helper()
		n, err := bstore.QueryDB[LoginSession](ctxbg, acc.DB).Count()
		tcheck(t, err, "count sessions")
		tcompare(t, []int{n, len(sessions.accounts["mjl"])}, []int{exp, exp})
		for _, i := range gone {
			if _, err := SessionUse(ctxbg, log, "mjl", tokens[i], ""); err == nil {
				t.Fatalf("session %d still valid", i)
			}
		}
	}
	for range sessionsPerAccount {
		add()
	}
	check(sessionsPerAccount)
	add()
	check(sessionsPerAccount, 0)
	for _, i := range []int{3, 4} {
		ls := sessions.accounts["mjl"][tokens[i]]
		ls.Expires = time.Now().Add(-time.Hour)
		sessions.accounts["mjl"][tokens[i]] = ls
	}
	add()
	check(sessionsPerAccount-1, 0, 3, 4)
	_, err := SessionUse(ctxbg, log, "mjl", tokens[1], "")
	tcheck(t, err, "use older session, not removed")
}

// TestSessionsLoadErrorClosesAccount checks that an account opened for loading its
// sessions is closed again when loading fails: it stayed open until a restart.
func TestSessionsLoadErrorClosesAccount(t *testing.T) {
	acc := sessionTestAccount(t)

	ctx, cancel := context.WithCancel(ctxbg)
	cancel()
	for _, open := range []bool{false, true} {
		sessions.Lock()
		delete(sessions.accounts, acc.Name)
		_, err := ensureAccountSessions(ctx, mlog.New("store", nil), acc.Name, open)
		sessions.Unlock()
		if err == nil {
			t.Fatalf("loading sessions with canceled context: no error")
		}
		openAccounts.Lock()
		n := acc.nused
		openAccounts.Unlock()
		if n != 1 {
			// Close the extra uses, or the cleanup waits forever.
			for range n - 1 {
				acc.Close()
			}
			t.Fatalf("account in use %d times after failed load, expected 1", n)
		}
	}
}
