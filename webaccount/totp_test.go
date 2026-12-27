package webaccount

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

// testTOTPCode computes an RFC 6238 code independently of store.
func testTOTPCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:o+4])&0x7fffffff)%1000000)
}

// Turning two-factor authentication on or off ends the account's other sessions,
// and keeps the one that did it.
func TestTOTPEndsOtherSessions(t *testing.T) {
	log := mlog.New("webaccount", nil)
	os.RemoveAll("../testdata/httpaccount/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/httpaccount/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()

	acc, err := store.OpenAccount(log, "mjl☺", false)
	tcheck(t, err, "open account")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()

	current, _, err := store.SessionAdd(ctxbg, log, "mjl☺", "mjl☺@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	other, _, err := store.SessionAdd(ctxbg, log, "mjl☺", "mjl☺@mox.example", false, time.Now())
	tcheck(t, err, "add session")

	_, _, err = acc.TOTPSetupStart(ctxbg, "mail.mox.example", "mjl@mox.example")
	tcheck(t, err, "totp setup start")
	totp := store.TOTP{ID: 1}
	err = acc.DB.Get(ctxbg, &totp)
	tcheck(t, err, "get totp")
	ctx := context.WithValue(ctxbg, requestInfoCtxKey, requestInfo{"mjl☺@mox.example", "mjl☺", current, httptest.NewRecorder(), &http.Request{RemoteAddr: "127.0.0.1:1234"}})
	step := time.Now().Unix() / 30
	Account{}.TOTPSetupConfirm(ctx, testTOTPCode(totp.Secret, step))

	if _, err := store.SessionUse(ctxbg, log, "mjl☺", current, ""); err != nil {
		t.Fatalf("session that enabled two-factor authentication ended: %v", err)
	}
	if _, err := store.SessionUse(ctxbg, log, "mjl☺", other, ""); err == nil {
		t.Fatalf("other session still valid after enabling two-factor authentication")
	}

	other, _, err = store.SessionAdd(ctxbg, log, "mjl☺", "mjl☺@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	Account{}.TOTPDisable(ctx, testTOTPCode(totp.Secret, step+1))
	if _, err := store.SessionUse(ctxbg, log, "mjl☺", current, ""); err != nil {
		t.Fatalf("session that disabled two-factor authentication ended: %v", err)
	}
	if _, err := store.SessionUse(ctxbg, log, "mjl☺", other, ""); err == nil {
		t.Fatalf("other session still valid after disabling two-factor authentication")
	}
}
