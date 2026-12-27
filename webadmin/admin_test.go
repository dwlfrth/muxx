package webadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mjl-/sherpa"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/mtasts"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webauth"
)

var ctxbg = context.Background()

func init() {
	mox.LimitersInit()
	webauth.BadAuthDelay = 0
}

func tneedErrorCode(t *testing.T, code string, fn func()) {
	t.Helper()
	defer func() {
		t.Helper()
		x := recover()
		if x == nil {
			debug.PrintStack()
			t.Fatalf("expected sherpa user error, saw success")
		}
		if err, ok := x.(*sherpa.Error); !ok {
			debug.PrintStack()
			t.Fatalf("expected sherpa error, saw %#v", x)
		} else if err.Code != code {
			debug.PrintStack()
			t.Fatalf("expected sherpa error code %q, saw other sherpa error %#v", code, err)
		}
	}()

	fn()
}

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

func tcompare(t *testing.T, got, expect any) {
	t.Helper()
	if !reflect.DeepEqual(got, expect) {
		t.Fatalf("got:\n%#v\nexpected:\n%#v", got, expect)
	}
}

func readBody(r io.Reader) string {
	buf, err := io.ReadAll(r)
	if err != nil {
		return fmt.Sprintf("read error: %s", err)
	}
	return fmt.Sprintf("data: %q", buf)
}

func TestAdminAuth(t *testing.T) {
	loadTestConfig(t)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()

	adminpwhash, err := bcrypt.GenerateFromPassword([]byte("moxtest123"), bcrypt.DefaultCost)
	tcheck(t, err, "generate bcrypt hash")

	path := mox.ConfigDirPath(mox.Conf.Static.AdminPasswordFile)
	err = os.WriteFile(path, adminpwhash, 0660)
	tcheck(t, err, "write password file")
	defer os.Remove(path)

	api := Admin{cookiePath: "/admin/"}
	apiHandler, err := makeSherpaHandler(api.cookiePath, false)
	tcheck(t, err, "sherpa handler")

	respRec := httptest.NewRecorder()
	reqInfo := requestInfo{"", respRec, &http.Request{RemoteAddr: "127.0.0.1:1234"}}
	ctx := context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)

	// Missing login token.
	tneedErrorCode(t, "user:error", func() { api.Login(ctx, "", "", "moxtest123", "") })

	// Login with loginToken.
	loginCookie := &http.Cookie{Name: "webadminlogin"}
	loginCookie.Value = api.LoginPrep(ctx)
	reqInfo.Request.Header = http.Header{"Cookie": []string{loginCookie.String()}}

	csrfToken := api.Login(ctx, loginCookie.Value, "", "moxtest123", "")
	var sessionCookie *http.Cookie
	for _, c := range respRec.Result().Cookies() {
		if c.Name == "webadminsession" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("missing session cookie")
	}

	// Valid loginToken, but bad credentials.
	loginCookie.Value = api.LoginPrep(ctx)
	reqInfo.Request.Header = http.Header{"Cookie": []string{loginCookie.String()}}
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(ctx, loginCookie.Value, "", "badauth", "") })

	type httpHeaders [][2]string
	ctJSON := [2]string{"Content-Type", "application/json; charset=utf-8"}

	cookieOK := &http.Cookie{Name: "webadminsession", Value: sessionCookie.Value}
	cookieBad := &http.Cookie{Name: "webadminsession", Value: "AAAAAAAAAAAAAAAAAAAAAA"}
	hdrSessionOK := [2]string{"Cookie", cookieOK.String()}
	hdrSessionBad := [2]string{"Cookie", cookieBad.String()}
	hdrCSRFOK := [2]string{"x-mox-csrf", string(csrfToken)}
	hdrCSRFBad := [2]string{"x-mox-csrf", "AAAAAAAAAAAAAAAAAAAAAA"}

	testHTTP := func(method, path string, headers httpHeaders, expStatusCode int, expHeaders httpHeaders, check func(resp *http.Response)) {
		t.Helper()

		req := httptest.NewRequest(method, path, nil)
		for _, kv := range headers {
			req.Header.Add(kv[0], kv[1])
		}
		rr := httptest.NewRecorder()
		rr.Body = &bytes.Buffer{}
		handle(apiHandler, false, rr, req)
		if rr.Code != expStatusCode {
			t.Fatalf("got status %d, expected %d (%s)", rr.Code, expStatusCode, readBody(rr.Body))
		}

		resp := rr.Result()
		for _, h := range expHeaders {
			if resp.Header.Get(h[0]) != h[1] {
				t.Fatalf("for header %q got value %q, expected %q", h[0], resp.Header.Get(h[0]), h[1])
			}
		}

		if check != nil {
			check(resp)
		}
	}
	testHTTPAuthAPI := func(method, path string, expStatusCode int, expHeaders httpHeaders, check func(resp *http.Response)) {
		t.Helper()
		testHTTP(method, path, httpHeaders{hdrCSRFOK, hdrSessionOK}, expStatusCode, expHeaders, check)
	}

	userAuthError := func(resp *http.Response, expCode string) {
		t.Helper()

		var response struct {
			Error *sherpa.Error `json:"error"`
		}
		err := json.NewDecoder(resp.Body).Decode(&response)
		tcheck(t, err, "parsing response as json")
		if response.Error == nil {
			t.Fatalf("expected sherpa error with code %s, no error", expCode)
		}
		if response.Error.Code != expCode {
			t.Fatalf("got sherpa error code %q, expected %s", response.Error.Code, expCode)
		}
	}
	badAuth := func(resp *http.Response) {
		t.Helper()
		userAuthError(resp, "user:badAuth")
	}
	noAuth := func(resp *http.Response) {
		t.Helper()
		userAuthError(resp, "user:noAuth")
	}

	testHTTP("POST", "/api/Bogus", httpHeaders{}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFBad}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrSessionBad}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFBad, hdrSessionBad}, http.StatusOK, nil, badAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFOK}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrSessionOK}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFBad, hdrSessionOK}, http.StatusOK, nil, badAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFOK, hdrSessionBad}, http.StatusOK, nil, badAuth)
	testHTTPAuthAPI("GET", "/api/Transports", http.StatusMethodNotAllowed, nil, nil)
	testHTTPAuthAPI("POST", "/api/Transports", http.StatusOK, httpHeaders{ctJSON}, nil)

	// Logout needs session token.
	reqInfo.SessionToken = store.SessionToken(strings.SplitN(sessionCookie.Value, " ", 2)[0])
	ctx = context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)

	api.Logout(ctx)
	tneedErrorCode(t, "server:error", func() { api.Logout(ctx) })
}

func TestAdmin(t *testing.T) {
	loadTestConfig(t)
	err := queue.Init()
	tcheck(t, err, "queue init")
	defer queue.Shutdown()

	api := Admin{}

	mrl := api.RetiredList(ctxbg, queue.RetiredFilter{}, queue.RetiredSort{})
	tcompare(t, len(mrl), 0)

	n := api.HookQueueSize(ctxbg)
	tcompare(t, n, 0)

	hl := api.HookList(ctxbg, queue.HookFilter{}, queue.HookSort{})
	tcompare(t, len(hl), 0)

	n = api.HookNextAttemptSet(ctxbg, queue.HookFilter{}, 0)
	tcompare(t, n, 0)

	n = api.HookNextAttemptAdd(ctxbg, queue.HookFilter{}, 0)
	tcompare(t, n, 0)

	hrl := api.HookRetiredList(ctxbg, queue.HookRetiredFilter{}, queue.HookRetiredSort{})
	tcompare(t, len(hrl), 0)

	n = api.HookCancel(ctxbg, queue.HookFilter{})
	tcompare(t, n, 0)

	api.Config(ctxbg)
	api.DomainConfig(ctxbg, "mox.example")
	tneedErrorCode(t, "user:error", func() { api.DomainConfig(ctxbg, "bogus.example") })

	api.AccountRoutesSave(ctxbg, "mjl", []config.Route{{Transport: "direct"}})
	tneedErrorCode(t, "user:error", func() { api.AccountRoutesSave(ctxbg, "mjl", []config.Route{{Transport: "bogus"}}) })
	api.AccountRoutesSave(ctxbg, "mjl", nil)

	api.DomainRoutesSave(ctxbg, "mox.example", []config.Route{{Transport: "direct"}})
	tneedErrorCode(t, "user:error", func() { api.DomainRoutesSave(ctxbg, "mox.example", []config.Route{{Transport: "bogus"}}) })
	api.DomainRoutesSave(ctxbg, "mox.example", nil)

	api.RoutesSave(ctxbg, []config.Route{{Transport: "direct"}})
	tneedErrorCode(t, "user:error", func() { api.RoutesSave(ctxbg, []config.Route{{Transport: "bogus"}}) })
	api.RoutesSave(ctxbg, nil)

	api.DomainDescriptionSave(ctxbg, "mox.example", "description")
	tneedErrorCode(t, "user:error", func() { api.DomainDescriptionSave(ctxbg, "mox.example", "newline not ok\n") })
	tneedErrorCode(t, "user:error", func() { api.DomainDescriptionSave(ctxbg, "bogus.example", "unknown domain") })
	api.DomainDescriptionSave(ctxbg, "mox.example", "") // Restore.

	api.DomainClientSettingsDomainSave(ctxbg, "mox.example", "mail.mox.example")
	tneedErrorCode(t, "user:error", func() { api.DomainClientSettingsDomainSave(ctxbg, "mox.example", "bogus domain") })
	tneedErrorCode(t, "user:error", func() { api.DomainClientSettingsDomainSave(ctxbg, "bogus.example", "unknown.example") })
	api.DomainClientSettingsDomainSave(ctxbg, "mox.example", "") // Restore.

	api.DomainLocalpartConfigSave(ctxbg, "mox.example", []string{"-"}, true)
	tneedErrorCode(t, "user:error", func() { api.DomainLocalpartConfigSave(ctxbg, "bogus.example", nil, false) })

	api.DomainDMARCAddressSave(ctxbg, "mox.example", "dmarc+reports", "", "mjl", "DMARC")
	// Catchall separator, bad domain, bad account.
	tneedErrorCode(t, "user:error", func() { api.DomainDMARCAddressSave(ctxbg, "mox.example", "dmarc-reports", "", "mjl", "DMARC") })
	tneedErrorCode(t, "user:error", func() { api.DomainDMARCAddressSave(ctxbg, "bogus.example", "dmarcreports", "", "mjl", "DMARC") })
	tneedErrorCode(t, "user:error", func() { api.DomainDMARCAddressSave(ctxbg, "mox.example", "dmarcreports", "", "bogus", "DMARC") })

	api.DomainTLSRPTAddressSave(ctxbg, "mox.example", "tls+reports", "", "mjl", "TLSRPT")
	// Catchall separator, bad domain, bad account.
	tneedErrorCode(t, "user:error", func() { api.DomainTLSRPTAddressSave(ctxbg, "mox.example", "tls-reports", "", "mjl", "TLSRPT") })
	tneedErrorCode(t, "user:error", func() { api.DomainTLSRPTAddressSave(ctxbg, "bogus.example", "tlsreports", "", "mjl", "TLSRPT") })
	tneedErrorCode(t, "user:error", func() { api.DomainTLSRPTAddressSave(ctxbg, "mox.example", "tlsreports", "", "bogus", "TLSRPT") })

	// DMARC/TLS reporting addresses contain separator.
	tneedErrorCode(t, "user:error", func() { api.DomainLocalpartConfigSave(ctxbg, "mox.example", []string{"+"}, true) })

	api.DomainDMARCAddressSave(ctxbg, "mox.example", "", "", "", "")  // Restore.
	api.DomainTLSRPTAddressSave(ctxbg, "mox.example", "", "", "", "") // Restore.
	api.DomainLocalpartConfigSave(ctxbg, "mox.example", nil, false)   // Restore.

	// todo: cannot enable mta-sts because we have no listener, which would require a tls cert for the domain.
	// api.DomainMTASTSSave(ctxbg, "mox.example", "id0", mtasts.ModeEnforce, time.Hour, []string{"mail.mox.example"})
	tneedErrorCode(t, "user:error", func() {
		api.DomainMTASTSSave(ctxbg, "bogus.example", "id0", mtasts.ModeEnforce, time.Hour, []string{"mail.mox.example"})
	})
	tneedErrorCode(t, "user:error", func() {
		api.DomainMTASTSSave(ctxbg, "mox.example", "invalid id", mtasts.ModeEnforce, time.Hour, []string{"mail.mox.example"})
	})
	tneedErrorCode(t, "user:error", func() {
		api.DomainMTASTSSave(ctxbg, "mox.example", "id0", mtasts.Mode("bogus"), time.Hour, []string{"mail.mox.example"})
	})
	tneedErrorCode(t, "user:error", func() {
		api.DomainMTASTSSave(ctxbg, "mox.example", "id0", mtasts.ModeEnforce, time.Hour, []string{"*.*.mail.mox.example"})
	})
	api.DomainMTASTSSave(ctxbg, "mox.example", "", mtasts.ModeNone, 0, nil) // Restore.

	api.DomainDKIMAdd(ctxbg, "mox.example", "testsel", "ed25519", "sha256", true, true, true, nil, 24*time.Hour)
	tneedErrorCode(t, "user:error", func() {
		api.DomainDKIMAdd(ctxbg, "mox.example", "testsel", "ed25519", "sha256", true, true, true, nil, 24*time.Hour)
	}) // Duplicate selector.
	tneedErrorCode(t, "user:error", func() {
		api.DomainDKIMAdd(ctxbg, "bogus.example", "testsel", "ed25519", "sha256", true, true, true, nil, 24*time.Hour)
	})
	conf := api.DomainConfig(ctxbg, "mox.example")
	api.DomainDKIMSave(ctxbg, "mox.example", conf.DKIM.Selectors, conf.DKIM.Sign)
	api.DomainDKIMSave(ctxbg, "mox.example", conf.DKIM.Selectors, []string{"testsel"})
	tneedErrorCode(t, "user:error", func() { api.DomainDKIMSave(ctxbg, "mox.example", conf.DKIM.Selectors, []string{"bogus"}) })
	tneedErrorCode(t, "user:error", func() { api.DomainDKIMSave(ctxbg, "mox.example", nil, []string{}) }) // Cannot remove selectors with save.
	tneedErrorCode(t, "user:error", func() { api.DomainDKIMSave(ctxbg, "bogus.example", nil, []string{}) })
	moreSel := map[string]config.Selector{
		"testsel":  conf.DKIM.Selectors["testsel"],
		"testsel2": conf.DKIM.Selectors["testsel2"],
	}
	tneedErrorCode(t, "user:error", func() { api.DomainDKIMSave(ctxbg, "mox.example", moreSel, []string{}) }) // Cannot add selectors with save.
	api.DomainDKIMRemove(ctxbg, "mox.example", "testsel")
	tneedErrorCode(t, "user:error", func() { api.DomainDKIMRemove(ctxbg, "mox.example", "testsel") }) // Already removed.
	tneedErrorCode(t, "user:error", func() { api.DomainDKIMRemove(ctxbg, "bogus.example", "testsel") })

	// Aliases
	alias := config.Alias{Addresses: []string{"mjl@mox.example"}}
	api.AliasAdd(ctxbg, "support", "mox.example", alias)
	tneedErrorCode(t, "user:error", func() { api.AliasAdd(ctxbg, "support", "mox.example", alias) })           // Already present.
	tneedErrorCode(t, "user:error", func() { api.AliasAdd(ctxbg, "Support", "mox.example", alias) })           // Duplicate, canonical.
	tneedErrorCode(t, "user:error", func() { api.AliasAdd(ctxbg, "support", "bogus.example", alias) })         // Unknown domain.
	tneedErrorCode(t, "user:error", func() { api.AliasAdd(ctxbg, "support2", "mox.example", config.Alias{}) }) // No addresses.

	api.AliasUpdate(ctxbg, "support", "mox.example", true, true, true)
	tneedErrorCode(t, "user:error", func() { api.AliasUpdate(ctxbg, "bogus", "mox.example", true, true, true) })     // Unknown alias localpart.
	tneedErrorCode(t, "user:error", func() { api.AliasUpdate(ctxbg, "support", "bogus.example", true, true, true) }) // Unknown alias domain.

	tneedErrorCode(t, "user:error", func() {
		api.AliasAddressesAdd(ctxbg, "support", "mox.example", []string{"mjl2@mox.example", "mjl2@mox.example"})
	}) // Cannot add twice.
	api.AliasAddressesAdd(ctxbg, "support", "mox.example", []string{"mjl2@mox.example"})
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesAdd(ctxbg, "support", "mox.example", []string{"mjl2@mox.example"}) })    // Already present.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesAdd(ctxbg, "support", "mox.example", []string{"bogus@mox.example"}) })   // Unknown dest localpart.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesAdd(ctxbg, "support", "mox.example", []string{"bogus@bogus.example"}) }) // Unknown dest domain.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesAdd(ctxbg, "support2", "mox.example", []string{"mjl@mox.example"}) })    // Unknown alias localpart.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesAdd(ctxbg, "support", "bogus.example", []string{"mjl@mox.example"}) })   // Unknown alias localpart.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesAdd(ctxbg, "support", "mox.example", []string{"support@mox.example"}) }) // Alias cannot be destination.

	tneedErrorCode(t, "user:error", func() { api.AliasAddressesRemove(ctxbg, "support", "mox.example", []string{}) })                      // Need at least 1 address.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesRemove(ctxbg, "support", "mox.example", []string{"bogus@mox.example"}) })   // Not a member.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesRemove(ctxbg, "support", "mox.example", []string{"bogus@bogus.example"}) }) // Not member, unknown domain.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesRemove(ctxbg, "support2", "mox.example", []string{"mjl@mox.example"}) })    // Unknown alias localpart.
	tneedErrorCode(t, "user:error", func() { api.AliasAddressesRemove(ctxbg, "support", "bogus.example", []string{"mjl@mox.example"}) })   // Unknown alias domain.
	tneedErrorCode(t, "user:error", func() {
		api.AliasAddressesRemove(ctxbg, "support", "mox.example", []string{"mjl@mox.example", "mjl2@mox.example"})
	}) // Cannot leave zero addresses.
	api.AliasAddressesRemove(ctxbg, "support", "mox.example", []string{"mjl@mox.example"})

	api.AliasRemove(ctxbg, "support", "mox.example")                                               // Restore.
	tneedErrorCode(t, "user:error", func() { api.AliasRemove(ctxbg, "support", "mox.example") })   // No longer exists.
	tneedErrorCode(t, "user:error", func() { api.AliasRemove(ctxbg, "support", "bogus.example") }) // Unknown alias domain.

}

// tneedErrorMsg calls fn and checks it panics with a sherpa error with a message
// containing substr.
func tneedErrorMsg(t *testing.T, substr string, fn func()) {
	t.Helper()
	defer func() {
		t.Helper()
		x := recover()
		if x == nil {
			debug.PrintStack()
			t.Fatalf("expected sherpa error with %q, saw success", substr)
		}
		if err, ok := x.(*sherpa.Error); !ok {
			debug.PrintStack()
			t.Fatalf("expected sherpa error, saw %#v", x)
		} else if !strings.Contains(err.Message, substr) {
			debug.PrintStack()
			t.Fatalf("expected sherpa error with %q, saw other sherpa error %#v", substr, err)
		}
	}()

	fn()
}

// The admin page's actions on domains, accounts, addresses and the queue, each with
// what it must have changed.
func TestAdminActions(t *testing.T) {
	loadTestConfig(t)
	tcheck(t, store.Init(ctxbg), "store init")
	defer store.Close()
	tcheck(t, queue.Init(), "queue init")
	defer queue.Shutdown()
	defer store.Switchboard()()

	api := Admin{}

	api.DomainAdd(ctxbg, false, "new.example", "mjl", "")
	api.AddressAdd(ctxbg, "postmaster@new.example", "mjl")
	if a, _, ok := mox.Conf.AccountDestination("postmaster@new.example"); !ok || a.Account != "mjl" {
		t.Fatalf("address of new domain not found")
	}
	api.AccountAdd(ctxbg, "other", "other@new.example")
	api.AddressAdd(ctxbg, "extra@new.example", "other")
	tneedErrorCode(t, "user:error", func() { api.AddressAdd(ctxbg, "extra@new.example", "mjl") })
	conf, _ := mox.Conf.Account("other")
	tcompare(t, slices.Sorted(maps.Keys(conf.Destinations)), []string{"extra@new.example", "other@new.example"})
	api.AddressRemove(ctxbg, "extra@new.example")

	api.AccountSettingsSave(ctxbg, "other", 10, 5, 1000, true, true)
	conf, _ = mox.Conf.Account("other")
	tcompare(t, []any{conf.MaxOutgoingMessagesPerDay, conf.MaxFirstTimeRecipientsPerDay, conf.QuotaMessageSize, conf.NoFirstTimeSenderDelay, conf.NoCustomPassword, len(conf.Destinations)}, []any{10, 5, int64(1000), false, true, 1})

	tneedErrorCode(t, "user:error", func() { api.SetPassword(ctxbg, "other", "short") })
	api.SetPassword(ctxbg, "other", "test1234test")
	login := func() error {
		acc, _, _, err := store.OpenEmailAuth(pkglog, "other@new.example", "test1234test", true, store.ProtocolIMAP)
		if err == nil {
			acc.Close()
		}
		return err
	}
	tcheck(t, login(), "login with new password")
	api.AccountLoginDisabledSave(ctxbg, "other", "on holiday")
	if err := login(); err == nil {
		t.Fatalf("login accepted for account with disabled login")
	}
	api.AccountLoginDisabledSave(ctxbg, "other", "")
	tcheck(t, login(), "login after enabling")
	api.AccountTOTPDisable(ctxbg, "other")

	// Hold rules, with any of the conditions left out.
	rule := api.QueueHoldRuleAdd(ctxbg, queue.HoldRule{Account: "mjl"})
	rule2 := api.QueueHoldRuleAdd(ctxbg, queue.HoldRule{RecipientDomainStr: "☺.example"})
	tcompare(t, rule2.RecipientDomain, dns.Domain{ASCII: "xn--74h.example", Unicode: "☺.example"})
	tneedErrorCode(t, "user:error", func() { api.QueueHoldRuleAdd(ctxbg, queue.HoldRule{SenderDomainStr: "bad..example"}) })
	tcompare(t, len(api.QueueHoldRuleList(ctxbg)), 2)

	add := func() int64 {
		t.Helper()
		const msg = "From: <mjl@mox.example>\r\nTo: <x@remote.example>\r\nSubject: test\r\n\r\ntest\r\n"
		f, err := store.CreateMessageTemp(pkglog, "queue")
		tcheck(t, err, "temp file")
		defer store.CloseRemoveTempFile(pkglog, f, "queue")
		_, err = f.WriteString(msg)
		tcheck(t, err, "write message")
		path := func(lp, dom string) smtp.Path {
			return smtp.Path{Localpart: smtp.Localpart(lp), IPDomain: dns.IPDomain{Domain: dns.Domain{ASCII: dom}}}
		}
		qm := queue.MakeMsg(path("mjl", "mox.example"), path("x", "remote.example"), false, false, int64(len(msg)), "<test@localhost>", nil, nil, time.Now().Add(time.Hour), "test")
		tcheck(t, queue.Add(ctxbg, pkglog, "mjl", f, qm), "queue message")
		l := api.QueueList(ctxbg, queue.Filter{Max: 1}, queue.Sort{Field: "Queued"})
		return l[0].ID
	}
	id := add()
	get := func(id int64) queue.Msg {
		t.Helper()
		l := api.QueueList(ctxbg, queue.Filter{IDs: []int64{id}}, queue.Sort{})
		tcompare(t, len(l), 1)
		return l[0]
	}
	filter := queue.Filter{IDs: []int64{id}}
	tcompare(t, get(id).Hold, true)
	api.QueueHoldRuleRemove(ctxbg, rule.ID)
	api.QueueHoldRuleRemove(ctxbg, rule2.ID)
	tcompare(t, len(api.QueueHoldRuleList(ctxbg)), 0)
	tcompare(t, api.QueueHoldSet(ctxbg, filter, false), 1)
	tcompare(t, get(id).Hold, false)
	yes := true
	tcompare(t, api.QueueRequireTLSSet(ctxbg, filter, &yes), 1)
	tcompare(t, *get(id).RequireTLS, true)
	tcompare(t, api.QueueNextAttemptSet(ctxbg, filter, 24*60), 1)
	if d := time.Until(get(id).NextAttempt); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("next attempt in %v, expected a day", d)
	}
	tneedErrorCode(t, "user:error", func() { api.QueueTransportSet(ctxbg, filter, "bogus") })
	tcompare(t, api.QueueTransportSet(ctxbg, filter, "direct"), 1)
	tcompare(t, get(id).Transport, "direct")
	tcompare(t, api.QueueDrop(ctxbg, filter), 1)
	id = add()
	tcompare(t, api.QueueFail(ctxbg, queue.Filter{IDs: []int64{id}}), 1)

	api.AccountRemove(ctxbg, "other")
	if _, ok := mox.Conf.Account("other"); ok {
		t.Fatalf("account still present after removal")
	}
	api.AddressRemove(ctxbg, "postmaster@new.example")
	api.DomainRemove(ctxbg, "new.example")
	if _, ok := mox.Conf.Domain(dns.Domain{ASCII: "new.example"}); ok {
		t.Fatalf("domain still present after removal")
	}
}

// Test configuring external MX domains, and the DNS records suggested for them.
func TestDomainExternalMX(t *testing.T) {
	loadTestConfig(t)

	api := Admin{}

	// The domain of the mail server hostname must receive email, e.g. for postmaster.
	tneedErrorMsg(t, "external MX domain cannot be the hostname of this mail server", func() { api.DomainExternalMXSave(ctxbg, "mox.example", true) })

	// New domains get DMARC and TLSRPT reporting addresses at the domain itself,
	// which isn't possible for external MX domains.
	api.DomainAdd(ctxbg, false, "externalmx.example", "mjl", "")
	tneedErrorMsg(t, "external MX domain cannot have TLSRPT", func() { api.DomainExternalMXSave(ctxbg, "externalmx.example", true) })
	api.DomainTLSRPTAddressSave(ctxbg, "externalmx.example", "", "", "", "")
	tneedErrorMsg(t, "DMARC reporting address cannot be at external MX domain", func() { api.DomainExternalMXSave(ctxbg, "externalmx.example", true) })

	// With DMARC reports going to another domain, the domain can have an external MX.
	api.DomainDMARCAddressSave(ctxbg, "externalmx.example", "dmarcreports", "mox.example", "mjl", "DMARC")
	api.DomainExternalMXSave(ctxbg, "externalmx.example", true)
	tcompare(t, api.DomainConfig(ctxbg, "externalmx.example").ExternalMX, true)

	// Settings for incoming email are not possible for external MX domains.
	tneedErrorMsg(t, "external MX domain cannot have TLSRPT", func() {
		api.DomainTLSRPTAddressSave(ctxbg, "externalmx.example", "tlsreports", "mox.example", "mjl", "TLSRPT")
	})
	tneedErrorMsg(t, "external MX domain cannot have MTA-STS", func() {
		api.DomainMTASTSSave(ctxbg, "externalmx.example", "id0", mtasts.ModeEnforce, time.Hour, []string{"mail.mox.example"})
	})
	// Aliases can only share their address for sending: AllowMsgFrom is enabled for
	// new aliases, and cannot be disabled.
	api.AliasAdd(ctxbg, "team", "externalmx.example", config.Alias{Addresses: []string{"mjl@mox.example"}})
	tcompare(t, api.DomainConfig(ctxbg, "externalmx.example").Aliases["team"].AllowMsgFrom, true)
	// Members can send as the alias address, also when the domain has no other
	// addresses.
	team := smtp.NewAddress("team", dns.Domain{ASCII: "externalmx.example"})
	ok, _ := mox.AllowMsgFrom("mjl", team)
	tcompare(t, ok, true)
	const aliasErr = "alias team at external MX domain must allow sending with the alias address as message From"
	tneedErrorMsg(t, aliasErr, func() { api.AliasUpdate(ctxbg, "team", "externalmx.example", true, false, false) })
	// A domain with an alias without AllowMsgFrom cannot get an external MX.
	api.DomainExternalMXSave(ctxbg, "externalmx.example", false)
	api.AliasUpdate(ctxbg, "team", "externalmx.example", true, false, false)
	tneedErrorMsg(t, aliasErr, func() { api.DomainExternalMXSave(ctxbg, "externalmx.example", true) })
	api.AliasRemove(ctxbg, "team", "externalmx.example")
	api.DomainExternalMXSave(ctxbg, "externalmx.example", true)

	tneedErrorMsg(t, "external MX domain cannot have catchall address", func() { api.AddressAdd(ctxbg, "@externalmx.example", "mjl") })
	tneedErrorMsg(t, "DMARC reporting address cannot be at external MX domain", func() {
		api.DomainDMARCAddressSave(ctxbg, "mox.example", "dmarcreports", "externalmx.example", "mjl", "DMARC")
	})
	tneedErrorMsg(t, "TLSRPT reporting address cannot be at external MX domain", func() {
		api.DomainTLSRPTAddressSave(ctxbg, "mox.example", "tlsreports", "externalmx.example", "mjl", "TLSRPT")
	})
	// Regular addresses are fine, for use as message From address.
	api.AddressAdd(ctxbg, "mjl@externalmx.example", "mjl")

	// The host name of an SMTP listener must receive email too, like the host name
	// of the mail server.
	origListeners := mox.Conf.Static.Listeners
	listeners := maps.Clone(origListeners)
	l := listeners["local"]
	l.SMTP.Enabled = true
	l.HostnameDomain = dns.Domain{ASCII: "externalmx.example"}
	listeners["local"] = l
	func() {
		mox.Conf.Static.Listeners = listeners
		defer func() { mox.Conf.Static.Listeners = origListeners }()
		tneedErrorMsg(t, "external MX domain cannot be the hostname of an smtp listener", func() { api.DomainExternalMXSave(ctxbg, "externalmx.example", true) })
	}()

	// DNS records for an external MX domain have no records for incoming email.
	hasRecord := func(records []string, substr string) bool {
		return slices.ContainsFunc(records, func(s string) bool {
			return !strings.HasPrefix(s, ";") && strings.Contains(s, substr)
		})
	}
	domConf := api.DomainConfig(ctxbg, "externalmx.example")
	records, err := admin.DomainRecords(domConf, domConf.Domain, false, "", "")
	tcheck(t, err, "dns records")
	for _, s := range []string{" MX ", "autoconfig.", "_autodiscover.", "_imaps._tcp.", "_mta-sts.", "_smtp._tls.externalmx.example."} {
		if hasRecord(records, s) {
			t.Fatalf("dns records for external MX domain have %q:\n%s", s, strings.Join(records, "\n"))
		}
	}
	for _, s := range []string{"._domainkey.externalmx.example.", `_dmarc.externalmx.example.`, "mailto:dmarcreports@mox.example", `externalmx.example.                    TXT "v=spf1 `} {
		if !hasRecord(records, s) {
			t.Fatalf("dns records for external MX domain missing %q:\n%s", s, strings.Join(records, "\n"))
		}
	}
	if hasRecord(records, "v=spf1") && hasRecord(records, " mx ") {
		t.Fatalf("spf record for external MX domain allows mx hosts:\n%s", strings.Join(records, "\n"))
	}

	// Same checks against the same domain without external MX, to verify the checks
	// above can find records.
	domConf.ExternalMX = false
	records, err = admin.DomainRecords(domConf, domConf.Domain, false, "", "")
	tcheck(t, err, "dns records")
	for _, s := range []string{" MX ", "autoconfig.", "_autodiscover.", "_imaps._tcp.", " mx "} {
		if !hasRecord(records, s) {
			t.Fatalf("dns records for regular domain missing %q:\n%s", s, strings.Join(records, "\n"))
		}
	}

	// Domain can be made to receive email again.
	api.DomainExternalMXSave(ctxbg, "externalmx.example", false)
	tcompare(t, api.DomainConfig(ctxbg, "externalmx.example").ExternalMX, false)
}

// Test the DNS checks for external MX domains skip checks for incoming email.
func TestCheckDomainExternalMX(t *testing.T) {
	resolver := dns.MockResolver{
		MX: map[string][]*net.MX{
			// MX pointing to this host is an error for external MX domains.
			"externalmx.example.": {{Host: "mail.mox.example.", Pref: 10}},
		},
		A: map[string][]string{
			"mail.mox.example.": {"127.0.0.2"},
			"mox.example.":      {"127.0.0.2"},
		},
		TXT: map[string][]string{
			"mox.example.":               {"v=spf1 a -all"},
			"externalmx.example.":        {"v=spf1 ip4:127.0.0.2 -all"},
			"_dmarc.externalmx.example.": {"v=DMARC1; p=reject"},
		},
	}

	listener := config.Listener{
		IPs:            []string{"127.0.0.2"},
		Hostname:       "mox.example",
		HostnameDomain: dns.Domain{ASCII: "mox.example"},
	}
	listener.SMTP.Enabled = true
	listener.AutoconfigHTTPS.Enabled = true
	listener.MTASTSHTTPS.Enabled = true

	// Set explicitly, this test does not depend on other tests having loaded a config.
	mox.Conf.Static.HostnameDomain = dns.Domain{ASCII: "mox.example"}
	mox.Conf.Static.Listeners = map[string]config.Listener{
		"public": listener,
	}
	mox.Conf.Dynamic.Domains = map[string]config.Domain{
		"externalmx.example": {ExternalMX: true, Domain: dns.Domain{ASCII: "externalmx.example"}},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r := checkDomain(ctx, resolver, &net.Dialer{}, "externalmx.example")

	for name, res := range map[string]Result{
		"TLS":          r.TLS.Result,
		"DANE":         r.DANE.Result,
		"DomainTLSRPT": r.DomainTLSRPT.Result,
		"MTASTS":       r.MTASTS.Result,
		"SRVConf":      r.SRVConf.Result,
		"Autoconf":     r.Autoconf.Result,
		"Autodiscover": r.Autodiscover.Result,
	} {
		if len(res.Errors) != 0 || len(res.Warnings) != 0 || !slices.Equal(res.Instructions, []string{externalMXNotApplicable}) {
			t.Fatalf("check %s for external MX domain: got %#v, expected only not-applicable instruction", name, res)
		}
	}

	if len(r.MX.Errors) != 1 || !strings.Contains(r.MX.Errors[0], "Domain has an external MX, but mx") {
		t.Fatalf("mx check for external MX domain with mx pointing to this host: got errors %#v", r.MX.Errors)
	}
	if len(r.MX.Instructions) != 1 || strings.Contains(r.MX.Instructions[0], " MX 10 ") {
		t.Fatalf("mx instructions for external MX domain: got %#v", r.MX.Instructions)
	}
	if len(r.SPF.Errors) != 0 || len(r.SPF.Instructions) == 0 || strings.Contains(r.SPF.Instructions[0], " mx ") {
		t.Fatalf("spf check for external MX domain: got %#v", r.SPF.Result)
	}
}
