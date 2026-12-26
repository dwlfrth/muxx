package webaccount

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"
	"github.com/mjl-/sherpa"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/junk"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webauth"
	"github.com/dwlfrth/muxx/webhook"
)

var ctxbg = context.Background()

func init() {
	mox.LimitersInit()
	webauth.BadAuthDelay = 0
}

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

func readBody(r io.Reader) string {
	buf, err := io.ReadAll(r)
	if err != nil {
		return fmt.Sprintf("read error: %s", err)
	}
	return fmt.Sprintf("data: %q", buf)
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

func tcompare(t *testing.T, got, expect any) {
	t.Helper()
	if !reflect.DeepEqual(got, expect) {
		t.Fatalf("got:\n%#v\nexpected:\n%#v", got, expect)
	}
}

func TestAccount(t *testing.T) {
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
	err = acc.SetPassword(log, "test1234")
	tcheck(t, err, "set password")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()

	api := Account{cookiePath: "/account/"}
	apiHandler, err := makeSherpaHandler(api.cookiePath, false)
	tcheck(t, err, "sherpa handler")

	// Record HTTP response to get session cookie for login.
	respRec := httptest.NewRecorder()
	reqInfo := requestInfo{"", "", "", respRec, &http.Request{RemoteAddr: "127.0.0.1:1234"}}
	ctx := context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)

	// Missing login token.
	tneedErrorCode(t, "user:error", func() { api.Login(ctx, "", "mjl☺@mox.example", "test1234", "") })

	// Login with loginToken.
	loginCookie := &http.Cookie{Name: "webaccountlogin"}
	loginCookie.Value = api.LoginPrep(ctx)
	reqInfo.Request.Header = http.Header{"Cookie": []string{loginCookie.String()}}

	csrfToken := api.Login(ctx, loginCookie.Value, "mjl☺@mox.example", "test1234", "")
	var sessionCookie *http.Cookie
	for _, c := range respRec.Result().Cookies() {
		if c.Name == "webaccountsession" {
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
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(ctx, loginCookie.Value, "mjl☺@mox.example", "badauth", "") })
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(ctx, loginCookie.Value, "baduser@mox.example", "badauth", "") })
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(ctx, loginCookie.Value, "baduser@baddomain.example", "badauth", "") })

	// Two-factor authentication: the code is asked after the password.
	_, _, err = acc.TOTPSetupStart(ctxbg, "mail.mox.example", "mjl@mox.example")
	tcheck(t, err, "totp setup start")
	totp := store.TOTP{ID: 1}
	err = acc.DB.Get(ctxbg, &totp)
	tcheck(t, err, "get totp")
	step := time.Now().Unix() / 30
	recoveryCodes, err := acc.TOTPSetupConfirm(ctxbg, log, testTOTPCode(totp.Secret, step))
	tcheck(t, err, "totp setup confirm")
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(ctx, loginCookie.Value, "mjl☺@mox.example", "badauth", "") })
	tneedErrorCode(t, "user:totpRequired", func() { api.Login(ctx, loginCookie.Value, "mjl☺@mox.example", "test1234", "") })
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(ctx, loginCookie.Value, "mjl☺@mox.example", "test1234", "xxxxxx") })
	api.Login(ctx, loginCookie.Value, "mjl☺@mox.example", "test1234", testTOTPCode(totp.Secret, step+1))
	// Disabling, like changing the password, needs a code, here a recovery code.
	// From the test's session: turning two-factor authentication off ends the others.
	accSession := store.SessionToken(strings.SplitN(sessionCookie.Value, " ", 2)[0])
	accCtx := context.WithValue(ctxbg, requestInfoCtxKey, requestInfo{"mjl☺@mox.example", "mjl☺", accSession, respRec, reqInfo.Request})
	tneedErrorCode(t, "user:error", func() { api.TOTPDisable(accCtx, "") })
	tneedErrorCode(t, "user:error", func() { api.TOTPDisable(accCtx, "abcde-fghij") })
	// Wrong codes count for the rate limiter: after 10 in a minute, even a valid
	// code is refused from that IP.
	guessCtx := context.WithValue(ctxbg, requestInfoCtxKey, requestInfo{"mjl☺@mox.example", "mjl☺", "", respRec, &http.Request{RemoteAddr: "10.9.9.9:1234"}})
	// The limiter counts per calendar minute: guesses split over two would not reach 10.
	if sec := time.Now().Second(); sec >= 50 {
		time.Sleep(time.Duration(61-sec) * time.Second)
	}
	for range 10 {
		tneedErrorCode(t, "user:error", func() { api.TOTPDisable(guessCtx, "000000") })
	}
	tneedErrorCode(t, "user:error", func() { api.TOTPDisable(guessCtx, recoveryCodes[0]) })
	if enabled, _, _ := api.TOTPStatus(accCtx); !enabled {
		t.Fatalf("totp disabled after rate limit was reached")
	}
	api.TOTPDisable(accCtx, recoveryCodes[0])
	if enabled, _, _ := api.TOTPStatus(accCtx); enabled {
		t.Fatalf("totp still enabled after disable")
	}

	acc2, err := store.OpenAccount(log, "disabled", false)
	tcheck(t, err, "open account")
	err = acc2.SetPassword(log, "test1234")
	tcheck(t, err, "set password")
	acc2.Close()
	tcheck(t, err, "close account")

	loginReqInfo2 := requestInfo{"", "", "", httptest.NewRecorder(), &http.Request{RemoteAddr: "1.1.1.1:1234"}}
	loginctx2 := context.WithValue(ctxbg, requestInfoCtxKey, loginReqInfo2)
	loginCookie2 := &http.Cookie{Name: "webaccountlogin"}
	loginCookie2.Value = api.LoginPrep(loginctx2)
	loginReqInfo2.Request.Header = http.Header{"Cookie": []string{loginCookie2.String()}}
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(loginctx2, loginCookie2.Value, "disabled@mox.example", "test1234", "") })
	tneedErrorCode(t, "user:loginFailed", func() { api.Login(loginctx2, loginCookie2.Value, "disabled@mox.example", "bogus", "") })

	type httpHeaders [][2]string
	ctJSON := [2]string{"Content-Type", "application/json; charset=utf-8"}

	cookieOK := &http.Cookie{Name: "webaccountsession", Value: sessionCookie.Value}
	cookieBad := &http.Cookie{Name: "webaccountsession", Value: "AAAAAAAAAAAAAAAAAAAAAA mjl"}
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

	// API calls before login have a limited request body: anyone can call them, and
	// the API reads the whole body into memory.
	preLogin := func(body string) string {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/LoginPrep", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handle(apiHandler, false, rr, req)
		return rr.Body.String()
	}
	if resp := preLogin(`{"params":["` + strings.Repeat("a", 1024*1024) + `"]}`); !strings.Contains(resp, "request body too large") {
		t.Fatalf("large request before login: got %q, expected request body too large", resp)
	}
	if resp := preLogin(`{"params":[]}`); !strings.Contains(resp, `"result"`) {
		t.Fatalf("request before login: got %q, expected result", resp)
	}

	testHTTP("POST", "/api/Bogus", httpHeaders{}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFBad}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrSessionBad}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFBad, hdrSessionBad}, http.StatusOK, nil, badAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFOK}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrSessionOK}, http.StatusOK, nil, noAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFBad, hdrSessionOK}, http.StatusOK, nil, badAuth)
	testHTTP("POST", "/api/Bogus", httpHeaders{hdrCSRFOK, hdrSessionBad}, http.StatusOK, nil, badAuth)
	testHTTPAuthAPI("GET", "/api/Types", http.StatusMethodNotAllowed, nil, nil)
	testHTTPAuthAPI("POST", "/api/Types", http.StatusOK, httpHeaders{ctJSON}, nil)

	// Requests after login are limited in size: the API read any size into memory.
	apiReq := httptest.NewRequest("POST", "/api/AccountSaveFullName", strings.NewReader(`{"params": ["`+strings.Repeat("x", apiMaxBody)+`"]}`))
	for _, kv := range [][2]string{hdrSessionOK, hdrCSRFOK, ctJSON} {
		apiReq.Header.Add(kv[0], kv[1])
	}
	apiRec := httptest.NewRecorder()
	handle(apiHandler, false, apiRec, apiReq)
	if body := readBody(apiRec.Body); !strings.Contains(body, "request body too large") {
		t.Fatalf("request over the limit: status %d, %s, expected body too large", apiRec.Code, body)
	}

	testHTTP("POST", "/import", httpHeaders{}, http.StatusForbidden, nil, nil)
	testHTTP("POST", "/import", httpHeaders{hdrSessionBad}, http.StatusForbidden, nil, nil)
	testHTTP("GET", "/export", httpHeaders{}, http.StatusForbidden, nil, nil)
	testHTTP("GET", "/export", httpHeaders{hdrSessionBad}, http.StatusForbidden, nil, nil)
	testHTTP("GET", "/export", httpHeaders{hdrSessionOK}, http.StatusForbidden, nil, nil)

	// SetPassword needs the token.
	sessionToken := store.SessionToken(strings.SplitN(sessionCookie.Value, " ", 2)[0])
	reqInfo = requestInfo{"mjl☺@mox.example", "mjl☺", sessionToken, respRec, &http.Request{RemoteAddr: "127.0.0.1:1234"}}
	ctx = context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)

	api.SetPassword(ctx, "test1234", "")

	err = queue.Init() // For DB.
	tcheck(t, err, "queue init")
	defer queue.Shutdown()

	account, _, _, _ := api.Account(ctx)

	// Check we don't see the alias member list.
	tcompare(t, len(account.Aliases), 1)
	tcompare(t, account.Aliases[0], config.AddressAlias{
		SubscriptionAddress: "mjl☺@mox.example",
		Alias: config.Alias{
			LocalpartStr: "support",
			Domain:       dns.Domain{ASCII: "mox.example"},
			AllowMsgFrom: true,
		},
	})

	api.DestinationSave(ctx, "mjl☺@mox.example", account.Destinations["mjl☺@mox.example"], account.Destinations["mjl☺@mox.example"]) // todo: save modified value and compare it afterwards

	api.AccountSaveFullName(ctx, account.FullName+" changed") // todo: check if value was changed
	api.AccountSaveFullName(ctx, account.FullName)
	// Settings are limited in size: rulesets were added without limit, and each save
	// rewrites all of domains.conf.
	tneedErrorCode(t, "user:error", func() { api.AccountSaveFullName(ctx, strings.Repeat("x", 1<<20)) })

	go ImportManage()
	defer func() {
		importers.Stop <- struct{}{}
	}()

	// Import mbox/maildir tgz/zip.
	testImportData := func(filename string, buf []byte, expect int, expectProblem string) {
		t.Helper()

		var reqBody bytes.Buffer
		mpw := multipart.NewWriter(&reqBody)
		part, err := mpw.CreateFormFile("file", path.Base(filename))
		tcheck(t, err, "creating form file")
		_, err = part.Write(buf)
		tcheck(t, err, "write part")
		err = mpw.Close()
		tcheck(t, err, "close multipart writer")

		r := httptest.NewRequest("POST", "/import", &reqBody)
		r.Header.Add("Content-Type", mpw.FormDataContentType())
		r.Header.Add("x-mox-csrf", string(csrfToken))
		r.Header.Add("Cookie", cookieOK.String())
		w := httptest.NewRecorder()
		handle(apiHandler, false, w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("import, got status code %d, expected 200: %s", w.Code, w.Body.Bytes())
		}
		var m ImportProgress
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatalf("parsing import response: %v", err)
		}

		l := importListener{m.Token, make(chan importEvent, 100), make(chan []byte)}
		importers.Register <- &l
		if <-l.Register == nil {
			t.Fatalf("register failed")
		}
		defer func() {
			importers.Unregister <- &l
		}()
		count := 0
		var problem string
	loop:
		for {
			e := <-l.Events
			if e.Event == nil {
				continue
			}
			switch x := e.Event.(type) {
			case importCount:
				count += x.Count
			case importProblem:
				if expectProblem == "" || !strings.Contains(x.Message, expectProblem) {
					t.Fatalf("unexpected problem: %q", x.Message)
				}
				problem = x.Message
			case importStep:
			case importDone:
				break loop
			case importAborted:
				t.Fatalf("unexpected aborted import")
			default:
				panic(fmt.Sprintf("missing case for Event %#v", e))
			}
		}
		if count != expect {
			t.Fatalf("imported %d messages, expected %d", count, expect)
		}
		if expectProblem != "" && problem == "" {
			t.Fatalf("no problem reported, expected %q", expectProblem)
		}
	}
	testImport := func(filename string, expect int) {
		t.Helper()
		buf, err := os.ReadFile(filename)
		tcheck(t, err, "reading file")
		testImportData(filename, buf, expect, "")
	}
	testImport(filepath.FromSlash("../testdata/importtest.mbox.zip"), 2)
	testImport(filepath.FromSlash("../testdata/importtest.maildir.tgz"), 2)

	// A message over the maximum message size is skipped: without a quota, nothing
	// else limits it. Compressed, it is about 100 KB.
	var bigZip bytes.Buffer
	zw := zip.NewWriter(&bigZip)
	zf, err := zw.Create("importtest.mbox")
	tcheck(t, err, "create zip file")
	_, err = zf.Write([]byte("From x\nSubject: big\n\n"))
	tcheck(t, err, "write zip file")
	line := []byte(strings.Repeat("a", 999) + "\n")
	for range config.DefaultMaxMsgSize/len(line) + 1 {
		_, err = zf.Write(line)
		tcheck(t, err, "write zip file")
	}
	err = zw.Close()
	tcheck(t, err, "close zip")
	testImportData("big.zip", bigZip.Bytes(), 0, "larger than allowed")

	// An upload larger than the account's quota is refused while uploading, before it
	// fills the disk with temporary files.
	origQuota := mox.Conf.Static.QuotaMessageSize
	mox.Conf.Static.QuotaMessageSize = 1000
	var bigBody bytes.Buffer
	mpw := multipart.NewWriter(&bigBody)
	part, err := mpw.CreateFormFile("file", "big.zip")
	tcheck(t, err, "creating form file")
	_, err = part.Write(bytes.Repeat([]byte("x"), 2*1024*1024))
	tcheck(t, err, "write part")
	err = mpw.Close()
	tcheck(t, err, "close multipart writer")
	bigReq := httptest.NewRequest("POST", "/import", &bigBody)
	bigReq.Header.Add("Content-Type", mpw.FormDataContentType())
	bigReq.Header.Add("x-mox-csrf", string(csrfToken))
	bigReq.Header.Add("Cookie", cookieOK.String())
	bigResp := httptest.NewRecorder()
	handle(apiHandler, false, bigResp, bigReq)
	mox.Conf.Static.QuotaMessageSize = origQuota
	if bigResp.Code != http.StatusBadRequest || !strings.Contains(bigResp.Body.String(), "larger than account quota") {
		t.Fatalf("import larger than quota: got status %d, %q, expected 400 larger than account quota", bigResp.Code, bigResp.Body.String())
	}

	// Check there are messages, with the right flags.
	acc.DB.Read(ctxbg, func(tx *bstore.Tx) error {
		_, err = bstore.QueryTx[store.Message](tx).FilterEqual("Expunged", false).FilterIn("Keywords", "other").FilterIn("Keywords", "test").Get()
		tcheck(t, err, `fetching message with keywords "other" and "test"`)

		mb, err := acc.MailboxFind(tx, "importtest")
		tcheck(t, err, "looking up mailbox importtest")
		if mb == nil {
			t.Fatalf("missing mailbox importtest")
		}
		sort.Strings(mb.Keywords)
		if strings.Join(mb.Keywords, " ") != "other test" {
			t.Fatalf(`expected mailbox keywords "other" and "test", got %v`, mb.Keywords)
		}

		n, err := bstore.QueryTx[store.Message](tx).FilterEqual("Expunged", false).FilterIn("Keywords", "custom").Count()
		tcheck(t, err, `fetching message with keyword "custom"`)
		if n != 2 {
			t.Fatalf(`got %d messages with keyword "custom", expected 2`, n)
		}

		mb, err = acc.MailboxFind(tx, "maildir")
		tcheck(t, err, "looking up mailbox maildir")
		if mb == nil {
			t.Fatalf("missing mailbox maildir")
		}
		if strings.Join(mb.Keywords, " ") != "custom" {
			t.Fatalf(`expected mailbox keywords "custom", got %v`, mb.Keywords)
		}

		return nil
	})

	testExport := func(format, archive string, expectFiles int) {
		t.Helper()

		fields := url.Values{
			"csrf":      []string{string(csrfToken)},
			"format":    []string{format},
			"archive":   []string{archive},
			"mailbox":   []string{""},
			"recursive": []string{"on"},
		}
		r := httptest.NewRequest("POST", "/export", strings.NewReader(fields.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Add("Cookie", cookieOK.String())
		w := httptest.NewRecorder()
		handle(apiHandler, false, w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("export, got status code %d, expected 200: %s", w.Code, w.Body.Bytes())
		}
		var count int
		if archive == "zip" {
			buf := w.Body.Bytes()
			zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
			tcheck(t, err, "reading zip")
			for _, f := range zr.File {
				if !strings.HasSuffix(f.Name, "/") {
					count++
				}
			}
		} else {
			var src io.Reader = w.Body
			if archive == "tgz" {
				gzr, err := gzip.NewReader(src)
				tcheck(t, err, "gzip reader")
				src = gzr
			}
			tr := tar.NewReader(src)
			for {
				h, err := tr.Next()
				if err == io.EOF {
					break
				}
				tcheck(t, err, "next file in tar")
				if !strings.HasSuffix(h.Name, "/") {
					count++
				}
				_, err = io.Copy(io.Discard, tr)
				tcheck(t, err, "reading from tar")
			}
		}
		if count != expectFiles {
			t.Fatalf("export, has %d files, expected %d", count, expectFiles)
		}
	}

	testExport("maildir", "tgz", 6) // 2 mailboxes, each with 2 messages and a dovecot-keyword file
	testExport("maildir", "zip", 6)
	testExport("mbox", "tar", 2+6) // 2 imported plus 6 default mailboxes (Inbox, Draft, etc)
	testExport("mbox", "zip", 2+6)

	// Into a new mailbox below an existing one, and below a new one.
	var nestedZip bytes.Buffer
	zw = zip.NewWriter(&nestedZip)
	for _, name := range []string{"Archive/sub.mbox", "new1/new2.mbox"} {
		zf, err := zw.Create(name)
		tcheck(t, err, "create zip file")
		_, err = zf.Write([]byte("From x\nSubject: nested\n\ntest\n"))
		tcheck(t, err, "write zip file")
	}
	err = zw.Close()
	tcheck(t, err, "close zip")
	testImportData("nested.zip", nestedZip.Bytes(), 2, "")
	acc.WithWLock(func() {
		err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			for _, name := range []string{"Archive/sub", "new1/new2"} {
				mb, err := acc.MailboxFind(tx, name)
				tcheck(t, err, "find mailbox")
				parent, err := acc.MailboxFind(tx, path.Dir(name))
				tcheck(t, err, "find parent mailbox")
				if mb == nil || parent == nil || mb.ParentID != parent.ID {
					t.Fatalf("got mailbox %v with parent %v", mb, parent)
				}
			}
			return nil
		})
		tcheck(t, err, "check mailboxes")
	})

	sl := api.SuppressionList(ctx)
	tcompare(t, len(sl), 0)

	api.SuppressionAdd(ctx, "mjl@mox.example", true, "testing")
	tneedErrorCode(t, "user:error", func() { api.SuppressionAdd(ctx, "mjl@mox.example", true, "testing") }) // Duplicate.
	tneedErrorCode(t, "user:error", func() { api.SuppressionAdd(ctx, "bogus", true, "testing") })           // Bad address.

	sl = api.SuppressionList(ctx)
	tcompare(t, len(sl), 1)

	api.SuppressionRemove(ctx, "mjl@mox.example")
	tneedErrorCode(t, "user:error", func() { api.SuppressionRemove(ctx, "mjl@mox.example") }) // Absent.
	tneedErrorCode(t, "user:error", func() { api.SuppressionRemove(ctx, "bogus") })           // Not an address.

	var hooks int
	hookServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
		hooks++
	}))
	defer hookServer.Close()

	api.OutgoingWebhookSave(ctx, "http://localhost:1234", "Basic base64", []string{"delivered"})
	api.OutgoingWebhookSave(ctx, "http://localhost:1234", "Basic base64", []string{})
	tneedErrorCode(t, "user:error", func() {
		api.OutgoingWebhookSave(ctx, "http://localhost:1234/outgoing", "Basic base64", []string{"bogus"})
	})
	tneedErrorCode(t, "user:error", func() { api.OutgoingWebhookSave(ctx, "invalid", "Basic base64", nil) })
	api.OutgoingWebhookSave(ctx, "", "", nil) // Restore.

	code, response, errmsg := api.OutgoingWebhookTest(ctx, hookServer.URL, "", webhook.Outgoing{})
	tcompare(t, code, 200)
	tcompare(t, response, "ok\n")
	tcompare(t, errmsg, "")
	tneedErrorCode(t, "user:error", func() { api.OutgoingWebhookTest(ctx, "bogus", "", webhook.Outgoing{}) })

	api.IncomingWebhookSave(ctx, "http://localhost:1234", "Basic base64")
	tneedErrorCode(t, "user:error", func() { api.IncomingWebhookSave(ctx, "invalid", "Basic base64") })
	api.IncomingWebhookSave(ctx, "", "") // Restore.

	code, response, errmsg = api.IncomingWebhookTest(ctx, hookServer.URL, "", webhook.Incoming{})
	tcompare(t, code, 200)
	tcompare(t, response, "ok\n")
	tcompare(t, errmsg, "")
	tneedErrorCode(t, "user:error", func() { api.IncomingWebhookTest(ctx, "bogus", "", webhook.Incoming{}) })

	api.FromIDLoginAddressesSave(ctx, []string{"mjl☺@mox.example"})
	api.FromIDLoginAddressesSave(ctx, []string{"mjl☺@mox.example", "mjl☺+fromid@mox.example"})
	api.FromIDLoginAddressesSave(ctx, []string{})
	tneedErrorCode(t, "user:error", func() { api.FromIDLoginAddressesSave(ctx, []string{"bogus@other.example"}) })

	api.KeepRetiredPeriodsSave(ctx, time.Minute, time.Minute)
	api.KeepRetiredPeriodsSave(ctx, 0, 0) // Restore.

	api.AutomaticJunkFlagsSave(ctx, true, "^(junk|spam)", "^(inbox|neutral|postmaster|dmarc|tlsrpt|rejects)", "")
	api.AutomaticJunkFlagsSave(ctx, false, "", "", "")

	api.JunkFilterSave(ctx, nil)
	jf := config.JunkFilter{
		Threshold: 0.95,
		Params: junk.Params{
			Twograms:    true,
			MaxPower:    0.1,
			TopWords:    10,
			IgnoreWords: 0.1,
		},
	}
	api.JunkFilterSave(ctx, &jf)

	api.RejectsSave(ctx, "Rejects", true)
	api.RejectsSave(ctx, "Rejects", false)
	tneedErrorCode(t, "user:error", func() { api.IntroboxSave(ctx, "Rejects") })
	api.RejectsSave(ctx, "", false) // Restore.

	api.IntroboxSave(ctx, "inbox/Intro")
	err = acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		mb, err := acc.MailboxFind(tx, "Inbox/Intro")
		tcheck(t, err, "looking up introbox mailbox")
		if mb == nil {
			t.Fatalf("missing introbox mailbox")
		}
		return nil
	})
	tcheck(t, err, "checking introbox mailbox")
	tneedErrorCode(t, "user:error", func() { api.IntroboxSave(ctx, "Inbox") })
	tneedErrorCode(t, "user:error", func() { api.IntroboxSave(ctx, "bad//name") })
	api.IntroboxSave(ctx, "") // Restore.

	// Make cert for TLSPublicKey.
	certBuf := fakeCert(t)
	var b bytes.Buffer
	err = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: certBuf})
	tcheck(t, err, "encoding certificate as pem")
	certPEM := b.String()

	tpkl, err := api.TLSPublicKeys(ctx)
	tcheck(t, err, "list tls public keys")
	tcompare(t, len(tpkl), 0)

	tpk, err := api.TLSPublicKeyAdd(ctx, "mjl☺@mox.example", "", false, certPEM)
	tcheck(t, err, "add tls public key")
	// Key already exists.
	tneedErrorCode(t, "user:error", func() { api.TLSPublicKeyAdd(ctx, "mjl☺@mox.example", "", false, certPEM) })

	tpkl, err = api.TLSPublicKeys(ctx)
	tcheck(t, err, "list tls public keys")
	tcompare(t, tpkl, []store.TLSPublicKey{tpk})

	tpk.NoIMAPPreauth = true
	err = api.TLSPublicKeyUpdate(ctx, tpk)
	tcheck(t, err, "tls public key update")
	badtpk := tpk
	badtpk.Fingerprint = "bogus"
	tneedErrorCode(t, "user:error", func() { api.TLSPublicKeyUpdate(ctx, badtpk) })
	// The login address must be of the account: logging in would be refused.
	for _, addr := range []string{"disabled@mox.example", "unknown@mox.example", "mjl@unknown.example", "mjl", ""} {
		badtpk = tpk
		badtpk.LoginAddress = addr
		tneedErrorCode(t, "user:error", func() { api.TLSPublicKeyUpdate(ctx, badtpk) })
		tneedErrorCode(t, "user:error", func() { api.TLSPublicKeyAdd(ctx, addr, "", false, certPEM) })
	}

	tpkl, err = api.TLSPublicKeys(ctx)
	tcheck(t, err, "list tls public keys")
	tcompare(t, len(tpkl), 1)
	tcompare(t, tpkl[0].NoIMAPPreauth, true)

	err = api.TLSPublicKeyRemove(ctx, tpk.Fingerprint)
	tcheck(t, err, "tls public key remove")
	tneedErrorCode(t, "user:error", func() { api.TLSPublicKeyRemove(ctx, tpk.Fingerprint) })

	tpkl, err = api.TLSPublicKeys(ctx)
	tcheck(t, err, "list tls public keys")
	tcompare(t, len(tpkl), 0)

	tneedErrorCode(t, "user:error", func() { api.IMAPSave(ctx, []string{"BAD\nBAD"}) })
	api.IMAPSave(ctx, []string{"UIDONLY"})
	account, _, _, _ = api.Account(ctx)
	tcompare(t, account.IMAPCapabilitiesDisabled, []string{"UIDONLY"})
	api.IMAPSave(ctx, []string{})
	account, _, _, _ = api.Account(ctx)
	tcompare(t, account.IMAPCapabilitiesDisabled, []string{})

	api.Logout(ctx)
	tneedErrorCode(t, "server:error", func() { api.Logout(ctx) })
}

func fakeCert(t *testing.T) []byte {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	privKey := ed25519.NewKeyFromSeed(seed) // Fake key, don't use this for real!
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), // Required field...
	}
	localCertBuf, err := x509.CreateCertificate(cryptorand.Reader, template, template, privKey.Public(), privKey)
	tcheck(t, err, "making certificate")
	return localCertBuf
}
