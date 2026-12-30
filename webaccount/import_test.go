package webaccount

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
)

const testAddress = "mjl☺@mox.example"

// tstart initializes the account and a context for API calls, logged in.
func tstart(t *testing.T) (Account, context.Context, *store.Account) {
	t.Helper()
	os.RemoveAll("../testdata/httpaccount/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/httpaccount/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	// API calls change the configuration.
	conf, err := os.ReadFile(mox.ConfigDynamicPath)
	tcheck(t, err, "reading domains.conf")
	err = store.Init(ctxbg)
	tcheck(t, err, "store init")
	err = queue.Init()
	tcheck(t, err, "queue init")
	stopSwitchboard := store.Switchboard()
	acc, err := store.OpenAccount(pkglog, "mjl☺", false)
	tcheck(t, err, "open account")
	t.Cleanup(func() {
		acc.Close()
		acc.WaitClosed()
		queue.Shutdown()
		stopSwitchboard()
		err := store.Close()
		tcheck(t, err, "store close")
		err = os.WriteFile(mox.ConfigDynamicPath, conf, 0660)
		tcheck(t, err, "restoring domains.conf")
	})

	session, _, err := store.SessionAdd(ctxbg, pkglog, acc.Name, testAddress, false, time.Now())
	tcheck(t, err, "adding session")
	reqInfo := requestInfo{testAddress, acc.Name, session, httptest.NewRecorder(), &http.Request{RemoteAddr: "127.0.0.1:1234"}}
	return Account{cookiePath: "/account/"}, context.WithValue(ctxbg, requestInfoCtxKey, reqInfo), acc
}

// timport starts an import of a file with contents buf.
func timport(t *testing.T, accName string, buf []byte) (token string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "import")
	tcheck(t, err, "create file")
	_, err = f.Write(buf)
	tcheck(t, err, "write file")
	token, _, err = importStart(pkglog, accName, f, "")
	tcheck(t, err, "start import")
	return token
}

// twatch returns what the browser would get for the import, until its end, as a
// client that connects now.
func twatch(t *testing.T, token string) string {
	t.Helper()
	return twatchCount(t, token, nil)
}

// twatchCount is twatch, and calls atCount once, if not nil, when the first
// message has been imported.
func twatchCount(t *testing.T, token string, atCount func()) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctxbg, 10*time.Second)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handle(nil, false, w, r) }))
	defer srv.CloseClientConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", srv.URL+"/importprogress?token="+token, nil)
	tcheck(t, err, "new request")
	resp, err := http.DefaultClient.Do(req)
	tcheck(t, err, "import progress")
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 1024)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if atCount != nil && strings.Contains(b.String(), "event: count\n") {
			atCount()
			atCount = nil
		}
		if s := b.String(); strings.Contains(s, "event: done\n") || strings.Contains(s, "event: aborted\n") {
			return s
		} else if err != nil {
			t.Fatalf("import has no end: %v, got %.1000s", err, s)
		}
	}
}

func tzip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, data := range files {
		w, err := zw.Create(name)
		tcheck(t, err, "create in zip")
		_, err = w.Write([]byte(data))
		tcheck(t, err, "write in zip")
	}
	err := zw.Close()
	tcheck(t, err, "close zip")
	return b.Bytes()
}

// TestImportErrors checks that imports that fail or are aborted end, for everyone
// watching, and leave the account usable and further imports possible.
func TestImportErrors(t *testing.T) {
	api, ctx, acc := tstart(t)
	go ImportManage()
	defer func() {
		importers.Stop <- struct{}{}
	}()

	abort := func(token string) (err error) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			err = api.ImportAbort(ctx, token)
		}()
		select {
		case <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatalf("no response to abort")
			return nil
		}
	}

	// Ended the goroutine that manages the imports of all accounts.
	if err := abort("unknown"); err == nil {
		t.Fatalf("aborting unknown import succeeded")
	}

	mbox := "From x\nSubject: test\n\nhi\n"
	token := timport(t, acc.Name, tzip(t, map[string]string{"ok.mbox": mbox}))
	if s := twatch(t, token); !strings.Contains(s, "event: done\n") {
		t.Fatalf("import not done: %s", s)
	}
	if err := abort(token); err == nil {
		t.Fatalf("aborting finished import succeeded")
	}

	// A broken tar file: the import had no end.
	var tgz bytes.Buffer
	gw := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gw)
	err := tw.WriteHeader(&tar.Header{Name: "tar.mbox", Mode: 0600, Size: int64(len(mbox))})
	tcheck(t, err, "tar header")
	_, err = tw.Write([]byte(mbox))
	tcheck(t, err, "tar data")
	err = tw.Flush()
	tcheck(t, err, "tar flush")
	_, err = gw.Write(bytes.Repeat([]byte("x"), 1024))
	tcheck(t, err, "write garbage")
	err = gw.Close()
	tcheck(t, err, "close gzip")
	token = timport(t, acc.Name, tgz.Bytes())
	if s := twatch(t, token); !strings.Contains(s, "event: aborted\n") || !strings.Contains(s, "reading next tar header") {
		t.Fatalf("import of broken tar not aborted: %s", s)
	}
	if err := abort(token); err == nil {
		t.Fatalf("aborting aborted import succeeded")
	}
	tcompare(t, tmailboxes(t, api, acc), []string{"ok"}) // Nothing of the aborted import.

	// Many problems: they are limited, and one who connects later still gets the end,
	// which was dropped after 100 events.
	files := map[string]string{"many.mbox": mbox}
	for i := range 2 * importProblemsMax {
		files[fmt.Sprintf("unknown%d", i)] = ""
	}
	token = timport(t, acc.Name, tzip(t, files))
	twatch(t, token)
	s := twatch(t, token)
	tcompare(t, strings.Count(s, "event: problem\n"), importProblemsMax)
	tcompare(t, strings.HasSuffix(s, "event: done\ndata: {}\n\n"), true)

	// Aborting a running import.
	token = timport(t, acc.Name, tzip(t, map[string]string{"big.mbox": strings.Repeat(mbox, 3000), "big2.mbox": mbox}))
	tcheck(t, abort(token), "abort")
	if s := twatch(t, token); !strings.Contains(s, "event: aborted\n") {
		t.Fatalf("import not aborted: %.1000s", s)
	}
	tcompare(t, tmailboxes(t, api, acc), []string{"many", "ok"})

	// Also within an mbox file: it was read to its end first.
	token = timport(t, acc.Name, tzip(t, map[string]string{"big.mbox": strings.Repeat(mbox, 3000)}))
	s = twatchCount(t, token, func() { tcheck(t, abort(token), "abort") })
	if !strings.Contains(s, "event: aborted\n") || strings.Contains(s, `"Count":3000`) {
		t.Fatalf("import not aborted before the end of the mbox file: %.1000s", s)
	}
	tcompare(t, tmailboxes(t, api, acc), []string{"many", "ok"})
}

// tmailboxes returns the names of the mailboxes that are not in each new account.
func tmailboxes(t *testing.T, api Account, acc *store.Account) (names []string) {
	t.Helper()
	acc.WithRLock(func() {
		l, err := acc.DB.Begin(ctxbg, false)
		tcheck(t, err, "begin")
		defer l.Rollback()
		for _, name := range []string{"big", "big2", "many", "ok", "tar"} {
			mb, err := acc.MailboxFind(l, name)
			tcheck(t, err, "find mailbox")
			if mb != nil {
				names = append(names, name)
			}
		}
	})
	return names
}

// TestImportTemporaryFiles checks that nothing stays on disk after an upload: the
// part over 32 MB in memory did, for each import.
func TestImportTemporaryFiles(t *testing.T) {
	_, _, acc := tstart(t)
	go ImportManage()
	defer func() {
		importers.Stop <- struct{}{}
	}()
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	session, csrf, err := store.SessionAdd(ctxbg, pkglog, acc.Name, testAddress, false, time.Now())
	tcheck(t, err, "adding session")

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "x.zip")
	tcheck(t, err, "form file")
	_, err = fw.Write(tzip(t, map[string]string{"x.mbox": "From x\nSubject: test\n\nhi\n"}))
	tcheck(t, err, "write")
	// Another file, which is ignored.
	fw, err = mw.CreateFormFile("other", "x.bin")
	tcheck(t, err, "form file")
	_, err = fw.Write(make([]byte, 43<<20))
	tcheck(t, err, "write")
	mw.Close()

	// As served: behind a handler that makes a copy of the request.
	srv := httptest.NewServer(http.StripPrefix("/account", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handle(nil, false, w, r) })))
	defer srv.Close()
	req, err := http.NewRequest("POST", srv.URL+"/account/import", &body)
	tcheck(t, err, "new request")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("x-mox-csrf", string(csrf))
	req.Header.Set("Cookie", (&http.Cookie{Name: "webaccountsession", Value: string(session) + " " + url.QueryEscape(acc.Name)}).String())
	resp, err := http.DefaultClient.Do(req)
	tcheck(t, err, "import")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("import: status %d, %s", resp.StatusCode, readBody(resp.Body))
	}
	var progress ImportProgress
	err = json.NewDecoder(resp.Body).Decode(&progress)
	tcheck(t, err, "parsing response")
	twatch(t, progress.Token)

	// The import removes its file just after reporting that it is done.
	var files []string
	for range 500 {
		files = nil
		err = fs.WalkDir(os.DirFS(tmpDir), ".", func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				files = append(files, p)
			}
			return err
		})
		if err == nil && len(files) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("temporary files left: %v, err %v", files, err)
}

// TestPassword checks that both ways to change the password need the two-factor
// code, and what is refused as password.
func TestPassword(t *testing.T) {
	api, ctx, acc := tstart(t)

	tneedErrorCode(t, "user:error", func() { api.SetPassword(ctx, "short", "") })
	tneedErrorCode(t, "user:error", func() { api.SetPassword(ctx, strings.Repeat("x", 73), "") }) // Limit of bcrypt.
	api.SetPassword(ctx, strings.Repeat("x", 72), "")
	api.GeneratePassword(ctx, "")

	_, _, err := acc.TOTPSetupStart(ctxbg, "mail.mox.example", "mjl@mox.example")
	tcheck(t, err, "totp setup start")
	totp := store.TOTP{ID: 1}
	err = acc.DB.Get(ctxbg, &totp)
	tcheck(t, err, "get totp")
	codes, err := acc.TOTPSetupConfirm(ctxbg, pkglog, testTOTPCode(totp.Secret, time.Now().Unix()/30))
	tcheck(t, err, "totp setup confirm")

	tneedErrorCode(t, "user:error", func() { api.SetPassword(ctx, "test12345", "") })
	tneedErrorCode(t, "user:error", func() { api.GeneratePassword(ctx, "") })
	// A refused password does not use up the recovery code.
	tneedErrorCode(t, "user:error", func() { api.SetPassword(ctx, "short", codes[0]) })
	api.SetPassword(ctx, "test12345", codes[0])
	pw := api.GeneratePassword(ctx, codes[1])
	_, _, _, err = store.OpenEmailAuth(pkglog, testAddress, "test12345", false, store.ProtocolWeb)
	if err == nil {
		t.Fatalf("old password still works")
	}
	nacc, _, _, err := store.OpenEmailAuth(pkglog, testAddress, pw, false, store.ProtocolWeb)
	tcheck(t, err, "login with generated password")
	nacc.Close()
}
