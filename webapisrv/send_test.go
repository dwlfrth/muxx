package webapisrv

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webapi"
)

// tstart starts a server as served, with the path stripped, which makes a copy of
// requests, and returns a client for it.
func tstart(t *testing.T) (webapi.Client, *store.Account) {
	t.Helper()
	log := mlog.New("webapisrv", nil)
	mox.LimitersInit()
	os.RemoveAll("../testdata/webapisrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webapisrv/mox.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheckf(t, err, "store init")
	err = queue.Init()
	tcheckf(t, err, "queue init")
	stopSwitchboard := store.Switchboard()
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheckf(t, err, "open account")
	err = acc.SetPassword(log, "test1234")
	tcheckf(t, err, "set password")
	hs := httptest.NewServer(http.StripPrefix("/webapi", NewServer(10*1024*1024, "/webapi/", false)))
	t.Cleanup(func() {
		hs.Close()
		acc.Close()
		acc.WaitClosed()
		queue.Shutdown()
		stopSwitchboard()
		err := store.Close()
		tcheckf(t, err, "store close")
	})
	return webapi.Client{BaseURL: hs.URL + "/webapi/v0/", Username: "mjl@mox.example", Password: "test1234"}, acc
}

func tsendRequest() webapi.SendRequest {
	return webapi.SendRequest{
		Message: webapi.Message{
			To:   []webapi.NameAddress{{Address: "mjl@mox.example"}},
			Text: "hi\n",
		},
		SaveSent: true,
	}
}

// tlast returns the message last added to the account, as stored.
func tlast(t *testing.T, client webapi.Client, acc *store.Account) string {
	t.Helper()
	var last int64
	tx, err := acc.DB.Begin(ctxbg, false)
	tcheckf(t, err, "begin")
	defer tx.Rollback()
	acc.WithRLock(func() {
		var m store.Message
		for m.ID = 1; tx.Get(&m) == nil; m = (store.Message{ID: last + 1}) {
			last = m.ID
		}
	})
	r, err := client.MessageRawGet(ctxbg, webapi.MessageRawGetRequest{MsgID: last})
	tcheckf(t, err, "get message")
	defer r.Close()
	buf, err := io.ReadAll(r)
	tcheckf(t, err, "reading message")
	return string(buf)
}

// TestSendHeaders checks that additional headers cannot replace those that Send
// checks and adds: a second From got around the check of the address, for a domain
// without DKIM.
func TestSendHeaders(t *testing.T) {
	client, acc := tstart(t)

	for _, h := range []string{"From", "from", "Date", "Message-Id", "MIME-Version", "Content-Type", "content-transfer-encoding", "To", "Subject", "References", "In-Reply-To", "From ", "From: ceo@bank.example, x", "", "x\r\nFrom", "naïve"} {
		req := tsendRequest()
		req.Subject = "test"
		req.References = []string{"<x@localhost>"}
		req.Headers = [][2]string{{h, "ceo@bank.example"}}
		_, err := client.Send(ctxbg, req)
		if err == nil {
			t.Fatalf("header %q accepted", h)
		}
		terrcode(t, err, "user")
	}

	// Not set through fields in this request, so allowed.
	req := tsendRequest()
	req.Headers = [][2]string{{"X-Custom", "a"}, {"Reply-To", "x@mox.example"}, {"In-Reply-To", "<y@localhost>"}, {"Subject", "from header"}}
	_, err := client.Send(ctxbg, req)
	tcheckf(t, err, "send")
	msg := tlast(t, client, acc)
	for _, h := range req.Headers {
		if !strings.Contains(msg, "\r\n"+h[0]+": "+h[1]+"\r\n") {
			t.Fatalf("missing header %v in %s", h, msg)
		}
	}
}

// TestSendFileLines checks that base64 data of files can have lines, as many tools
// write it: they were copied to the message, with bare newlines and lines cut at
// other places.
func TestSendFileLines(t *testing.T) {
	client, acc := tstart(t)

	data := bytes.Repeat([]byte("file data "), 30)
	s := base64.StdEncoding.EncodeToString(data)
	req := tsendRequest()
	req.AttachedFiles = []webapi.File{{Name: "x.bin", ContentType: "application/octet-stream", Data: s[:60] + "\n" + s[60:120] + "\r\n" + s[120:] + "\n"}}
	_, err := client.Send(ctxbg, req)
	tcheckf(t, err, "send")
	msg := tlast(t, client, acc)
	if strings.Contains(strings.ReplaceAll(msg, "\r\n", ""), "\n") {
		t.Fatalf("message has bare newlines: %q", msg)
	}
	p, err := message.EnsurePart(pkglog.Logger, true, strings.NewReader(msg), int64(len(msg)))
	tcheckf(t, err, "parse message")
	got, err := io.ReadAll(p.Parts[1].Reader())
	tcheckf(t, err, "read attachment")
	tcompare(t, string(got), string(data))

	req.AttachedFiles[0].Data = "not base64!"
	_, err = client.Send(ctxbg, req)
	terrcode(t, err, "user")
}

// TestMessageGetAddresses checks that a message with an address we cannot parse,
// which its sender chooses, can be fetched: it caused a server error.
func TestMessageGetAddresses(t *testing.T) {
	client, acc := tstart(t)

	msg := "From: <x@other.example>\r\nTo: Bad <x@bad_host-.example>, <\"a b\"@mox.example>\r\nSubject: test\r\n\r\nhi\r\n"
	f, err := store.CreateMessageTemp(pkglog, "test")
	tcheckf(t, err, "temp message")
	defer store.CloseRemoveTempFile(pkglog, f, "test message")
	_, err = fmt.Fprint(f, msg)
	tcheckf(t, err, "write message")
	m := store.Message{Size: int64(len(msg))}
	acc.WithWLock(func() {
		err = acc.DeliverMailbox(pkglog, "Inbox", "", &m, f)
	})
	tcheckf(t, err, "deliver")

	resp, err := client.MessageGet(ctxbg, webapi.MessageGetRequest{MsgID: m.ID})
	tcheckf(t, err, "get message")
	tcompare(t, resp.Message.To, []webapi.NameAddress{{Name: "Bad"}, {Address: `"a b"@mox.example`}})
}

// TestBrowserRequests checks what is refused for browsers, that remember the
// credentials after a call from the documentation page.
func TestBrowserRequests(t *testing.T) {
	client, acc := tstart(t)
	req := tsendRequest()
	req.Text = ""
	req.HTML = "<script>alert(1)</script>"
	_, err := client.Send(ctxbg, req)
	tcheckf(t, err, "send")
	tlast(t, client, acc)

	post := func(method, body string, hdr ...string) *http.Response {
		t.Helper()
		r, err := http.NewRequest("POST", client.BaseURL+method, strings.NewReader(url.Values{"request": []string{body}}.Encode()))
		tcheckf(t, err, "new request")
		r.SetBasicAuth(client.Username, client.Password)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for i := 0; i < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(r)
		tcheckf(t, err, "request")
		resp.Body.Close()
		return resp
	}

	// A form on another website could send messages.
	tcompare(t, post("SuppressionList", "{}").StatusCode, http.StatusOK)
	tcompare(t, post("SuppressionList", "{}", "Sec-Fetch-Site", "same-origin").StatusCode, http.StatusOK)
	tcompare(t, post("SuppressionList", "{}", "Sec-Fetch-Site", "cross-site").StatusCode, http.StatusForbidden)
	tcompare(t, post("SuppressionList", "{}", "Origin", "https://other.example").StatusCode, http.StatusForbidden)

	// HTML in a message was shown as a page of ours, with its scripts.
	resp := post("MessagePartGet", `{"MsgID": 1, "PartPath": []}`)
	tcompare(t, resp.StatusCode, http.StatusOK)
	tcompare(t, resp.Header.Get("Content-Type"), "application/octet-stream")
}

// TestTemporaryFiles checks that files of a request do not stay on disk: those over
// 200 KB did, for each request.
func TestTemporaryFiles(t *testing.T) {
	client, _ := tstart(t)
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("request", `{"To": [{"Address": "mjl@mox.example"}], "Text": "hi"}`)
	fw, err := mw.CreateFormFile("attachedfile", "x.bin")
	tcheckf(t, err, "form file")
	fw.Write(make([]byte, 1024*1024))
	mw.Close()
	r, err := http.NewRequest("POST", client.BaseURL+"Send", &body)
	tcheckf(t, err, "new request")
	r.SetBasicAuth(client.Username, client.Password)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(r)
	tcheckf(t, err, "send")
	defer resp.Body.Close()
	tcompare(t, resp.StatusCode, http.StatusOK)
	io.Copy(io.Discard, resp.Body)

	files, err := filepath.Glob(filepath.Join(tmpDir, "multipart-*"))
	tcheckf(t, err, "glob")
	tcompare(t, len(files), 0)
}
