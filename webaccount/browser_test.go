package webaccount

import (
	_ "embed"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/browsertest"
	"github.com/dwlfrth/muxx/mox-"
)

//go:embed browser_test.js
var browserTestJS string

// TestBrowser tests account.ts, in a browser: see browser_test.js.
func TestBrowser(t *testing.T) {
	api, ctx, acc := tstart(t)
	err := acc.SetPassword(pkglog, "test1234")
	tcheck(t, err, "set password")
	go ImportManage()
	defer func() {
		importers.Stop <- struct{}{}
	}()

	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, _ := io.ReadAll(r.Body)
		w.Write(append([]byte("received "), buf...))
	}))
	defer hook.Close()
	mox.Conf.Static.WebhookInternalHosts = []string{"127.0.0.1"}
	api.OutgoingWebhookSave(ctx, hook.URL, "", nil)

	// Characters with a meaning in the hash of the URL.
	err = admin.AddressAdd(ctx, "a/100%@mox.example", acc.Name)
	tcheck(t, err, "add address")

	importZip := base64.StdEncoding.EncodeToString(tzip(t, map[string]string{"imported.mbox": "From x\nSubject: test\n\nhi\n", "unknown": ""}))

	handler := http.HandlerFunc(Handler("/account/", false))
	browsertest.Run(t, "/account/", handler, "const importZip = '"+importZip+"'\n"+browserTestJS, nil)
}
