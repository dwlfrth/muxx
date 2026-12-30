package webmail

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/dkim"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/store"
)

func TestParseUnsubscribe(t *testing.T) {
	const oneClick = "List-Unsubscribe=One-Click"
	check := func(unsub, post []string, exp *Unsubscribe) {
		t.Helper()
		tcompare(t, parseUnsubscribe(textproto.MIMEHeader{"List-Unsubscribe": unsub, "List-Unsubscribe-Post": post}), exp)
	}
	const u, m = "https://a.example/?u=1", "mailto:x@a.example?subject=stop"
	check(nil, nil, nil)
	check([]string{"NO"}, nil, nil)
	check([]string{"<" + m + ">, <" + u + ">"}, []string{oneClick}, &Unsubscribe{URL: u, OneClick: true, Mailto: m})
	check([]string{"<https://a.example/ ?u=1>"}, nil, &Unsubscribe{URL: u})
	check([]string{"<" + m + ">"}, []string{oneClick}, &Unsubscribe{Mailto: m})
	check([]string{"<" + u + ">"}, []string{oneClick, oneClick}, &Unsubscribe{URL: u})
	check([]string{"<" + u + ">", "<https://evil.example>"}, []string{oneClick}, nil)
	check([]string{"<mailto:%zz@a.example>, <" + m + ">"}, nil, &Unsubscribe{Mailto: m})
	check([]string{"<mailto:%zz@a.example>"}, nil, nil)
	check([]string{"<mailto:%ff@a.example>"}, nil, nil) // Not UTF-8: the webmail cannot decode it.
	check([]string{"<http://a.example>, <javascript:alert(1)>"}, []string{oneClick}, nil)
}

func TestUnsubscribeOneClick(t *testing.T) {
	var body, uri string
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, _ := io.ReadAll(r.Body)
		body, uri = r.Method+" "+string(buf), r.RequestURI
		w.Header().Set("Location", "/other")
		w.WriteHeader(status)
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = unsubscribeClient.CheckRedirect

	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)) // Fake key, don't use for real.
	resolver := dns.MockResolver{TXT: map[string][]string{
		"s._domainkey.a.example.": {"v=DKIM1;k=ed25519;p=" + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))},
	}}
	msg := "From: <x@a.example>\r\nSubject: test\r\nList-Unsubscribe: <" + srv.URL + "/u?id=1>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\ntest\r\n"
	sign := func(headers ...string) string {
		sel := dkim.Selector{Hash: "sha256", PrivateKey: key, Headers: headers, Domain: dns.Domain{ASCII: "s"}}
		h, err := dkim.Sign(ctxbg, pkglog.Logger, "x", dns.Domain{ASCII: "a.example"}, []dkim.Selector{sel}, false, strings.NewReader(msg))
		tcheck(t, err, "sign")
		return h + msg
	}
	test := func(client *http.Client, msg, expErr string) {
		t.Helper()
		body, uri = "", ""
		err := unsubscribeOneClick(ctxbg, pkglog, resolver, client, strings.NewReader(msg))
		if expErr == "" {
			tcheck(t, err, "unsubscribe")
		} else if err == nil || !strings.Contains(err.Error(), expErr) {
			t.Fatalf("got err %v, expected %q", err, expErr)
		}
	}

	signed := sign("From", "Subject", "List-Unsubscribe", "List-Unsubscribe-Post")
	test(client, signed, "")
	tcompare(t, []string{body, uri}, []string{"POST List-Unsubscribe=One-Click", "/u?id=1"})

	// Without a signature over both headers, no request is made.
	test(client, msg, "no valid dkim")
	test(client, sign("From", "Subject", "List-Unsubscribe"), "no valid dkim")
	test(client, strings.Replace(signed, "id=1", "id=2", 1), "no valid dkim")
	tcompare(t, uri, "")

	// The real client does not connect to internal addresses.
	test(unsubscribeClient, signed, "internal address")
	tcompare(t, uri, "")

	// Redirects are not followed.
	status = http.StatusTemporaryRedirect
	test(client, signed, "status 307")
	tcompare(t, uri, "/u?id=1")
}

// TestSenderInfo checks what is only done for a sender that can be trusted, and the
// warning about a known name.
func TestSenderInfo(t *testing.T) {
	api, ctx, acc := tstart(t)
	api.FromAddressSettingsSave(ctx, store.FromAddressSettings{FromAddress: "news@shop.example", ViewMode: store.ModeHTMLExt})

	deliver := func(mailbox, from string, m store.Message) ParsedMessage {
		t.Helper()
		msg := "From: " + from + "\r\nTo: <mjl@mox.example>\r\nList-Unsubscribe: <https://a.example>\r\nContent-Type: text/html\r\n\r\ntest\r\n"
		acc.WithWLock(func() {
			f, err := store.CreateMessageTemp(pkglog, "webmail-test")
			tcheck(t, err, "temp message")
			defer store.CloseRemoveTempFile(pkglog, f, "test message")
			_, err = f.Write([]byte(msg))
			tcheck(t, err, "write")
			m.Size = int64(len(msg))
			tcheck(t, acc.DeliverMailbox(pkglog, mailbox, "", &m, f), "deliver")
		})
		return api.ParsedMessage(ctx, m.ID)
	}

	const news = "<news@shop.example>"
	dkimDomains := []string{"shop.example"}
	pm := deliver("Inbox", news, store.Message{MsgFromValidation: store.ValidationDMARC, DKIMDomains: dkimDomains})
	tcompare(t, pm.ViewMode, store.ModeHTMLExt)
	tcompare(t, pm.Unsubscribe, &Unsubscribe{URL: "https://a.example"})
	pm = deliver("Inbox", news, store.Message{MsgFromValidation: store.ValidationNone})
	tcompare(t, pm.ViewMode, store.ModeHTML)
	tcompare(t, pm.Unsubscribe == nil, true)
	pm = deliver("Junk", news, store.Message{MsgFromValidation: store.ValidationDMARC, DKIMDomains: dkimDomains})
	tcompare(t, pm.ViewMode, store.ModeHTML)
	tcompare(t, pm.Unsubscribe == nil, true)

	traw(t, acc, "Sent", "From: <mjl@mox.example>\nTo: Alice Example <alice@remote.example>, <other@remote.example>\n\ntest\n")
	known := func(from string) *MessageAddress {
		return deliver("Inbox", from, store.Message{}).KnownNameAddress
	}
	tcompare(t, known("alice  example <alice@evil.example>"), &MessageAddress{User: "alice", Domain: dns.Domain{ASCII: "remote.example"}})
	tcompare(t, known("Alice Example <Alice@remote.example>") == nil, true)
	tcompare(t, known("Alice Example <other@remote.example>") == nil, true) // Also wrote to.
	tcompare(t, known("Bob <bob@evil.example>") == nil, true)
	tcompare(t, known("<alice@evil.example>") == nil, true)
}
