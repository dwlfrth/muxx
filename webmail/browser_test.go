package webmail

import (
	_ "embed"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/browsertest"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/webauth"
)

//go:embed browser_test.js
var browserTestJS string

// TestBrowser tests webmail.ts, in a browser: see browser_test.js.
func TestBrowser(t *testing.T) {
	t.Setenv("TZ", "America/Toronto") // For the browser. West of UTC, a missing date is in another year.
	api, ctx, acc := tstart(t)
	err := acc.SetPassword(pkglog, "test1234")
	tcheck(t, err, "set password")
	webauth.BadAuthDelay = 0

	api.MailboxCreate(ctx, "100%")

	const other = "From: <a@other.example>\nTo: <mjl@mox.example>\n"
	traw(t, acc, "100%", other+"Subject: in percent mailbox\n\nhi\n")
	api.MailboxCreate(ctx, "Sales,2024")

	// Markup in every place a sender controls.
	const xss = "<img src=x onerror=parent.xss=1>"
	traw(t, acc, "Inbox", "From: \""+xss+"\" <a@other.example>\nTo: <mjl@mox.example>\nSubject: markup "+xss+`
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=x

--x

`+xss+` http://link.example/?a=1&b=2. javascript:parent.xss=1
> quoted
--x
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="`+xss+`"

x
--x--
`)

	var parts strings.Builder
	for i := range 5 {
		fmt.Fprintf(&parts, "--x\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=file%d.bin\n\nx\n", i+1)
	}
	traw(t, acc, "Inbox", other+"Subject: five attachments\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n--x\n\nhi\n"+parts.String()+"--x--\n")

	traw(t, acc, "Inbox", "From: \"A \\\"B\\\" C\" <a@other.example>\nTo: <mjl@mox.example>, <b@other.example>\nCc: <c@other.example>\nSubject: to several\n\nhi\n")

	// Finding links took time quadratic in the size: 45 s for this text.
	line := strings.Repeat("http://%", 100)
	traw(t, acc, "Inbox", other+"Subject: many links\nContent-Transfer-Encoding: quoted-printable\n\n"+strings.Repeat(strings.ReplaceAll(line, "%", "%=\n"), 900)+"end\n")

	traw(t, acc, "Sent", "From: <mjl@mox.example>\nTo: Known Name <known@other.example>\nSubject: to known\n\nhi\n")
	traw(t, acc, "Inbox", "From: Known Name <new@evil.example>\nTo: <b@other.example>\nCc: <c@other.example>\nDate: Fri, 02 Jan 2015 10:00:00 +0000\nSubject: hidden copy\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=x\n\n--x\n\nin text\n--x\nContent-Type: text/html\n\nin html\n--x--\n")

	// Delivered to an address in To, in another case, and to an alias at another domain.
	for _, a := range [][3]string{{"other case", "MJL", "mox.example"}, {"by alias", "team", "alias.example"}} {
		m := traw(t, acc, "Inbox", "From: <a@other.example>\nTo: <"+a[1]+"@"+a[2]+">\nCc: <c@other.example>\nSubject: "+a[0]+"\n\nhi\n")
		m.RcptToLocalpart = smtp.Localpart(strings.ToLower(a[1]))
		m.RcptToDomain = a[2]
		err := acc.DB.Update(ctxbg, &m)
		tcheck(t, err, "update message")
	}

	unsubscribe := func(subject, urls, post string) {
		m := traw(t, acc, "Inbox", other+"Subject: "+subject+"\nList-Unsubscribe: "+urls+"\n"+post+"\nhi\n")
		m.DKIMDomains = []string{"other.example"}
		err := acc.DB.Update(ctxbg, &m)
		tcheck(t, err, "update message")
	}
	unsubscribe("newsletter by mail", "<mailto:stop@other.example?subject=stop>", "")
	unsubscribe("newsletter with bad url", "<https://list.example:99999/u>, <mailto:stop@other.example?subject=badurl>", "List-Unsubscribe-Post: List-Unsubscribe=One-Click\n")
	unsubscribe("newsletter by request", "<https://list.example/u>", "List-Unsubscribe-Post: List-Unsubscribe=One-Click\n")

	reply := func(id, refs string) func() {
		return func() {
			traw(t, acc, "Inbox", other+"Subject: Re: thread\nMessage-Id: <"+id+"@other.example>\nReferences: "+refs+"\n\n"+id+"\n")
		}
	}
	traw(t, acc, "Inbox", other+"Subject: thread\nMessage-Id: <t1@other.example>\n\nt1\n")
	reply("t2", "<t1@other.example>")()

	handler := http.HandlerFunc(Handler(1024*1024, "/webmail/", false, ""))
	browsertest.Run(t, "/webmail/", handler, browserTestJS, map[string]func(){
		"reply3": reply("t3", "<t1@other.example> <t2@other.example>"),
		"reply4": reply("t4", "<t1@other.example>"),
	})
}
