package webmail

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
)

// Test sending with the address of an alias at an external MX domain.
func TestExternalMXAlias(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/webmail/data")
	defer os.RemoveAll("../testdata/webmail/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webmail/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webmail/domains.conf")
	origDomainsConf, err := os.ReadFile(mox.ConfigDynamicPath)
	tcheck(t, err, "reading domains.conf")
	defer func() {
		err := os.WriteFile(mox.ConfigDynamicPath, origDomainsConf, 0660)
		tcheck(t, err, "restoring domains.conf")
	}()
	mox.MustLoadConfig(true, false)

	// Domain with only aliases: mjl is a member of team, not of others.
	err = admin.ConfigSave(ctxbg, func(c *config.Dynamic) error {
		c.Domains["externalmx.example"] = config.Domain{
			ExternalMX: true,
			Aliases: map[string]config.Alias{
				"team":   {Addresses: []string{"mjl@mox.example"}, AllowMsgFrom: true},
				"others": {Addresses: []string{"other@mox.example"}, AllowMsgFrom: true},
			},
		}
		return nil
	})
	tcheck(t, err, "adding external mx domain")

	err = store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()
	err = queue.Init()
	tcheck(t, err, "queue init")
	defer queue.Shutdown()

	log := mlog.New("webmail", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
		acc.WaitClosed()
	}()

	api := Webmail{maxMessageSize: 1024 * 1024, cookiePath: "/webmail/"}
	reqInfo := requestInfo{log, "mjl@mox.example", acc, "", nil, &http.Request{RemoteAddr: "127.0.0.1:1234"}}
	ctx := context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)

	// A member sends as the alias, also to a colleague at the domain: queued for
	// remote delivery.
	api.MessageSubmit(ctx, SubmitMessage{
		From:     "team@externalmx.example",
		To:       []string{"remote@example.org", "colleague@externalmx.example"},
		Subject:  "test",
		TextBody: "hi",
	})
	msgs, err := queue.List(ctxbg, queue.Filter{}, queue.Sort{})
	tcheck(t, err, "listing queue")
	tcompare(t, len(msgs), 2)
	for _, qm := range msgs {
		tcompare(t, qm.Sender().String(), "team@externalmx.example")
	}
	// With a copy in the Sent mailbox.
	err = acc.DB.Read(ctxbg, func(tx *bstore.Tx) error {
		sent, err := bstore.QueryTx[store.Mailbox](tx).FilterEqual("Sent", true).Get()
		tcheck(t, err, "get sent mailbox")
		n, err := bstore.QueryTx[store.Message](tx).FilterNonzero(store.Message{MailboxID: sent.ID}).Count()
		tcheck(t, err, "count sent messages")
		tcompare(t, n, 1)
		return nil
	})
	tcheck(t, err, "checking sent mailbox")

	// The alias is offered as From address: webmail lists the account's aliases that
	// allow it.
	accConf, _ := mox.Conf.Account("mjl")
	var offered bool
	for _, a := range accConf.Aliases {
		if a.Alias.LocalpartStr == "team" && a.Alias.Domain.ASCII == "externalmx.example" && a.Alias.AllowMsgFrom {
			offered = true
		}
	}
	tcompare(t, offered, true)

	// Not a member.
	tneedError(t, func() {
		api.MessageSubmit(ctx, SubmitMessage{
			From:     "others@externalmx.example",
			To:       []string{"remote@example.org"},
			Subject:  "test",
			TextBody: "hi",
		})
	})
}
