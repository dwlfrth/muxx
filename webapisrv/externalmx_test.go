package webapisrv

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webapi"
)

// Test sending with the address of an alias at an external MX domain.
func TestExternalMXAlias(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/webapisrv/data")
	defer os.RemoveAll("../testdata/webapisrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webapisrv/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webapisrv/domains.conf")
	origDomainsConf, err := os.ReadFile(mox.ConfigDynamicPath)
	tcheckf(t, err, "reading domains.conf")
	defer func() {
		err := os.WriteFile(mox.ConfigDynamicPath, origDomainsConf, 0660)
		tcheckf(t, err, "restoring domains.conf")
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
	tcheckf(t, err, "adding external mx domain")

	err = store.Init(ctxbg)
	tcheckf(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheckf(t, err, "store close")
	}()
	defer store.Switchboard()()
	err = queue.Init()
	tcheckf(t, err, "queue init")
	defer queue.Shutdown()

	log := mlog.New("webapisrv", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheckf(t, err, "open account")
	const pw = "test1234"
	err = acc.SetPassword(log, pw)
	tcheckf(t, err, "set password")
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
		acc.WaitClosed()
	}()

	hs := httptest.NewServer(NewServer(100*1024, "/webapi/", false))
	defer hs.Close()
	client := webapi.Client{BaseURL: hs.URL + "/v0/", Username: "mjl@mox.example", Password: pw}

	// A member sends as the alias, also to a colleague at the domain: queued for
	// remote delivery.
	_, err = client.Send(ctxbg, webapi.SendRequest{Message: webapi.Message{
		From:    []webapi.NameAddress{{Address: "team@externalmx.example"}},
		To:      []webapi.NameAddress{{Address: "remote@example.org"}, {Address: "colleague@externalmx.example"}},
		Subject: "test",
		Text:    "hi",
	}})
	tcheckf(t, err, "send as alias")
	msgs, err := queue.List(ctxbg, queue.Filter{}, queue.Sort{})
	tcheckf(t, err, "listing queue")
	tcompare(t, len(msgs), 2)
	for _, qm := range msgs {
		tcompare(t, qm.Sender().String(), "team@externalmx.example")
	}

	// Not a member.
	_, err = client.Send(ctxbg, webapi.SendRequest{Message: webapi.Message{
		From:    []webapi.NameAddress{{Address: "others@externalmx.example"}},
		To:      []webapi.NameAddress{{Address: "remote@example.org"}},
		Subject: "test",
		Text:    "hi",
	}})
	terrcode(t, err, "badFrom")
}
