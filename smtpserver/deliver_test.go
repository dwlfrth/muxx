package smtpserver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/smtpclient"
	"github.com/dwlfrth/muxx/store"
)

// A message that a ruleset's AcceptRejectsToMailbox accepts into the Rejects
// mailbox itself stays there: the sender got a 250 for it.
func TestAcceptRejectsToRejectsMailbox(t *testing.T) {
	resolver := &dns.MockResolver{
		A: map[string][]string{"example.org.": {"127.0.0.1"}},
		TXT: map[string][]string{
			"example.org.":        {"v=spf1 ip4:127.0.0.10 -all"},
			"_dmarc.example.org.": {"v=DMARC1;p=reject; rua=mailto:dmarcrpt@example.org"},
		},
	}
	ts := newTestServer(t, "../testdata/smtp/junk/mox.conf", resolver)
	defer ts.close()
	conf := mox.Conf.Dynamic.Accounts["mjl"]
	conf.Destinations["mjl2@mox.example"].Rulesets[0].AcceptRejectsToMailbox = conf.RejectsMailbox

	// Junk history, as in TestSpam.
	m := store.Message{
		RemoteIP: "127.0.0.10", RemoteIPMasked1: "127.0.0.10", RemoteIPMasked2: "127.0.0.0", RemoteIPMasked3: "127.0.0.0",
		MailFrom: "remote@example.org", MailFromLocalpart: smtp.Localpart("remote"), MailFromDomain: "example.org",
		RcptToLocalpart: smtp.Localpart("mjl"), RcptToDomain: "mox.example",
		MsgFromLocalpart: smtp.Localpart("remote"), MsgFromDomain: "example.org", MsgFromOrgDomain: "example.org",
		MsgFromValidated: true, MsgFromValidation: store.ValidationStrict,
		Flags: store.Flags{Seen: true, Junk: true},
		Size:  int64(len(deliverMessage)),
	}
	for range 3 {
		nm := m
		tinsertmsg(t, ts.acc, "Inbox", &nm, deliverMessage)
		nm = m
		tinsertmsg(t, ts.acc, "mjl2", &nm, deliverMessage)
	}

	ts.run(func(client *smtpclient.Client) {
		err := client.Deliver(ctxbg, "remote@example.org", "mjl2@mox.example", int64(len(deliverMessage2)), strings.NewReader(deliverMessage2), false, false, false)
		tcheck(t, err, "deliver")
	})
	ts.checkCount("Rejects", 1)
	ts.checkCount("mjl2", 3)
}

// A From address that does not validate, of a sender with validated history, is
// not a known sender: it gets the checks of a new sender, here the refusal for an
// SPF softfail.
func TestForgedKnownSenderSPF(t *testing.T) {
	deliver := func(spf []string, history bool) (err error) {
		resolver := &dns.MockResolver{
			A:   map[string][]string{"example.org.": {"127.0.0.10"}},
			PTR: map[string][]string{"127.0.0.10": {"example.org."}},
			TXT: map[string][]string{"example.org.": spf},
		}
		ts := newTestServer(t, "../testdata/smtp/mox.conf", resolver)
		defer ts.close()
		if history {
			// A validated message of the real sender, marked not junk, from another IP.
			const earlier = "From: <remote@example.org>\r\nTo: <mjl@mox.example>\r\nSubject: zzyzx\r\nMessage-Id: <earlier@example.org>\r\n\r\nqqfoo qqbar\r\n"
			hm := store.Message{
				RemoteIP: "10.9.9.9", RemoteIPMasked1: "10.9.9.9", RemoteIPMasked2: "10.9.9.0", RemoteIPMasked3: "10.9.0.0",
				MsgFromLocalpart: smtp.Localpart("remote"), MsgFromDomain: "example.org", MsgFromOrgDomain: "example.org",
				MsgFromValidated: true, MsgFromValidation: store.ValidationStrict,
				Flags: store.Flags{Seen: true, Notjunk: true},
				Size:  int64(len(earlier)),
			}
			tinsertmsg(t, ts.acc, "Inbox", &hm, earlier)
		}
		ts.run(func(client *smtpclient.Client) {
			err = client.Deliver(ctxbg, "remote@example.org", "mjl@mox.example", int64(len(deliverMessage)), strings.NewReader(deliverMessage), false, false, false)
		})
		return err
	}

	// Without SPF record the message is accepted: nothing else refuses it below.
	tcheck(t, deliver(nil, true), "deliver without spf record")

	softfail := []string{"v=spf1 ip4:10.0.0.1 ~all"}
	if err := deliver(softfail, false); err == nil {
		t.Fatalf("new sender with spf softfail was accepted")
	}
	if err := deliver(softfail, true); err == nil {
		t.Fatalf("forged known sender with spf softfail was accepted")
	}
}

// The delay for a first-time sender is once for a message, not for each of its
// recipients: senders give up waiting after 10 minutes.
func TestFirstTimeSenderDelayOnce(t *testing.T) {
	resolver := &dns.MockResolver{
		A:   map[string][]string{"example.org.": {"127.0.0.10"}},
		PTR: map[string][]string{"127.0.0.10": {"example.org."}},
		// More than one recipient is only allowed with an SPF pass.
		TXT: map[string][]string{"example.org.": {"v=spf1 ip4:127.0.0.10 -all"}},
	}
	ts := newTestServer(t, "../testdata/smtp/mox.conf", resolver)
	defer ts.close()
	ts.firstDelay = 10 * time.Millisecond

	// The delays are counted in the log: timing them would need a long delay.
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	tcheck(t, err, "create log file")
	defer f.Close()
	stderr := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = stderr }()

	// Recipients at two accounts.
	rcpts := []string{"mjl@mox.example", "disabled@mox.example"}
	ts.run(func(client *smtpclient.Client) {
		resps, err := client.DeliverMultiple(ctxbg, "remote@example.org", rcpts, int64(len(deliverMessage)), strings.NewReader(deliverMessage), false, false, false)
		tcheck(t, err, "deliver")
		for i, r := range resps {
			if r.Code != smtp.C250Completed {
				t.Fatalf("recipient %s: %#v", rcpts[i], r)
			}
		}
	})
	buf, err := os.ReadFile(f.Name())
	tcheck(t, err, "read log")
	if n := strings.Count(string(buf), "delaying before delivering from sender without reputation"); n != 1 {
		t.Fatalf("%d delays for a message to %d first-time recipients, expected 1", n, len(rcpts))
	}
}
