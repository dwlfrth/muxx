package smtpserver

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/smtpclient"
	"github.com/dwlfrth/muxx/store"
)

// Check user can submit message with message From address they are member of.
func TestAliasSubmitMsgFrom(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()

	ts.submission = true
	ts.user = "mjl@mox.example"
	ts.pass = password0

	var msg = strings.ReplaceAll(`From: <public@mox.example>
To: <public@mox.example>
Subject: test

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "mjl@mox.example"
		rcptTo := "public@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)
	})

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "public@mox.example" // List address as smtp mail from.
		rcptTo := "public@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)
	})

	msg = strings.ReplaceAll(`From: <private@mox.example>
To: <private@mox.example>
Subject: test

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "mjl@mox.example"
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7DeliveryUnauth1})
	})

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "private@mox.example" // List address as smtp mail from.
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7DeliveryUnauth1})
	})
}

// Non-member cannot submit as alias that allows it for members.
func TestAliasSubmitMsgFromDenied(t *testing.T) {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), dns.MockResolver{})
	defer ts.close()

	// Trying to open account by alias should result in proper error.
	_, _, _, err := store.OpenEmail(pkglog, "public@mox.example", false)
	if err == nil || !errors.Is(err, store.ErrUnknownCredentials) {
		t.Fatalf("opening alias, got err %v, expected store.ErrUnknownCredentials", err)
	}

	acc, err := store.OpenAccount(pkglog, "☺", false)
	tcheck(t, err, "open account")
	err = acc.SetPassword(pkglog, password0)
	tcheck(t, err, "set password")
	err = acc.Close()
	tcheck(t, err, "close account")
	acc.WaitClosed()

	ts.submission = true
	ts.user = "☺@mox.example"
	ts.pass = password0

	var msg = strings.ReplaceAll(`From: <public@mox.example>
To: <public@mox.example>
Subject: test

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "☺@mox.example"
		rcptTo := "public@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), true, true, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7DeliveryUnauth1})
	})

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "public@mox.example" // List address as message from.
		rcptTo := "public@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), true, true, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7DeliveryUnauth1})
	})
}

// Non-member can deliver to public list, not to private list.
func TestAliasDeliverNonMember(t *testing.T) {
	resolver := dns.MockResolver{
		A: map[string][]string{
			"example.org.": {"127.0.0.10"}, // For mx check.
		},
		PTR: map[string][]string{
			"127.0.0.10": {"example.org."}, // To get passed junk filter.
		},
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), resolver)
	defer ts.close()

	var msg = strings.ReplaceAll(`From: <other@example.org>
To: <private@mox.example>

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "other@example.org"
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7ExpnProhibited2})
	})

	msg = strings.ReplaceAll(`From: <private@mox.example>
To: <private@mox.example>

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "private@example.org"
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7ExpnProhibited2})
	})

	msg = strings.ReplaceAll(`From: <other@example.org>
To: <public@mox.example>
Subject: test

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "other@example.org"
		rcptTo := "public@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)

		ts.checkCount("Inbox", 2) // Receiving for both mjl@ and móx@.
	})

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "public@example.org" // List address as message from.
		rcptTo := "public@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)

		ts.checkCount("Inbox", 4) // Receiving for both mjl@ and móx@.
	})
}

// Member can deliver to private list, but still not with alias address as message
// from. Message with alias from address as message from is allowed.
func TestAliasDeliverMember(t *testing.T) {
	resolver := dns.MockResolver{
		A: map[string][]string{
			"mox.example.": {"127.0.0.10"}, // For mx check.
		},
		PTR: map[string][]string{
			"127.0.0.10": {"mox.example."}, // To get passed junk filter.
		},
		TXT: map[string][]string{
			"mox.example.": {"v=spf1 ip4:127.0.0.10 -all"}, // To allow multiple recipients in transaction.
		},
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), resolver)
	defer ts.close()

	var msg = strings.ReplaceAll(`From: <mjl@mox.example>
To: <private@mox.example>

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "mjl@mox.example"
		rcptTo := []string{"private@mox.example", "móx@mox.example"}
		_, err := client.DeliverMultiple(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), true, true, false)
		// assuming there wasn't a per-recipient error
		ts.smtpErr(err, nil)

		ts.checkCount("Inbox", 1) // Receiving once. For explicit móx@ recipient, not for mjl@ due to msgfrom, and another again for móx@ due to rcpt to.
	})

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "mjl@mox.example"
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)

		ts.checkCount("Inbox", 2) // Only receiving 1 new message compared to previous, for móx@mox.example, not mjl@.
	})

	msg = strings.ReplaceAll(`From: <private@mox.example>
To: <private@mox.example>
Subject: test

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "other@mox.example"
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7ExpnProhibited2})
	})

	msg = strings.ReplaceAll(`From: <public@mox.example>
To: <public@mox.example>
Subject: test

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "mjl@mox.example"
		rcptTo := "public@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)
	})

	// A member's From address that is not validated (MAIL FROM at another domain, no
	// DKIM) is not the member: it cannot post to a members-only alias, and does not
	// keep the message from that member.
	resolver.A["example.org."] = []string{"127.0.0.10"} // For mx check.
	msg = strings.ReplaceAll(`From: <mjl@mox.example>
To: <private@mox.example>
Subject: forged

test email
`, "\n", "\r\n")
	ts.run(func(client *smtpclient.Client) {
		err := client.Deliver(ctxbg, "remote@example.org", "private@mox.example", int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7ExpnProhibited2})
	})
	n, err := bstore.QueryDB[store.Message](ctxbg, ts.acc.DB).FilterEqual("Expunged", false).Count()
	tcheck(t, err, "count messages")
	ts.run(func(client *smtpclient.Client) {
		err := client.Deliver(ctxbg, "remote@example.org", "public@mox.example", int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)
	})
	ts.checkCount("Inbox", n+2) // For mjl@ and móx@, all messages so far are in the Inbox.
}

// A member that is also a recipient by itself, in another spelling of its address,
// gets the message once.
func TestAliasDeliverMemberOtherCase(t *testing.T) {
	resolver := dns.MockResolver{
		A:   map[string][]string{"mox.example.": {"127.0.0.10"}},                 // For mx check.
		PTR: map[string][]string{"127.0.0.10": {"mox.example."}},                 // To get passed junk filter.
		TXT: map[string][]string{"mox.example.": {"v=spf1 ip4:127.0.0.10 -all"}}, // To allow multiple recipients in transaction.
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), resolver)
	defer ts.close()

	msg := strings.ReplaceAll(`From: <mjl@mox.example>
To: <private@mox.example>

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		rcptTo := []string{"private@mox.example", "MÓX@mox.example"}
		_, err := client.DeliverMultiple(ctxbg, "mjl@mox.example", rcptTo, int64(len(msg)), strings.NewReader(msg), true, true, false)
		ts.smtpErr(err, nil)

		ts.checkCount("Inbox", 1) // For MÓX@, not again for the member móx@, and not for mjl@, the sender.
	})
}

// Message is rejected if no member accepts it.
func TestAliasDeliverReject(t *testing.T) {
	resolver := dns.MockResolver{
		A: map[string][]string{
			"mox.example.": {"127.0.0.10"}, // For mx check.
		},
		PTR: map[string][]string{
			"127.0.0.10": {"mox.example."}, // To get passed junk filter.
		},
		TXT: map[string][]string{
			"mox.example.": {"v=spf1 ip4:127.0.0.10 -all"}, // To allow multiple recipients in transaction.
		},
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), resolver)
	defer ts.close()

	var msg = strings.ReplaceAll(`From: <mjl@mox.example>
To: <private@mox.example>

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "mjl@mox.example"
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)

		ts.checkCount("Inbox", 1) // Only receiving for móx@mox.example, not mjl@.
	})

	// Mark message as junk.
	ts.xops.MessageFlagsAdd(ctxbg, pkglog, ts.acc, []int64{1}, []string{"$Junk"})

	ts.run(func(client *smtpclient.Client) {
		mailFrom := "mjl@mox.example"
		rcptTo := "private@mox.example"
		err := client.Deliver(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, &smtpclient.Error{Code: smtp.C451LocalErr, Secode: smtp.SeSys3Other0})
	})
}

// A member whose own checks refuse the message does not keep it from a member
// that accepts it.
func TestAliasDeliverOneRefuses(t *testing.T) {
	resolver := dns.MockResolver{
		A:   map[string][]string{"example.org.": {"127.0.0.10"}}, // For mx check.
		PTR: map[string][]string{"127.0.0.10": {"example.org."}}, // To get passed junk filter.
		// A validated sender, so one message marked as junk refuses the next.
		TXT: map[string][]string{"example.org.": {"v=spf1 ip4:127.0.0.10 -all"}},
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), resolver)
	defer ts.close()

	msg := strings.ReplaceAll(`From: <other@example.org>
To: <both@aliasonly.example>
Subject: test

test email
`, "\n", "\r\n")

	acc2, err := store.OpenAccount(pkglog, "disabled", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc2.Close()
		tcheck(t, err, "close account")
		acc2.WaitClosed()
	}()
	count2 := func(expect int) {
		t.Helper()
		n, err := bstore.QueryDB[store.Message](ctxbg, acc2.DB).FilterEqual("Expunged", false).Count()
		tcheck(t, err, "count messages")
		if n != expect {
			t.Fatalf("messages of second member, found %d, expected %d", n, expect)
		}
	}

	deliver := func() {
		t.Helper()
		ts.run(func(client *smtpclient.Client) {
			err := client.Deliver(ctxbg, "other@example.org", "both@aliasonly.example", int64(len(msg)), strings.NewReader(msg), false, false, false)
			ts.smtpErr(err, nil)
		})
	}
	deliver()
	ts.checkCount("Inbox", 1)
	count2(1)

	// The first member marks it as junk, so its account, without a mailbox for
	// rejects, refuses the next one from this sender.
	ts.xops.MessageFlagsAdd(ctxbg, pkglog, ts.acc, []int64{1}, []string{"$Junk"})

	deliver()
	ts.checkCount("Inbox", 1)
	count2(2)

	// With a mailbox for rejects, the first member keeps it there, with its own reason.
	conf := mox.Conf.Dynamic.Accounts[ts.acc.Name]
	conf.RejectsMailbox = "Rejects"
	mox.Conf.Dynamic.Accounts[ts.acc.Name] = conf
	msg = strings.Replace(msg, "test email", "another", 1)
	deliver()
	ts.checkCount("Inbox", 1)
	ts.checkCount("Rejects", 1)
	count2(3)
	reason := func(acc *store.Account) string {
		t.Helper()
		m, err := bstore.QueryDB[store.Message](ctxbg, acc.DB).SortDesc("ID").Limit(1).Get()
		tcheck(t, err, "get newest message")
		s, _, _ := strings.Cut(string(m.MsgPrefix), ";")
		return s
	}
	if r, r2 := reason(ts.acc), reason(acc2); r == r2 || !strings.HasPrefix(r, "X-Muxx-Reason: ") {
		t.Fatalf("refusing member has reason %q, accepting member %q", r, r2)
	}
}

// A domain with only aliases, no account addresses, receives email for its aliases.
func TestAliasOnlyDomain(t *testing.T) {
	resolver := dns.MockResolver{
		A:   map[string][]string{"example.org.": {"127.0.0.10"}}, // For mx check.
		PTR: map[string][]string{"127.0.0.10": {"example.org."}}, // To get passed junk filter.
	}
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/mox.conf"), resolver)
	defer ts.close()

	msg := strings.ReplaceAll(`From: <other@example.org>
To: <all@aliasonly.example>
Subject: test

test email
`, "\n", "\r\n")

	ts.run(func(client *smtpclient.Client) {
		err := client.Deliver(ctxbg, "other@example.org", "all@aliasonly.example", int64(len(msg)), strings.NewReader(msg), false, false, false)
		ts.smtpErr(err, nil)
		ts.checkCount("Inbox", 1)
	})
}
