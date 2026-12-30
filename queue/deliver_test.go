package queue

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mjl-/adns"
	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/dsn"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/smtpclient"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/tlsrpt"
	"github.com/dwlfrth/muxx/webapi"
	"github.com/dwlfrth/muxx/webhook"
)

func tpath(t *testing.T, s string) smtp.Path {
	t.Helper()
	a, err := smtp.ParseAddress(s)
	tcheck(t, err, "parse address")
	return a.Path()
}

// tadd queues the test message for account mjl or another, returning the queued messages.
func tadd(t *testing.T, account string, rcpts ...string) []Msg {
	t.Helper()
	mf := prepareFile(t)
	defer os.Remove(mf.Name())
	defer mf.Close()
	var l []Msg
	now := time.Now()
	for _, r := range rcpts {
		l = append(l, MakeMsg(tpath(t, "mjl@mox.example"), tpath(t, r), false, false, int64(len(testmsg)), "<test@localhost>", nil, nil, now, "test"))
	}
	err := Add(ctxbg, pkglog, account, mf, l...)
	tcheck(t, err, "add messages")
	return l
}

var deliverResolver = dns.MockResolver{
	A:  map[string][]string{"mail.other.example.": {"127.0.0.1"}, "mail2.other.example.": {"127.0.0.2"}},
	MX: map[string][]*net.MX{"other.example.": {{Host: "mail.other.example", Pref: 10}}},
}

// tdial makes deliveries connect to a server that accepts everything, except that
// it answers RCPT TO with the response for the address, if any.
func tdial(t *testing.T, responses map[string]string) {
	smtpclient.DialHook = func(ctx context.Context, dialer smtpclient.Dialer, timeout time.Duration, addr string, laddr net.Addr) (net.Conn, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			br := bufio.NewReader(server)
			reply := func(s string) { fmt.Fprintf(server, "%s\r\n", s) }
			reply("220 mail.other.example")
			nrcpt := 0
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				switch cmd := strings.ToLower(line); {
				case strings.HasPrefix(cmd, "ehlo"):
					reply("250-mail.other.example\r\n250 ENHANCEDSTATUSCODES")
				case strings.HasPrefix(cmd, "rcpt"):
					_, rcpt, _ := strings.Cut(strings.TrimSpace(line), "<")
					rcpt, _, _ = strings.Cut(rcpt, ">")
					if resp := responses[rcpt]; resp != "" {
						reply(resp)
					} else {
						nrcpt++
						reply("250 2.0.0 ok")
					}
				case strings.HasPrefix(cmd, "data") && nrcpt > 0:
					reply("354 continue")
					io.Copy(io.Discard, smtp.NewDataReader(br))
					reply("250 2.0.0 ok")
				case strings.HasPrefix(cmd, "data"):
					reply("503 5.5.1 no recipients")
				default:
					reply("250 2.0.0 ok")
				}
			}
		}()
		return client, nil
	}
	t.Cleanup(func() { smtpclient.DialHook = nil })
}

// tdeliver attempts delivery and returns the domain reported as done.
func tdeliver(t *testing.T, resolver dns.Resolver, m Msg) string {
	t.Helper()
	go deliver(pkglog, resolver, m)
	select {
	case dom := <-deliveryResults:
		return dom
	case <-time.After(10 * time.Second):
		t.Fatalf("no delivery result")
	}
	return ""
}

func tretired(t *testing.T, id int64) MsgRetired {
	t.Helper()
	mr := MsgRetired{ID: id}
	err := DB.Get(ctxbg, &mr)
	tcheck(t, err, "get retired message")
	return mr
}

// dsnText returns the DSNs in the account.
func dsnText(t *testing.T, acc *store.Account) (l []string) {
	t.Helper()
	msgs, err := bstore.QueryDB[store.Message](ctxbg, acc.DB).FilterEqual("Expunged", false).List()
	tcheck(t, err, "list messages")
	for _, m := range msgs {
		r := acc.MessageReader(m)
		buf, err := io.ReadAll(r)
		tcheck(t, err, "read message")
		r.Close()
		l = append(l, string(buf))
	}
	return l
}

// Retired messages are only kept for accounts configured for it, and by default for
// accounts without configuration, so some tests use account "bogus". Its DSNs go to
// the postmaster, mjl.

// A message removed just before its delivery starts still ends the delivery to its
// domain: another domain was reported, and nothing was delivered to it anymore.
func TestDeliverRemoved(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	m := tadd(t, "mjl", "a@other.example")[0]
	_, err := Drop(ctxbg, pkglog, Filter{})
	tcheck(t, err, "drop")
	tcompare(t, tdeliver(t, deliverResolver, m), "other.example")
}

// A message dropped while it was being delivered does not keep the others of the
// same transaction in the queue, to be delivered again.
func TestRetireRemoved(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	l := tadd(t, "bogus", "a@other.example", "b@other.example")
	err := DB.Delete(ctxbg, &Msg{ID: l[0].ID})
	tcheck(t, err, "delete message")
	err = DB.Write(ctxbg, func(tx *bstore.Tx) error {
		return retireMsgs(pkglog, tx, webhook.EventDelivered, 0, "", nil, l...)
	})
	tcheck(t, err, "retire messages")
	tcompare(t, tretired(t, l[1].ID).Success, true)
	n, err := bstore.QueryDB[MsgRetired](ctxbg, DB).Count()
	tcheck(t, err, "count retired")
	tcompare(t, n, 1)
}

// Each recipient refused by the server fails with its own response, whether or not
// others are accepted.
func TestDeliverRefusedRecipients(t *testing.T) {
	acc, cleanup := setup(t)
	defer cleanup()

	tdial(t, map[string]string{
		"a@other.example":     "550 5.1.1 unknown a",
		"b@other.example":     "550 5.1.1 unknown b",
		"later@other.example": "451 4.7.1 later",
	})

	l := tadd(t, "bogus", "a@other.example", "ok@other.example", "later@other.example")
	tcompare(t, tdeliver(t, deliverResolver, l[0]), "other.example")
	mr := tretired(t, l[0].ID)
	tcompare(t, mr.Success, false)
	tcompare(t, []any{mr.LastResult().Code, mr.LastResult().Secode}, []any{550, "1.1"})
	tcompare(t, tretired(t, l[1].ID).Success, true)
	m := Msg{ID: l[2].ID}
	err := DB.Get(ctxbg, &m)
	tcheck(t, err, "get message to be retried")
	tcompare(t, m.LastResult().Code, 451)
	dsns := dsnText(t, acc)
	tcompare(t, len(dsns), 1)
	if !strings.Contains(dsns[0], "550 5.1.1 unknown a") || !strings.Contains(dsns[0], "Remote-MTA: dns;mail.other.example ([127.0.0.1])") {
		t.Fatalf("dsn without response or address of server:\n%s", dsns[0])
	}

	// None accepted.
	_, err = Drop(ctxbg, pkglog, Filter{})
	tcheck(t, err, "drop")
	l = tadd(t, "bogus", "b@other.example", "later@other.example")
	tcompare(t, tdeliver(t, deliverResolver, l[0]), "other.example")
	tcompare(t, tretired(t, l[0].ID).LastResult().Code, 550)
	m = Msg{ID: l[1].ID}
	err = DB.Get(ctxbg, &m)
	tcheck(t, err, "get message to be retried")
	tcompare(t, m.LastResult().Code, 451)
	tcompare(t, len(dsnText(t, acc)), 2)

	// None accepted, but all can be tried again: also at the next host.
	resolver := deliverResolver
	resolver.MX = map[string][]*net.MX{"other.example.": {{Host: "mail.other.example", Pref: 10}, {Host: "mail2.other.example", Pref: 20}}}
	_, err = Drop(ctxbg, pkglog, Filter{})
	tcheck(t, err, "drop")
	tdial(t, map[string]string{"c@other.example": "451 4.7.1 later", "d@other.example": "451 4.7.1 later"})
	l = tadd(t, "bogus", "c@other.example", "d@other.example")
	tdeliver(t, resolver, l[0])
	m = Msg{ID: l[0].ID}
	err = DB.Get(ctxbg, &m)
	tcheck(t, err, "get message to be retried")
	tcompare(t, m.LastResult().Code, 451)
	tcompare(t, len(m.DialedIPs), 2)
}

// The TLS support of the recipient domain is a hint for the webmail: not being able
// to store it, e.g. because the account is gone, does not fail the delivery.
func TestDeliverAccountGone(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	tdial(t, nil)
	m := tadd(t, "bogus", "a@other.example")[0]
	tdeliver(t, deliverResolver, m)
	tcompare(t, tretired(t, m.ID).Success, true)
}

// An account that is locked, e.g. by an import, does not keep others from sending:
// its DSN waits for it, without the queue database or a delivery slot.
func TestDeliverAccountBusy(t *testing.T) {
	acc, cleanup := setup(t)
	defer cleanup()

	defer func(d time.Duration) { accountWaitMax = d }(accountWaitMax)
	accountWaitMax = 100 * time.Millisecond

	tdial(t, map[string]string{"a@other.example": "550 5.1.1 unknown"})
	l := tadd(t, "mjl", "a@other.example", "a@second.example")
	acc.WithWLock(func() {
		start := time.Now()
		tdeliver(t, deliverResolver, l[0])
		if n, err := Fail(ctxbg, pkglog, Filter{}); err != nil || n != 1 {
			t.Fatalf("fail: got %d, %v, expected 1 message", n, err)
		}
		tadd(t, "bogus", "b@other.example")
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("queue waited %v for busy account", d)
		}
	})
	// The DSNs are delivered once the account is available.
	for range 100 {
		if len(dsnText(t, acc)) == 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("got %d dsns, expected 2", len(dsnText(t, acc)))
}

// A delivery waits once for a busy account, not again for each refused recipient,
// each of which gets a DSN.
func TestDeliverAccountBusyRecipients(t *testing.T) {
	acc, cleanup := setup(t)
	defer cleanup()

	defer func(d time.Duration) { accountWaitMax = d }(accountWaitMax)
	accountWaitMax = 300 * time.Millisecond

	const n = 20
	responses := map[string]string{}
	var rcpts []string
	for i := range n {
		rcpt := fmt.Sprintf("a%d@other.example", i)
		rcpts = append(rcpts, rcpt)
		responses[rcpt] = "550 5.1.1 unknown"
	}
	tdial(t, responses)
	l := tadd(t, "mjl", rcpts...)
	acc.WithWLock(func() {
		start := time.Now()
		tdeliver(t, deliverResolver, l[0])
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("delivery waited %v for busy account", d)
		}
	})
	for range 500 {
		accountsBusy.Lock()
		busy := len(accountsBusy.work)
		accountsBusy.Unlock()
		if busy == 0 && len(dsnText(t, acc)) == n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("got %d dsns, expected %d, or account still marked busy", len(dsnText(t, acc)), n)
}

// A recipient on the suppression list is refused, also when it is not the first of
// the recipients of a message at a domain.
func TestDeliverSuppressedRecipient(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	tdial(t, nil)
	err := SuppressionAdd(ctxbg, tpath(t, "b@other.example"), &webapi.Suppression{Account: "bogus"})
	tcheck(t, err, "add suppression")
	l := tadd(t, "bogus", "a@other.example", "b@other.example", "c@other.example")
	tdeliver(t, deliverResolver, l[0])
	tcompare(t, tretired(t, l[0].ID).Success, true)
	tcompare(t, tretired(t, l[2].ID).Success, true)
	m := Msg{ID: l[1].ID}
	err = DB.Get(ctxbg, &m)
	tcheck(t, err, "get message of suppressed recipient")
	tcompare(t, m.Attempts, 0)

	tdeliver(t, deliverResolver, l[1])
	mr := tretired(t, l[1].ID)
	tcompare(t, mr.Success, false)
	if !strings.Contains(mr.LastResult().Error, errSuppressed.Error()) {
		t.Fatalf("got result %q, expected suppressed", mr.LastResult().Error)
	}
}

// Dropping messages of several accounts uses the webhook of each account: that of the
// first message got the events of all.
func TestDropAccounts(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	tadd(t, "hook", "a@other.example")
	tadd(t, "mjl", "b@other.example") // Without webhook.
	n, err := Drop(ctxbg, pkglog, Filter{})
	tcheck(t, err, "drop")
	tcompare(t, n, 2)
	hooks, err := bstore.QueryDB[Hook](ctxbg, DB).List()
	tcheck(t, err, "list hooks")
	tcompare(t, len(hooks), 1)
	tcompare(t, hooks[0].Account, "hook")
}

// tlsaResolver fails TLSA lookups with a DNSSEC error.
type tlsaResolver struct{ dns.MockResolver }

func (r tlsaResolver) LookupTLSA(ctx context.Context, port int, protocol, host string) ([]adns.TLSA, adns.Result, error) {
	return nil, adns.Result{}, fmt.Errorf("bogus %s: %w", host, adns.ExtendedError{InfoCode: adns.ErrDNSSECBogus})
}

// A DNSSEC failure for TLSA records counts as a failure for the host in TLS
// reports.
func TestDeliverTLSAFailure(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	resolver := deliverResolver
	resolver.AllAuthentic = true
	m := tadd(t, "mjl", "a@other.example")[0]
	m.Attempts = 1
	m.LastAttempt = &m.Queued
	_, hostResults := deliverDirect(pkglog, tlsaResolver{resolver}, &net.Dialer{}, dns.Domain{ASCII: "mox.example"}, "", nil, []*Msg{&m}, time.Minute)
	tcompare(t, len(hostResults), 1)
	tcompare(t, hostResults[0].FailureDetails[0].ResultType, tlsrpt.ResultDNSSECInvalid)
	tcompare(t, hostResults[0].Summary.TotalFailureSessionCount, int64(1))
}

type closeConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// A relay connection is closed when the SMTP session cannot be set up.
func TestSubmitClose(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	var conn *closeConn
	smtpclient.DialHook = func(ctx context.Context, dialer smtpclient.Dialer, timeout time.Duration, addr string, laddr net.Addr) (net.Conn, error) {
		server, client := net.Pipe()
		go func() {
			fmt.Fprintf(server, "554 5.7.1 go away\r\n")
			io.Copy(io.Discard, server)
		}()
		conn = &closeConn{Conn: client}
		return conn, nil
	}
	defer func() { smtpclient.DialHook = nil }()

	m := tadd(t, "mjl", "a@other.example")[0]
	m.Attempts = 1
	m.LastAttempt = &m.Queued
	host := dns.Domain{ASCII: "mail.other.example"}
	deliverSubmit(pkglog, deliverResolver, &net.Dialer{}, []*Msg{&m}, time.Minute, "relay", &config.TransportSMTP{Host: host.ASCII, DNSHost: host, NoSTARTTLS: true}, false, 25)
	tcompare(t, conn.closed.Load(), true)
}

// A relay that takes fewer recipients per transaction than the message has gets
// the others in the next transaction, as with direct delivery: they waited for
// the next attempt.
func TestSubmitRcptLimit(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	var refuseAll bool
	var mails atomic.Int32 // Transactions.

	smtpclient.DialHook = func(ctx context.Context, dialer smtpclient.Dialer, timeout time.Duration, addr string, laddr net.Addr) (net.Conn, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			br := bufio.NewReader(server)
			reply := func(s string) { fmt.Fprintf(server, "%s\r\n", s) }
			reply("220 mail.other.example")
			nrcpt := 0
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				switch cmd := strings.ToLower(line); {
				case strings.HasPrefix(cmd, "ehlo"):
					reply("250-mail.other.example\r\n250 ENHANCEDSTATUSCODES")
				case strings.HasPrefix(cmd, "mail"):
					nrcpt = 0
					mails.Add(1)
					reply("250 2.0.0 ok")
				case strings.HasPrefix(cmd, "rcpt") && (nrcpt > 0 || refuseAll):
					reply("452 4.5.3 too many recipients")
				case strings.HasPrefix(cmd, "rcpt"):
					nrcpt++
					reply("250 2.0.0 ok")
				case strings.HasPrefix(cmd, "data"):
					reply("354 continue")
					io.Copy(io.Discard, smtp.NewDataReader(br))
					reply("250 2.0.0 ok")
				default:
					reply("250 2.0.0 ok")
				}
			}
		}()
		return client, nil
	}
	defer func() { smtpclient.DialHook = nil }()

	l := tadd(t, "bogus", "a@other.example", "b@other.example", "c@other.example")
	var msgs []*Msg
	for i := range l {
		l[i].Attempts = 1
		l[i].LastAttempt = &l[i].Queued
		msgs = append(msgs, &l[i])
	}
	host := dns.Domain{ASCII: "mail.other.example"}
	deliverSubmit(pkglog, deliverResolver, &net.Dialer{}, msgs, time.Minute, "relay", &config.TransportSMTP{Host: host.ASCII, DNSHost: host, NoSTARTTLS: true}, false, 25)
	for _, m := range l {
		tcompare(t, tretired(t, m.ID).Success, true)
	}
	tcompare(t, mails.Load(), int32(3))

	// A relay that refuses every recipient gets one transaction, not one for each.
	refuseAll = true
	mails.Store(0)
	l = tadd(t, "bogus", "a@other.example", "b@other.example", "c@other.example")
	msgs = nil
	for i := range l {
		msgs = append(msgs, &l[i])
	}
	deliverSubmit(pkglog, deliverResolver, &net.Dialer{}, msgs, time.Minute, "relay", &config.TransportSMTP{Host: host.ASCII, DNSHost: host, NoSTARTTLS: true}, false, 25)
	tcompare(t, mails.Load(), int32(1))
}

// At most maxConcurrentDeliveries at a time, including those already busy.
func TestLaunchLimit(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	smtpclient.DialHook = func(ctx context.Context, dialer smtpclient.Dialer, timeout time.Duration, addr string, laddr net.Addr) (net.Conn, error) {
		return nil, errors.New("failure from test")
	}
	defer func() { smtpclient.DialHook = nil }()

	busy := map[string]struct{}{}
	for i := range maxConcurrentDeliveries {
		tadd(t, "mjl", fmt.Sprintf("a@d%d.example", i))
		if i < maxConcurrentDeliveries-2 {
			busy[fmt.Sprintf("busy%d.example", i)] = struct{}{}
		}
	}
	n := launchWork(pkglog, dns.MockResolver{}, busy)
	for range n {
		<-deliveryResults
	}
	tcompare(t, n, 2)
	tcompare(t, len(busy), maxConcurrentDeliveries)

	busy = map[string]struct{}{}
	now := time.Now()
	for i := range maxConcurrentHookDeliveries {
		h := Hook{Account: "mjl", URL: fmt.Sprintf("http://127.0.0.1:1/%d", i), Payload: "{}", NextAttempt: now}
		err := DB.Insert(ctxbg, &h)
		tcheck(t, err, "insert webhook")
		if i < maxConcurrentHookDeliveries-2 {
			busy[fmt.Sprintf("http://busy%d.example/", i)] = struct{}{}
		}
	}
	n = hookLaunchWork(pkglog, busy)
	for range n {
		<-hookDeliveryResults
	}
	tcompare(t, n, 2)
}

// All conditions of a filter and of a hold rule must match.
func TestFilterAll(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	_, err := HoldRuleAdd(ctxbg, pkglog, HoldRule{Account: "xx", RecipientDomain: dns.Domain{ASCII: "other.example"}})
	tcheck(t, err, "add hold rule")

	l := tadd(t, "xx", "a@other.example", "a@third.example")
	l = append(l, tadd(t, "yy", "b@other.example")...)
	tcompare(t, []bool{l[0].Hold, l[1].Hold, l[2].Hold}, []bool{true, false, false})

	msgs, err := List(ctxbg, Filter{From: "mjl@", To: "third.example"}, Sort{})
	tcheck(t, err, "list")
	tcompare(t, len(msgs), 1)
	tcompare(t, msgs[0].ID, l[1].ID)

	n, err := Drop(ctxbg, pkglog, Filter{From: "nobody@", To: "third.example"})
	tcheck(t, err, "drop")
	tcompare(t, n, 0)

	_, err = Drop(ctxbg, pkglog, Filter{})
	tcheck(t, err, "drop")
	retired, err := RetiredList(ctxbg, RetiredFilter{From: "mjl@", To: "third.example"}, RetiredSort{})
	tcheck(t, err, "list retired")
	tcompare(t, len(retired), 1)
	sender, err := retired[0].Sender()
	tcheck(t, err, "sender")
	tcompare(t, sender, tpath(t, "mjl@mox.example"))
}

// The DSN for an outgoing report that failed is filed as read, in a mailbox of its
// own: a TLS report's was unread in the Inbox.
func TestDSNReport(t *testing.T) {
	acc, cleanup := setup(t)
	defer cleanup()

	for i, name := range []string{"postmaster/dmarc", "postmaster/tlsrpt"} {
		m := tadd(t, "mjl", "a@other.example")[0]
		m.IsDMARCReport = name == "postmaster/dmarc"
		m.IsTLSReport = !m.IsDMARCReport
		m.Attempts, m.MaxAttempts = 5, 5
		m.LastAttempt = &m.Queued
		failMsgs(pkglog, []*Msg{&m}, nil, 0, dsn.NameIP{}, smtpclient.Error{Code: 451, Secode: "3.0", Err: errors.New("later")})

		var msgs []store.Message
		for range 300 {
			var err error
			msgs, err = bstore.QueryDB[store.Message](ctxbg, acc.DB).FilterEqual("Expunged", false).List()
			tcheck(t, err, "list messages")
			if len(msgs) > i {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		tcompare(t, len(msgs), i+1)
		mb := store.Mailbox{ID: msgs[i].MailboxID}
		err := acc.DB.Get(ctxbg, &mb)
		tcheck(t, err, "get mailbox")
		tcompare(t, []any{mb.Name, msgs[i].Seen}, []any{name, true})
	}
}

// Only failures of messages of the account itself count for its suppression list.
func TestSuppressionOtherAccount(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	fail := func(account string) bool {
		t.Helper()
		m := tadd(t, account, "a@other.example")[0]
		m.Attempts = 9 // The last.
		m.LastAttempt = &m.Queued
		failMsgs(pkglog, []*Msg{&m}, nil, 0, dsn.NameIP{}, smtpclient.Error{Code: 451, Secode: "3.0", Line: "451 4.3.0 later", Err: errors.New("later")})
		sup, err := SuppressionLookup(ctxbg, account, tpath(t, "a@other.example"))
		tcheck(t, err, "lookup suppression")
		return sup != nil
	}
	tcompare(t, fail("bogus"), false)
	tcompare(t, fail("bogus"), false)
	tcompare(t, fail("bogus2"), false)
	tcompare(t, fail("bogus"), true) // Third failure in a row.

	err := SuppressionRemove(ctxbg, "bogus", tpath(t, "a@other.example"))
	tcheck(t, err, "remove suppression")
	err = SuppressionAdd(ctxbg, tpath(t, "a@other.example"), &webapi.Suppression{Account: "bogus2"})
	tcheck(t, err, "add suppression")
	m := tadd(t, "bogus2", "a@other.example")[0]
	tdeliver(t, deliverResolver, m)
	tcompare(t, strings.Contains(tretired(t, m.ID).LastResult().Error, "suppression list"), true)
}

// Webhook URLs can hold a password or token, they are not logged.
func TestHookURLNotLogged(t *testing.T) {
	h := Hook{URL: "https://user:geheim@hook.example/geheim?token=geheim"}
	if s := fmt.Sprint(h.attrs()); strings.Contains(s, "geheim") || !strings.Contains(s, "hook.example") {
		t.Fatalf("log attributes with secrets of url or without host: %s", s)
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	_, _, err := HookPost(ctxbg, pkglog, 1, 1, srv.URL+"/geheim", "", "{}")
	if err == nil || strings.Contains(err.Error(), "geheim") {
		t.Fatalf("got error %v, expected one without url", err)
	}
}

// A result for a webhook that is gone is only stored if retired webhooks are kept.
func TestUpdateRetiredHookGone(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	err := DB.Write(ctxbg, func(tx *bstore.Tx) error {
		return updateRetiredHook(tx, Hook{ID: 1}, &HookResult{})
	})
	tcheck(t, err, "update retired hook that was not kept")
}

func TestParseSMTPCodes(t *testing.T) {
	check := func(s string, expCode int, expSecode string) {
		t.Helper()
		code, secode := parseSMTPCodes(s)
		tcompare(t, []any{code, secode}, []any{expCode, expSecode})
	}
	check("550 5.1.1 unknown", 550, "1.1")
	check("451 later", 451, "")
	check("999 5.1.1 bad", 0, "")
	check("550", 0, "")
	check("abc def", 0, "")
}

// A bounce for a message with REQUIRETLS is delivered also when the destination
// cannot do it. ../rfc/8689:384
func TestDeliverBounceRequireTLS(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()
	tdial(t, nil)

	yes := true
	for _, sender := range []smtp.Path{{}, {Localpart: "mjl", IPDomain: dns.IPDomain{Domain: dns.Domain{ASCII: "mox.example"}}}} {
		mf := prepareFile(t)
		rcpt := smtp.Path{Localpart: "a", IPDomain: dns.IPDomain{Domain: dns.Domain{ASCII: "other.example"}}}
		l := []Msg{MakeMsg(sender, rcpt, false, false, int64(len(testmsg)), "<test@localhost>", nil, &yes, time.Now(), "test")}
		err := Add(ctxbg, pkglog, "bogus", mf, l...)
		tcheck(t, err, "add message to queue")
		tdeliver(t, deliverResolver, l[0])
		tcompare(t, tretired(t, l[0].ID).Success, sender.IsZero())
		store.CloseRemoveTempFile(pkglog, mf, "test message")
	}
}

// An MX host that refuses all connections doesn't keep us from trying the next.
// ../rfc/7504:179
func TestDeliverHostNoMail(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()
	tdial(t, nil)
	dial := smtpclient.DialHook
	smtpclient.DialHook = func(ctx context.Context, dialer smtpclient.Dialer, timeout time.Duration, addr string, laddr net.Addr) (net.Conn, error) {
		if addr != "127.0.0.1:25" {
			return dial(ctx, dialer, timeout, addr, laddr)
		}
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			fmt.Fprintf(server, "521 mail.other.example does not accept mail\r\n")
		}()
		return client, nil
	}

	resolver := deliverResolver
	m := tadd(t, "bogus", "a@other.example")[0]
	tdeliver(t, resolver, m)
	tcompare(t, tretired(t, m.ID).Success, false)

	resolver.MX = map[string][]*net.MX{"other.example.": {{Host: "mail.other.example.", Pref: 10}, {Host: "mail2.other.example.", Pref: 20}}}
	m = tadd(t, "bogus", "b@other.example")[0]
	tdeliver(t, resolver, m)
	tcompare(t, tretired(t, m.ID).Success, true)
}

// A null MX has its own status code. ../rfc/7505:237
func TestDeliverNullMX(t *testing.T) {
	acc, cleanup := setup(t)
	defer cleanup()

	resolver := deliverResolver
	resolver.MX = map[string][]*net.MX{"other.example.": {{Host: ".", Pref: 0}}}
	m := tadd(t, "mjl", "a@other.example")[0]
	tdeliver(t, resolver, m)
	l := dsnText(t, acc)
	if len(l) != 1 || !strings.Contains(l[0], "\r\nStatus: 5.1.10 ") {
		t.Fatalf("got dsns %q", l)
	}
}
