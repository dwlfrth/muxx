package queue

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/smtpclient"
)

// A delivery attempt cut by a stop of the server is not an attempt: also the last
// one leaves the message as it was, due again, without a DSN.
func TestDeliverShutdown(t *testing.T) {
	acc, cleanup := setup(t)
	defer cleanup()

	smtpclient.DialHook = func(ctx context.Context, dialer smtpclient.Dialer, timeout time.Duration, addr string, laddr net.Addr) (net.Conn, error) {
		mox.ShutdownCancel()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	defer func() { smtpclient.DialHook = nil }()

	m := tadd(t, "mjl", "a@other.example")[0]
	m.Attempts = 8
	err := DB.Update(ctxbg, &m)
	tcheck(t, err, "update message")
	tdeliver(t, deliverResolver, m)

	err = DB.Get(ctxbg, &m)
	tcheck(t, err, "get message still in queue")
	tcompare(t, m.Attempts, 8)
	tcompare(t, len(m.Results), 0)
	tcompare(t, m.NextAttempt.After(time.Now()), false)
	tcompare(t, len(dsnText(t, acc)), 0)
}

// stopConn starts the stop of the server at MAIL FROM, noting whether the
// connection is one the stop waits for.
type stopConn struct {
	net.Conn
	registered *bool
}

func (c stopConn) Write(buf []byte) (int, error) {
	if strings.HasPrefix(string(buf), "MAIL FROM") {
		select {
		case <-mox.Connections.Done():
		default:
			*c.registered = true
		}
		mox.ShutdownCancel()
	}
	return c.Conn.Write(buf)
}

// A transaction in progress when a stop begins is finished, direct and through a
// relay: the stop waits for the connection.
func TestDeliverShutdownTransaction(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	tdial(t, nil)
	accept := smtpclient.DialHook
	var registered bool
	smtpclient.DialHook = func(ctx context.Context, dialer smtpclient.Dialer, timeout time.Duration, addr string, laddr net.Addr) (net.Conn, error) {
		conn, err := accept(ctx, dialer, timeout, addr, laddr)
		return stopConn{conn, &registered}, err
	}

	m := tadd(t, "bogus", "a@other.example")[0]
	tdeliver(t, deliverResolver, m)
	tcompare(t, tretired(t, m.ID).Success, true)
	tcompare(t, registered, true)

	mox.Shutdown, mox.ShutdownCancel = context.WithCancel(ctxbg)
	registered = false
	m = tadd(t, "bogus", "a@other.example")[0]
	m.Attempts = 1
	m.LastAttempt = &m.Queued
	host := dns.Domain{ASCII: "mail.other.example"}
	deliverSubmit(pkglog, deliverResolver, &net.Dialer{}, []*Msg{&m}, time.Minute, "relay", &config.TransportSMTP{Host: host.ASCII, DNSHost: host, NoSTARTTLS: true}, false, 25)
	tcompare(t, tretired(t, m.ID).Success, true)
	tcompare(t, registered, true)
}

// A webhook call cut by a stop of the server is not an attempt.
func TestHookShutdown(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mox.ShutdownCancel()
		panic(http.ErrAbortHandler) // Closes the connection without a response.
	}))
	defer srv.Close()
	origHosts := mox.Conf.Static.WebhookInternalHosts
	defer func() { mox.Conf.Static.WebhookInternalHosts = origHosts }()
	mox.Conf.Static.WebhookInternalHosts = []string{"127.0.0.1"}

	h := Hook{Account: "mjl", URL: srv.URL, Payload: "{}", NextAttempt: time.Now()}
	err := DB.Insert(ctxbg, &h)
	tcheck(t, err, "insert webhook")
	hookDeliver(pkglog, h)
	<-hookDeliveryResults

	err = DB.Get(ctxbg, &h)
	tcheck(t, err, "get webhook still in queue")
	tcompare(t, h.Attempts, 0)
	tcompare(t, len(h.Results), 0)
	tcompare(t, h.NextAttempt.After(time.Now()), false)
}

// A failure with an SMTP code that muxx made itself, here for REQUIRETLS to a
// domain without DANE or MTA-STS, does not count for the suppression list: the
// address was not refused by its server.
func TestSuppressionLocalFailure(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()
	tdial(t, nil)

	yes := true
	for range 3 {
		m := tadd(t, "bogus", "a@other.example")[0]
		m.RequireTLS = &yes
		err := DB.Update(ctxbg, &m)
		tcheck(t, err, "update message")
		tdeliver(t, deliverResolver, m)
		tcompare(t, tretired(t, m.ID).LastResult().Code, 554)
	}
	sup, err := SuppressionLookup(ctxbg, "bogus", tpath(t, "a@other.example"))
	tcheck(t, err, "lookup suppression")
	if sup != nil {
		t.Fatalf("address on suppression list after failures without a response of its server: %v", sup)
	}
}
