package queue

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/dsn"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/smtpclient"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webhook"
)

var (
	metricDMARCReportFailure = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "muxx_queue_dmarcreport_failure_total",
			Help: "Permanent failures to deliver a DMARC report.",
		},
	)
)

// todo: perhaps put some of the params in a delivery struct so we don't pass all the params all the time?

// dsnSMTPTextMax is the most of the remote server's response a DSN quotes, which
// the remote server chooses.
const dsnSMTPTextMax = 4 * 1024

// cutSMTPLines returns the lines up to dsnSMTPTextMax bytes, with "..." for any
// cut.
func cutSMTPLines(lines []string) []string {
	n := 0
	for i, l := range lines {
		n += len(l)
		if n > dsnSMTPTextMax {
			return append(lines[:i:i], "...")
		}
	}
	return lines
}

// failMsgs processes a failure to deliver msgs, and kicks the queues. If this was
// the last attempt, e.g. because the error is permanent, the messages are retired
// and a DSN is delivered to the sender account. Otherwise the result is stored for
// the next attempt, with a DSN about the delay after a few attempts. A failure
// from a stop of the server is not an attempt, and is undone.
//
// DSNs are delivered before the database transaction, not inside it: delivering
// waits for the account, e.g. for an import, and the transaction would keep all
// other accounts from sending until then.
func failMsgs(qlog mlog.Log, msgs []*Msg, dialedIPs map[string][]net.IP, backoff time.Duration, remoteMTA dsn.NameIP, err error) {
	// todo future: when we implement relaying, we should be able to send DSNs to non-local users. and possibly specify a null mailfrom. ../rfc/5321:1503
	// todo future: when we implement relaying, and a dsn cannot be delivered, and requiretls was active, we cannot drop the message. instead deliver to local postmaster? though ../rfc/8689:383 may intend to say the dsn should be delivered without requiretls?
	// todo future: when we implement smtp dsn extension, parameter RET=FULL must be disregarded for messages with REQUIRETLS. ../rfc/8689:379

	m0 := msgs[0]

	var smtpLines []string
	var cerr smtpclient.Error
	if errors.As(err, &cerr) && cerr.Line != "" {
		smtpLines = cutSMTPLines(append([]string{cerr.Line}, cerr.MoreLines...))
	}
	errmsg := err.Error()
	qlog = qlog.With(
		slog.Bool("permanent", cerr.Permanent),
		slog.Int("code", cerr.Code),
		slog.String("secode", cerr.Secode),
	)

	// A failure without an answer from the remote while stopping is from the stop,
	// e.g. a cancelled lookup or a closed connection: not an attempt.
	if mox.Shutdown.Err() != nil && !cerr.Permanent && cerr.Line == "" {
		qlog.Infox("delivery attempt cut by shutdown, not counting attempt", err, slog.Int64("msgid", m0.ID), slog.Int("nmsgs", len(msgs)))
		xerr := DB.Write(context.Background(), func(tx *bstore.Tx) error {
			return undoAttempt(tx, msgs)
		})
		qlog.Check(xerr, "undoing delivery attempt cut by shutdown", slog.Int64("msgid", m0.ID))
		return
	}

	final := cerr.Permanent || m0.MaxAttempts == 0 && m0.Attempts >= 9 || m0.MaxAttempts > 0 && m0.Attempts >= m0.MaxAttempts
	for _, m := range msgs {
		qmlog := qlog.With(slog.Int64("msgid", m.ID), slog.Any("recipient", m.Recipient()))
		if final {
			qmlog.Errorx("permanent failure delivering from queue", err)
			deliverDSNFailure(qmlog, *m, remoteMTA, cerr.Secode, errmsg, smtpLines)
		} else if m0.Attempts == 6 {
			// We've attempted deliveries at these intervals: 0, 7.5m, 15m, 30m, 1h, 2h.
			// Let sender know delivery is delayed.
			qmlog.Errorx("temporary failure delivering from queue, sending delayed dsn", err, slog.Duration("backoff", backoff))
			retryUntil := m0.LastAttempt.Add((4 + 8 + 16) * time.Hour)
			deliverDSNDelay(qmlog, *m, remoteMTA, cerr.Secode, errmsg, smtpLines, retryUntil)
		} else {
			qmlog.Errorx("temporary failure delivering from queue", err,
				slog.Duration("backoff", backoff),
				slog.Time("nextattempt", m0.NextAttempt))
		}
	}

	var retired []Msg
	xerr := DB.Write(context.Background(), func(tx *bstore.Tx) (err error) {
		if final {
			retired, err = retireFailed(qlog, tx, msgs, dialedIPs, cerr, errmsg)
			return err
		}
		return storeFailure(qlog, tx, msgs, dialedIPs, cerr, errmsg)
	})
	if xerr != nil {
		qlog.Errorx("storing failed delivery attempt", xerr, slog.String("deliveryerror", errmsg), slog.Int64("msgid", m0.ID), slog.Int("nmsgs", len(msgs)))
	} else if len(retired) > 0 {
		err := removeMsgsFS(qlog, retired...)
		qlog.Check(err, "removing queue messages from file system after permanent failure")
	}
	kick()
}

// undoAttempt takes back what prepareDelivery registered for msgs, making them due
// again.
func undoAttempt(tx *bstore.Tx, msgs []*Msg) error {
	ids := make([]int64, len(msgs))
	for i, m := range msgs {
		ids[i] = m.ID
	}
	umsgs, err := bstore.QueryTx[Msg](tx).FilterIDs(ids).List()
	if err != nil {
		return fmt.Errorf("retrieving messages: %w", err)
	}
	for _, m := range umsgs {
		m.Attempts--
		m.NextAttempt = time.Now()
		if n := len(m.Results); n > 0 && m.Results[n-1].Error == resultErrorDelivering {
			m.Results = m.Results[:n-1]
		}
		if err := tx.Update(&m); err != nil {
			return fmt.Errorf("updating message: %w", err)
		}
	}
	return nil
}

// retireFailed retires msgs after the last delivery attempt, possibly adding the
// recipients to the suppression list.
func retireFailed(qlog mlog.Log, tx *bstore.Tx, msgs []*Msg, dialedIPs map[string][]net.IP, cerr smtpclient.Error, errmsg string) ([]Msg, error) {
	event := webhook.EventFailed
	if errors.Is(cerr, errSuppressed) {
		event = webhook.EventSuppressed
	}

	rmsgs := make([]Msg, len(msgs))
	var scl []suppressionCheck
	for i, m := range msgs {
		rm := *m
		rm.DialedIPs = dialedIPs
		rm.markResult(cerr.Code, cerr.Secode, errmsg, false)
		rmsgs[i] = rm

		// If this was an smtp error from remote, we'll pass the failure to the
		// suppression list. Not one made here, without a line of a response, e.g. for
		// REQUIRETLS or a Fail transport.
		if cerr.Code == 0 || cerr.Line == "" {
			continue
		}
		scl = append(scl, suppressionCheck{
			MsgID:     rm.ID,
			Account:   rm.SenderAccount,
			Recipient: rm.Recipient(),
			Code:      cerr.Code,
			Secode:    cerr.Secode,
			Source:    "queue",
		})
	}
	suppressedMsgIDs, err := suppressionProcess(qlog, tx, scl...)
	if err != nil {
		return nil, fmt.Errorf("processing delivery failure in suppression list: %w", err)
	}
	if err := retireMsgs(qlog, tx, event, cerr.Code, cerr.Secode, suppressedMsgIDs, rmsgs...); err != nil {
		return nil, fmt.Errorf("retiring messages: %w", err)
	}
	return rmsgs, nil
}

// storeFailure stores the result of a failed delivery attempt that will be
// followed by another, and queues webhooks about the delay.
func storeFailure(qlog mlog.Log, tx *bstore.Tx, msgs []*Msg, dialedIPs map[string][]net.IP, cerr smtpclient.Error, errmsg string) error {
	ids := make([]int64, len(msgs))
	for i, m := range msgs {
		ids[i] = m.ID
	}

	// Update DialedIPs in message, and record the result.
	umsgs, err := bstore.QueryTx[Msg](tx).FilterIDs(ids).List()
	if err != nil {
		return fmt.Errorf("retrieving messages for marking temporary delivery error: %w", err)
	}
	for i := range umsgs {
		// All messages should have the same DialedIPs.
		umsgs[i].DialedIPs = dialedIPs
		umsgs[i].markResult(cerr.Code, cerr.Secode, errmsg, false)
		if err := tx.Update(&umsgs[i]); err != nil {
			return fmt.Errorf("updating message after temporary failure to deliver: %w", err)
		}
	}

	// If configured, we'll queue webhooks for delivery.
	accConf, ok := mox.Conf.Account(msgs[0].SenderAccount)
	if !(ok && accConf.OutgoingWebhook != nil && (len(accConf.OutgoingWebhook.Events) == 0 || slices.Contains(accConf.OutgoingWebhook.Events, string(webhook.EventDelayed)))) {
		return nil
	}
	now := time.Now()
	for _, m := range umsgs {
		h, err := hookCompose(m, accConf.OutgoingWebhook.URL, accConf.OutgoingWebhook.Authorization, webhook.EventDelayed, false, cerr.Code, cerr.Secode)
		if err != nil {
			return fmt.Errorf("composing webhook for failed delivery attempt for msg id %d: %w", m.ID, err)
		}
		if err := hookInsert(tx, &h, now, accConf.KeepRetiredWebhookPeriod); err != nil {
			return fmt.Errorf("inserting webhook into queue: %w", err)
		}
		qlog.Debug("queueing webhook for temporary delivery errors", h.attrs()...)
	}
	return nil
}

// accountWaitMax is how long the queue waits for work on the account of a
// message, a variable for tests.
var accountWaitMax = 5 * time.Second

// accountsBusy counts, per account, the work the queue no longer waits for.
var accountsBusy = struct {
	sync.Mutex
	work map[string]int
}{work: map[string]int{}}

// accountWork runs fn, which needs the account of a message, and waits for it up
// to accountWaitMax, after which fn continues on its own. An import or a slow IMAP
// client can keep an account locked for minutes, and ten deliveries waiting for it
// would stop delivery for all accounts. While such work continues, further work on
// the account is not waited for: a delivery can fail for many recipients, each with
// a DSN.
//
// shortcut: work still waiting for the account when the server stops is lost, store
// DSNs in the queue database if that turns out to matter.
func accountWork(log mlog.Log, account string, fn func()) {
	accountsBusy.Lock()
	busy := accountsBusy.work[account] > 0
	accountsBusy.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			x := recover()
			if x != nil {
				log.Error("panic in work on account for queue", slog.Any("panic", x))
				debug.PrintStack()
				metrics.PanicInc(metrics.Queue)
			}
		}()
		fn()
	}()
	if busy {
		return
	}
	select {
	case <-done:
	case <-time.After(accountWaitMax):
		log.Info("account is busy, queue continues without waiting for it", slog.String("account", account))
		accountsBusy.Lock()
		accountsBusy.work[account]++
		accountsBusy.Unlock()
		go func() {
			<-done
			accountsBusy.Lock()
			defer accountsBusy.Unlock()
			accountsBusy.work[account]--
			if accountsBusy.work[account] == 0 {
				delete(accountsBusy.work, account)
			}
		}()
	}
}

func deliverDSNFailure(log mlog.Log, m Msg, remoteMTA dsn.NameIP, secodeOpt, errmsg string, smtpLines []string) {
	const subject = "mail delivery failed"
	message := fmt.Sprintf(`
Delivery has failed permanently for your email to:

	%s

No further deliveries will be attempted.

Error during the last delivery attempt:

	%s
`, m.Recipient().XString(m.SMTPUTF8), errmsg)
	if len(smtpLines) > 0 {
		message += "\nFull SMTP response:\n\n\t" + strings.Join(smtpLines, "\n\t") + "\n"
	}

	deliverDSN(log, m, remoteMTA, secodeOpt, errmsg, smtpLines, true, nil, subject, message)
}

func deliverDSNDelay(log mlog.Log, m Msg, remoteMTA dsn.NameIP, secodeOpt, errmsg string, smtpLines []string, retryUntil time.Time) {
	// Should not happen, but doesn't hurt to prevent sending delayed delivery
	// notifications for DMARC and TLS reports. We don't want to waste postmaster attention.
	if m.IsDMARCReport || m.IsTLSReport {
		return
	}

	const subject = "mail delivery delayed"
	message := fmt.Sprintf(`
Delivery has been delayed of your email to:

	%s

Next attempts to deliver: in 4 hours, 8 hours and 16 hours.
If these attempts all fail, you will receive a notice.

Error during the last delivery attempt:

	%s
`, m.Recipient().XString(false), errmsg)
	if len(smtpLines) > 0 {
		message += "\nFull SMTP response:\n\n\t" + strings.Join(smtpLines, "\n\t") + "\n"
	}

	deliverDSN(log, m, remoteMTA, secodeOpt, errmsg, smtpLines, false, &retryUntil, subject, message)
}

// We only queue DSNs for delivery failures for emails submitted by authenticated
// users. So we are delivering to local users. ../rfc/5321:1466
// ../rfc/5321:1494
// ../rfc/7208:490
func deliverDSN(log mlog.Log, m Msg, remoteMTA dsn.NameIP, secodeOpt, errmsg string, smtpLines []string, permanent bool, retryUntil *time.Time, subject, textBody string) {
	kind := "delayed delivery"
	if permanent {
		kind = "failure"
	}

	qlog := func(text string, err error) {
		log.Errorx("queue dsn: "+text+": sender will not be informed about dsn", err, slog.String("sender", m.Sender().XString(m.SMTPUTF8)), slog.String("kind", kind))
	}

	msgf, err := os.Open(m.MessagePath())
	if err != nil {
		qlog("opening queued message", err)
		return
	}
	msgr := store.FileMsgReader(m.MsgPrefix, msgf)
	defer func() {
		err := msgr.Close()
		log.Check(err, "closing message reader after queuing dsn")
	}()
	headers, err := message.ReadHeaders(bufio.NewReader(msgr))
	if err != nil {
		qlog("reading headers of queued message", err)
		return
	}

	var action dsn.Action
	var status string
	if permanent {
		status = "5."
		action = dsn.Failed
	} else {
		action = dsn.Delayed
		status = "4."
	}
	if secodeOpt != "" {
		status += secodeOpt
	} else {
		status += "0.0"
	}

	// ../rfc/3461:1329
	var smtpDiag string
	if len(smtpLines) > 0 {
		smtpDiag = strings.Join(smtpLines, " ")
	}

	dsnMsg := &dsn.Message{
		SMTPUTF8:   m.SMTPUTF8,
		From:       smtp.Path{Localpart: "postmaster", IPDomain: dns.IPDomain{Domain: mox.Conf.Static.HostnameDomain}},
		To:         m.Sender(),
		Subject:    subject,
		MessageID:  mox.MessageIDGen(false),
		References: m.MessageID,
		TextBody:   textBody,

		ReportingMTA:         mox.Conf.Static.HostnameDomain.ASCII,
		ArrivalDate:          m.Queued,
		FutureReleaseRequest: m.FutureReleaseRequest,

		Recipients: []dsn.Recipient{
			{
				FinalRecipient:     m.Recipient(),
				Action:             action,
				Status:             status,
				StatusComment:      errmsg,
				RemoteMTA:          remoteMTA,
				DiagnosticCodeSMTP: smtpDiag,
				LastAttemptDate:    *m.LastAttempt,
				WillRetryUntil:     retryUntil,
			},
		},

		Original: headers,
	}
	msgData, err := dsnMsg.Compose(m.SMTPUTF8)
	if err != nil {
		qlog("composing dsn", err)
		return
	}

	prefix := []byte("Return-Path: <" + dsnMsg.From.XString(m.SMTPUTF8) + ">\r\n" + "Delivered-To: " + m.Sender().XString(m.SMTPUTF8) + "\r\n")
	msgData = append(prefix, msgData...)

	mailbox := "Inbox"
	senderAccount := m.SenderAccount
	if m.IsDMARCReport || m.IsTLSReport {
		// senderAccount should already by postmaster, but doesn't hurt to ensure it.
		senderAccount = mox.Conf.Static.Postmaster.Account
	}
	acc, err := store.OpenAccount(log, senderAccount, false)
	if err != nil {
		acc, err = store.OpenAccount(log, mox.Conf.Static.Postmaster.Account, false)
		if err != nil {
			qlog("looking up postmaster account after sender account was not found", err)
			return
		}
		mailbox = mox.Conf.Static.Postmaster.Mailbox
	}
	closeAccount := func() {
		err := acc.Close()
		log.Check(err, "queue dsn: closing account", slog.String("sender", m.Sender().XString(m.SMTPUTF8)), slog.String("kind", kind))
	}

	msg := store.Message{
		Received:  time.Now(),
		MsgPrefix: []byte{},
		DSN:       true,
	}

	// If this is a DMARC or TLS report, deliver it as seen message to a submailbox of
	// the postmaster mailbox. We mark it as seen so it doesn't waste postmaster
	// attention, but we deliver them so they can be checked in case of problems.
	if m.IsDMARCReport {
		mailbox = fmt.Sprintf("%s/dmarc", mox.Conf.Static.Postmaster.Mailbox)
		msg.Seen = true
		metricDMARCReportFailure.Inc()
		log.Info("delivering dsn for failure to deliver outgoing dmarc report")
	} else if m.IsTLSReport {
		mailbox = fmt.Sprintf("%s/tlsrpt", mox.Conf.Static.Postmaster.Mailbox)
		msg.Seen = true
		log.Info("delivering dsn for failure to deliver outgoing tls report")
	}

	accountWork(log, acc.Name, func() {
		defer closeAccount()

		acc.WithWLock(func() {
			// Only now, so many DSNs waiting for the account do not each have a file open.
			msgFile, err := store.CreateMessageTemp(log, "queue-dsn")
			if err != nil {
				qlog("creating temporary message file", err)
				return
			}
			defer store.CloseRemoveTempFile(log, msgFile, "dsn message")

			msgWriter := message.NewWriter(msgFile)
			if _, err := msgWriter.Write(msgData); err != nil {
				qlog("writing dsn message", err)
				return
			}
			msg.Size = msgWriter.Size

			if err := acc.DeliverMailbox(log, mailbox, "", &msg, msgFile); err != nil {
				qlog("delivering dsn to mailbox", err)
			}
		})
	})
}
