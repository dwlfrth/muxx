package smtpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dkim"
	"github.com/dwlfrth/muxx/dmarc"
	"github.com/dwlfrth/muxx/dmarcrpt"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/dnsbl"
	"github.com/dwlfrth/muxx/iprev"
	"github.com/dwlfrth/muxx/junk"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/publicsuffix"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/subjectpass"
	"github.com/dwlfrth/muxx/tlsrpt"
)

type delivery struct {
	tls              bool
	m                *store.Message
	dataFile         *os.File
	smtpRcptTo       smtp.Path // As used in SMTP, possibly address of alias.
	deliverTo        smtp.Path // To deliver to, either smtpRcptTo or an alias member address.
	destination      config.Destination
	canonicalAddress string
	acc              *store.Account
	msgTo            []message.Address
	msgCc            []message.Address
	msgFrom          smtp.Address
	dnsBLs           []dns.Domain
	dmarcUse         bool
	dmarcResult      dmarc.Result
	dkimResults      []dkim.Result
	iprevStatus      iprev.Status
	smtputf8         bool
	rspamdCheck      rspamdCheckFunc // Nil without rspamd configured.
}

type analysis struct {
	d                   delivery
	accept              bool
	mailbox             string // Where to deliver to.
	mailboxDestined     string // Non-empty when message would normally be delivered to mailbox, but introbox or rejects rule affected delivery.
	code                int
	secode              string
	userError           bool
	errmsg              string
	err                 error              // For our own logging, not sent to remote.
	dmarcReport         *dmarcrpt.Feedback // Validated DMARC aggregate report, not yet stored.
	tlsReport           *tlsrpt.Report     // Validated TLS report, not yet stored.
	reason              string             // If non-empty, reason for this decision. Values from reputationMethod and reason* below.
	reasonText          []string           // Additional details for reason, human-readable, added to X-Muxx-Reason header.
	dmarcOverrideReason string             // If set, one of dmarcrpt.PolicyOverride
	// Additional headers to add during delivery. Used for reasons a message to a
	// dmarc/tls reporting address isn't processed.
	headers string
}

const (
	reasonListAllow         = "list-allow"
	reasonDMARCPolicy       = "dmarc-policy"
	reasonReputationError   = "reputation-error"
	reasonReporting         = "reporting"
	reasonSPFPolicy         = "spf-policy"
	reasonJunkClassifyError = "junk-classify-error"
	reasonJunkFilterError   = "junk-filter-error"
	reasonGiveSubjectpass   = "give-subjectpass"
	reasonNoBadSignals      = "no-bad-signals"
	reasonJunkContent       = "junk-content"
	reasonJunkContentStrict = "junk-content-strict"
	reasonDNSBlocklisted    = "dns-blocklisted"
	reasonSubjectpass       = "subjectpass"
	reasonSubjectpassError  = "subjectpass-error"
	reasonIPrev             = "iprev"     // No or mild junk reputation signals, and bad iprev.
	reasonHighRate          = "high-rate" // Too many messages, not added to rejects.
	reasonMsgAuthRequired   = "msg-auth-required"
)

func isListDomain(d delivery, ld dns.Domain) bool {
	if d.m.MailFromValidated && ld.Name() == d.m.MailFromDomain {
		return true
	}
	for _, r := range d.dkimResults {
		if r.Status == dkim.StatusPass && r.Sig.Domain == ld {
			return true
		}
	}
	return false
}

// analyze decides whether to accept a message for a delivered address, and to which
// mailbox it goes. If not accepted, the response for the sender is set.
func analyze(ctx context.Context, log mlog.Log, resolver dns.Resolver, d delivery) analysis {
	var headers string

	var reasonText []string
	addReasonText := func(format string, args ...any) {
		s := fmt.Sprintf(format, args...)
		reasonText = append(reasonText, s)
	}

	rateError, err := checkDeliveryRates(ctx, log, d)
	if err != nil && !rateError {
		log.Errorx("checking delivery rates", err)
		metricDelivery.WithLabelValues("checkrates", "").Inc()
		addReasonText("checking delivery rates: %v", err)
		return analysis{d, false, "", "", smtp.C451LocalErr, smtp.SeSys3Other0, false, "error processing", err, nil, nil, reasonReputationError, reasonText, "", headers}
	} else if err != nil {
		log.Debugx("refusing due to high delivery rate", err)
		metricDelivery.WithLabelValues("highrate", "").Inc()
		addReasonText("high delivery rate")
		return analysis{d, false, "", "", smtp.C452StorageFull, smtp.SeMailbox2Full2, true, err.Error(), err, nil, nil, reasonHighRate, reasonText, "", headers}
	}

	var mailboxDestined string // Only set when we change mailbox, e.g. due to introbox or reject.
	mailbox := d.destination.Mailbox
	if mailbox == "" {
		mailbox = "Inbox"
	}

	// If destination mailbox has a mailing list domain (for SPF/DKIM) configured,
	// check it for a pass.
	rs := store.MessageRuleset(log, d.destination, d.m, d.m.MsgPrefix, d.dataFile)
	if rs != nil {
		mailbox = rs.Mailbox
	}
	if rs != nil && !rs.ListAllowDNSDomain.IsZero() {
		// todo: on temporary failures, reject temporarily?
		if isListDomain(d, rs.ListAllowDNSDomain) {
			addReasonText("validated message from a configured mailing list")
			d.m.IsMailingList = true
			return analysis{
				d:                   d,
				accept:              true,
				mailbox:             mailbox,
				reason:              reasonListAllow,
				reasonText:          reasonText,
				dmarcOverrideReason: string(dmarcrpt.PolicyOverrideMailingList),
				headers:             headers,
			}
		}
	}

	var dmarcOverrideReason string

	// For forwarded messages, we have different junk analysis. We don't reject for
	// failing DMARC, and we clear fields that could implicate the forwarding mail
	// server during future classifications on incoming messages (the forwarding mail
	// server isn't responsible for the message).
	if rs != nil && rs.IsForward {
		d.dmarcUse = false
		d.m.IsForward = true
		d.m.RemoteIPMasked1 = ""
		d.m.RemoteIPMasked2 = ""
		d.m.RemoteIPMasked3 = ""
		d.m.OrigEHLODomain = d.m.EHLODomain
		d.m.EHLODomain = ""
		d.m.MailFromDomain = "" // Still available in MailFrom.
		d.m.OrigDKIMDomains = d.m.DKIMDomains
		dkimdoms := []string{}
		for _, dom := range d.m.DKIMDomains {
			if dom != rs.VerifiedDNSDomain.Name() {
				dkimdoms = append(dkimdoms, dom)
			}
		}
		d.m.DKIMDomains = dkimdoms
		dmarcOverrideReason = string(dmarcrpt.PolicyOverrideTrustedForwarder)
		log.Info("forwarded message, clearing identifying signals of forwarding mail server")
		addReasonText("ruleset indicates forwarded message")
	}

	reject := func(code int, secode string, errmsg string, err error, reason string) analysis {
		accept := false
		// mailboxDestined may already have been set because of Introbox.
		if mailboxDestined == "" {
			mailboxDestined = mailbox
		}
		if rs != nil && rs.AcceptRejectsToMailbox != "" {
			accept = true
			mailbox = rs.AcceptRejectsToMailbox
			d.m.IsReject = true
			// Don't draw attention, but don't go so far as to mark as junk.
			d.m.Seen = true
			log.Info("accepting reject to configured mailbox due to ruleset")
			addReasonText("accepting reject to mailbox due to ruleset")
		} else {
			conf, _ := d.acc.Conf()
			mailbox = conf.RejectsMailbox
		}
		return analysis{d, accept, mailbox, mailboxDestined, code, secode, err == nil, errmsg, err, nil, nil, reason, reasonText, dmarcOverrideReason, headers}
	}

	if d.dmarcUse && d.dmarcResult.Reject {
		addReasonText("message does not pass domain dmarc policy which asks to reject")
		return reject(smtp.C550MailboxUnavail, smtp.SePol7MultiAuthFails26, "rejecting per dmarc policy", nil, reasonDMARCPolicy)
	} else if !d.dmarcUse {
		addReasonText("not using any dmarc result")
	} else if d.dmarcResult.Status == dmarc.StatusPass {
		addReasonText("dmarc ok")
	} else {
		addReasonText("dmarc %s, without reject", d.dmarcResult.Status)
	}
	// todo: should we also reject messages that have a dmarc pass but an spf record "v=spf1 -all"? suggested by m3aawg best practices.

	// If destination is the DMARC reporting mailbox, do additional checks and keep
	// track of the report. We'll check reputation, defaulting to accept.
	var dmarcReport *dmarcrpt.Feedback
	if d.destination.DMARCReports {
		var errmsg string
		if dmarcReport, errmsg = parseDMARCReport(log, d); errmsg != "" {
			headers += "X-Muxx-DMARCReport-Error: " + errmsg + "\r\n"
		}
	}

	// Similar to DMARC reporting, we check for the required DKIM. We'll check
	// reputation, defaulting to accept.
	var tlsReport *tlsrpt.Report
	if d.destination.HostTLSReports || d.destination.DomainTLSReports {
		var errmsg string
		if tlsReport, errmsg = parseTLSReport(ctx, log, d); errmsg != "" {
			headers += "X-Muxx-TLSReport-Error: " + errmsg + "\r\n"
		}
	}

	// accepted returns an accept for mailbox, after the checks below.
	accepted := func(reason string) analysis {
		return analysis{
			d:                   d,
			accept:              true,
			mailbox:             mailbox,
			mailboxDestined:     mailboxDestined,
			dmarcReport:         dmarcReport,
			tlsReport:           tlsReport,
			reason:              reason,
			reasonText:          reasonText,
			dmarcOverrideReason: dmarcOverrideReason,
			headers:             headers,
		}
	}

	// We may have to reject messages that don't pass a relaxed aligned SPF and/or DKIM
	// check. Useful for services with autoresponders.
	if d.destination.MessageAuthRequiredSMTPError != "" && !d.m.MsgFromValidated {
		code := smtp.C550MailboxUnavail
		msg := d.destination.MessageAuthRequiredSMTPError
		if d.dmarcResult.Status == dmarc.StatusTemperror {
			code = smtp.C451LocalErr
			msg = "transient verification error: " + msg
		}
		addReasonText("message does not pass required aligned spf and/or dkim check required for destination")
		return reject(code, smtp.SePol7MultiAuthFails26, msg, nil, reasonMsgAuthRequired)
	}

	// With rspamd configured, a message is accepted if the account has sent to its
	// DMARC-validated From address or it has a valid subjectpass token, and otherwise
	// judged by rspamd, instead of the checks below. Messages to DMARC and TLS
	// reporting addresses are processed without rspamd. If rspamd cannot be used, the
	// checks below decide.
	if d.rspamdCheck != nil && !d.destination.DMARCReports && !d.destination.HostTLSReports && !d.destination.DomainTLSReports {
		if a, ok := rspamdAnalyze(ctx, log, d, mailbox, addReasonText, reject); ok {
			a.reasonText = reasonText
			a.dmarcOverrideReason = dmarcOverrideReason
			a.headers = headers
			return a
		}
	}

	// Determine if message is acceptable based on DMARC domain, DKIM identities, or
	// host-based reputation.
	var isjunk *bool
	var conclusive bool
	var method reputationMethod
	var reason string
	d.acc.WithRLock(func() {
		err = d.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
			var mailboxID int64 = -1
			mb, err := d.acc.MailboxFind(tx, mailbox)
			if err != nil {
				return fmt.Errorf("finding destination mailbox: %w", err)
			}
			if mb != nil {
				mailboxID = mb.ID
			}

			var text string
			isjunk, conclusive, method, text, err = reputation(tx, log, d.m, mailboxID, d.smtputf8)
			reason = string(method)
			s := "address/dkim/spf/ip-based reputation ("
			if isjunk != nil && *isjunk {
				s += "junk, "
			} else if isjunk != nil && !*isjunk {
				s += "nonjunk, "
			}
			if conclusive {
				s += "conclusive"
			} else {
				s += "inconclusive"
			}
			s += ", " + text + ")"
			addReasonText("%s", s)
			return err
		})
	})
	if err != nil {
		log.Infox("determining reputation", err, slog.Any("message", d.m))
		addReasonText("determining reputation: %v", err)
		return reject(smtp.C451LocalErr, smtp.SeSys3Other0, "error processing", err, reasonReputationError)
	}
	log.Info("reputation analyzed",
		slog.Bool("conclusive", conclusive),
		slog.Any("isjunk", isjunk),
		slog.String("method", string(method)))

	// todo: we may want to add an Introbox field to rulesets, to enable it for destination mailboxes other than Inbox
	// todo: we may want to look at referenced message-id's (from the thread), see if this message-from address was in a to/cc header in a message for the same mailbox the account marked as non-junk, and allow the message through. should help for regular messages (not intended for introbox) too.
	conf, _ := d.acc.Conf()
	introbox := mailbox == "Inbox" && conf.Introbox != "" && method != methodMsgfromFull && method != methodMsgtoFull && !d.m.IsForward && dmarcReport == nil && tlsReport == nil
	if introbox {
		mailbox, mailboxDestined = conf.Introbox, mailbox
		log.Info("delivering message without established reputation to introbox", slog.String("mailbox", mailbox), slog.String("method", string(method)))
	}

	if conclusive {
		if !*isjunk {
			return accepted(reason)
		}
		return reject(smtp.C451LocalErr, smtp.SeSys3Other0, "error processing", err, string(method))
	} else if dmarcReport != nil || tlsReport != nil {
		log.Info("accepting message with dmarc aggregate report or tls report without reputation")
		addReasonText("message inconclusive reputation but with dmarc or tls report")
		return accepted(reasonReporting)
	}
	// If there was no previous message from sender or its domain, and we have an SPF
	// (soft)fail, reject the message.
	switch method {
	case methodDKIMSPF, methodIP1, methodIP2, methodIP3, methodNone:
		switch d.m.MailFromValidation {
		case store.ValidationFail, store.ValidationSoftfail:
			addReasonText("no previous message from sender domain and spf result is (soft)fail")
			return reject(smtp.C451LocalErr, smtp.SeSys3Other0, "error processing", nil, reasonSPFPolicy)
		}
	}

	// Senders without reputation and without iprev pass, are likely spam.
	var suspiciousIPrevFail bool
	switch method {
	case methodDKIMSPF, methodIP1, methodIP2, methodIP3, methodNone:
		suspiciousIPrevFail = d.iprevStatus != iprev.StatusPass
	}
	if suspiciousIPrevFail {
		addReasonText("suspicious iprev failure")
	}

	// With already a mild junk signal, an iprev fail on top is enough to reject.
	if suspiciousIPrevFail && isjunk != nil && *isjunk {
		addReasonText("message has a mild junk signal and mismatching reverse ip")
		return reject(smtp.C451LocalErr, smtp.SeSys3Other0, "error processing", nil, reasonIPrev)
	}

	var subjectpassKey string
	if conf.SubjectPass.Period > 0 {
		subjectpassKey, err = d.acc.Subjectpass(d.canonicalAddress)
		if err != nil {
			log.Errorx("get key for verifying subject token", err)
			addReasonText("subject pass error: %v", err)
			return reject(smtp.C451LocalErr, smtp.SeSys3Other0, "error processing", err, reasonSubjectpassError)
		}
		err = subjectpass.Verify(log.Logger, d.dataFile, []byte(subjectpassKey), conf.SubjectPass.Period)
		pass := err == nil
		log.Infox("pass by subject token", err, slog.Bool("pass", pass))
		if pass {
			addReasonText("message has valid subjectpass token in subject")
			return accepted(reasonSubjectpass)
		}
	}

	content, err := analyzeContent(ctx, log, d, rs, suspiciousIPrevFail)
	addReasonText("%s", content.text)
	if err != nil {
		return reject(smtp.C451LocalErr, smtp.SeSys3Other0, "error processing", err, content.reason)
	}
	reason = content.reason
	accept := content.accept

	// If content looks good, we'll still look at DNS block lists for a reason to
	// reject. We normally won't get here if we've communicated with this sender
	// before.
	var dnsblocklisted bool
	if accept {
		// Note: We don't check in parallel, we are in no hurry to accept possible spam.
		for _, zone := range d.dnsBLs {
			if dnsblListed(ctx, log, resolver, zone, d) {
				accept = false
				dnsblocklisted = true
				reason = reasonDNSBlocklisted
				addReasonText("dnsbl: ip %s listed in dnsbl %s", d.m.RemoteIP, zone.XName(d.smtputf8))
				break
			}
		}
		if !dnsblocklisted && len(d.dnsBLs) > 0 {
			addReasonText("remote ip not blocklisted")
		}
	}

	if accept {
		addReasonText("no known reputation and no bad signals")
		return accepted(reasonNoBadSignals)
	}

	if subjectpassKey != "" && d.dmarcResult.Status == dmarc.StatusPass && method == methodNone && (dnsblocklisted || content.subjectpass) {
		log.Info("permanent reject with subjectpass hint of moderately spammy email without reputation")
		pass := subjectpass.Generate(log.Logger, d.msgFrom, []byte(subjectpassKey), time.Now())
		addReasonText("reject with request to try again with subjectpass token in subject")
		return reject(smtp.C550MailboxUnavail, smtp.SePol7DeliveryUnauth1, subjectpass.Explanation+pass, nil, reasonGiveSubjectpass)
	}

	return reject(smtp.C451LocalErr, smtp.SeSys3Other0, "error processing", nil, reason)
}

// checkDeliveryRates returns an error if a single IP or network delivered too many
// messages to the account, with rateError set. They may fill up the mailbox, either
// with messages that have to be purged, or by filling the disk. We check both cases
// for IP's and networks.
func checkDeliveryRates(ctx context.Context, log mlog.Log, d delivery) (rateError bool, rerr error) {
	rerr = d.acc.DB.Read(ctx, func(tx *bstore.Tx) (retErr error) {
		now := time.Now()
		defer func() {
			log.Debugx("checking message and size delivery rates", retErr, slog.Duration("duration", time.Since(now)))
		}()

		checkCount := func(msg store.Message, window time.Duration, limit int) {
			if retErr != nil {
				return
			}
			q := bstore.QueryTx[store.Message](tx)
			q.FilterNonzero(msg)
			q.FilterGreater("Received", now.Add(-window))
			q.FilterEqual("Expunged", false)
			n, err := q.Count()
			if err != nil {
				retErr = err
				return
			}
			if n >= limit {
				rateError = true
				retErr = fmt.Errorf("more than %d messages in past %s from your ip/network", limit, window)
			}
		}

		checkSize := func(msg store.Message, window time.Duration, limit int64) {
			if retErr != nil {
				return
			}
			q := bstore.QueryTx[store.Message](tx)
			q.FilterNonzero(msg)
			q.FilterGreater("Received", now.Add(-window))
			q.FilterEqual("Expunged", false)
			size := d.m.Size
			err := q.ForEach(func(v store.Message) error {
				size += v.Size
				return nil
			})
			if err != nil {
				retErr = err
				return
			}
			if size > limit {
				rateError = true
				retErr = fmt.Errorf("more than %d bytes in past %s from your ip/network", limit, window)
			}
		}

		// todo future: make these configurable
		// todo: should we have a limit for forwarded messages? they are stored with empty RemoteIPMasked*

		const day = 24 * time.Hour
		checkCount(store.Message{RemoteIPMasked1: d.m.RemoteIPMasked1}, time.Minute, limitIPMasked1MessagesPerMinute)
		checkCount(store.Message{RemoteIPMasked1: d.m.RemoteIPMasked1}, day, 20*500)
		checkCount(store.Message{RemoteIPMasked2: d.m.RemoteIPMasked2}, time.Minute, 1500)
		checkCount(store.Message{RemoteIPMasked2: d.m.RemoteIPMasked2}, day, 20*1500)
		checkCount(store.Message{RemoteIPMasked3: d.m.RemoteIPMasked3}, time.Minute, 4500)
		checkCount(store.Message{RemoteIPMasked3: d.m.RemoteIPMasked3}, day, 20*4500)

		const MB = 1024 * 1024
		checkSize(store.Message{RemoteIPMasked1: d.m.RemoteIPMasked1}, time.Minute, limitIPMasked1SizePerMinute)
		checkSize(store.Message{RemoteIPMasked1: d.m.RemoteIPMasked1}, day, 3*1000*MB)
		checkSize(store.Message{RemoteIPMasked2: d.m.RemoteIPMasked2}, time.Minute, 3000*MB)
		checkSize(store.Message{RemoteIPMasked2: d.m.RemoteIPMasked2}, day, 3*3000*MB)
		checkSize(store.Message{RemoteIPMasked3: d.m.RemoteIPMasked3}, time.Minute, 9000*MB)
		checkSize(store.Message{RemoteIPMasked3: d.m.RemoteIPMasked3}, day, 3*9000*MB)

		return retErr
	})
	return rateError, rerr
}

// parseDMARCReport returns the DMARC aggregate report in the message, or the reason
// for not processing it as one.
func parseDMARCReport(log mlog.Log, d delivery) (report *dmarcrpt.Feedback, errmsg string) {
	// Messages with DMARC aggregate reports must have a DMARC pass. ../rfc/7489:1866
	if d.dmarcResult.Status != dmarc.StatusPass {
		log.Info("received dmarc aggregate report without dmarc pass, not processing as dmarc report")
		return nil, "no DMARC pass"
	} else if report, err := dmarcrpt.ParseMessageReport(log.Logger, store.FileMsgReader(d.m.MsgPrefix, d.dataFile)); err != nil {
		log.Infox("parsing dmarc aggregate report", err)
		return nil, "could not parse report"
	} else if d, err := dns.ParseDomain(report.PolicyPublished.Domain); err != nil {
		log.Infox("parsing domain in dmarc aggregate report", err)
		return nil, "could not parse domain in published policy"
	} else if _, ok := mox.Conf.Domain(d); !ok {
		log.Info("dmarc aggregate report for domain not configured, ignoring", slog.Any("domain", d))
		return nil, "published policy domain unrecognized"
	} else if report.ReportMetadata.DateRange.End > time.Now().Unix()+60 {
		log.Info("dmarc aggregate report with end date in the future, ignoring", slog.Any("domain", d), slog.Time("end", time.Unix(report.ReportMetadata.DateRange.End, 0)))
		return nil, "report has end date in the future"
	} else {
		return report, ""
	}
}

// parseTLSReport returns the TLS report in the message, or the reason for not
// processing it as one.
func parseTLSReport(ctx context.Context, log mlog.Log, d delivery) (report *tlsrpt.Report, errmsg string) {
	matchesDomain := func(sigDomain dns.Domain) bool {
		// RFC seems to require exact DKIM domain match with submitt and message From, we
		// also allow msgFrom to be subdomain. ../rfc/8460:322
		return sigDomain == d.msgFrom.Domain || strings.HasSuffix(d.msgFrom.Domain.ASCII, "."+sigDomain.ASCII) && publicsuffix.Lookup(ctx, log.Logger, d.msgFrom.Domain) == publicsuffix.Lookup(ctx, log.Logger, sigDomain)
	}
	// Valid DKIM signature for domain must be present. We take "valid" to assume
	// "passing", not "syntactically valid". We also check for "tlsrpt" as service.
	// This check is optional, but if anyone goes through the trouble to explicitly
	// list allowed services, they would be surprised to see them ignored.
	// ../rfc/8460:320
	ok := false
	for _, r := range d.dkimResults {
		// The record should have an allowed service "tlsrpt". The RFC mentions it as if
		// the service must be specified explicitly, but the default allowed services for a
		// DKIM record are "*", which includes "tlsrpt". Unless a DKIM record explicitly
		// specifies services (e.g. s=email), a record will work for TLS reports. The DKIM
		// records seen used for TLS reporting in the wild don't explicitly set "s" for
		// services.
		// ../rfc/8460:326
		if r.Status == dkim.StatusPass && matchesDomain(r.Sig.Domain) && r.Sig.Length < 0 && r.Record.ServiceAllowed("tlsrpt") {
			ok = true
			break
		}
	}

	if !ok {
		log.Info("received mail to tlsrpt without acceptable DKIM signature, not processing as tls report")
		return nil, "no acceptable DKIM signature"
	} else if reportJSON, err := tlsrpt.ParseMessage(log.Logger, store.FileMsgReader(d.m.MsgPrefix, d.dataFile)); err != nil {
		log.Infox("parsing tls report", err)
		return nil, "could not parse TLS report"
	} else {
		var known bool
		for _, p := range reportJSON.Policies {
			// Not logged: the sender chooses how many there are.
			if d, err := dns.ParseDomain(p.Policy.Domain); err != nil {
				continue
			} else if _, ok := mox.Conf.Domain(d); ok || d == mox.Conf.Static.HostnameDomain {
				known = true
				break
			}
		}
		if !known {
			log.Info("tls report without one of configured domains, ignoring")
			return nil, "report for unknown domain"
		} else {
			report := reportJSON.Convert()
			return &report, ""
		}
	}
}

// contentAnalysis is the verdict of the account's junk filter about a message.
type contentAnalysis struct {
	accept      bool
	subjectpass bool   // Not accepted, but not that spammy: may be told about a subjectpass token.
	reason      string // One of the reason constants.
	text        string // For the reason header.
}

// analyzeContent classifies the message with the account's junk filter, if any. The
// filter is closed on return: other deliveries to the account wait for its database.
func analyzeContent(ctx context.Context, log mlog.Log, d delivery, rs *config.Ruleset, suspiciousIPrevFail bool) (r contentAnalysis, rerr error) {
	classifyError := func(err error) (contentAnalysis, error) {
		log.Errorx("testing for spam", err)
		return contentAnalysis{reason: reasonJunkClassifyError, text: fmt.Sprintf("classify message error: %v", err)}, err
	}

	// The words are read before opening the filter, as reading a large message takes a
	// while.
	words, err := d.acc.JunkFilterWords(log, store.FileMsgReader(d.m.MsgPrefix, d.dataFile), d.m.Size)
	badContentType := errors.Is(err, message.ErrBadContentType)
	if err == store.ErrNoJunkFilter {
		return contentAnalysis{accept: true, reason: reasonNoBadSignals, text: "no junk filter configured"}, nil
	} else if err != nil && !badContentType {
		return classifyError(err)
	}
	f, jf, err := d.acc.OpenJunkFilter(ctx, log)
	if err != nil {
		log.Errorx("open junkfilter", err)
		return contentAnalysis{reason: reasonJunkFilterError, text: fmt.Sprintf("open junkfilter: %v", err)}, err
	}
	defer func() {
		err := f.Close()
		log.Check(err, "closing junkfilter")
	}()
	result := junk.SureSpam
	if !badContentType {
		result, err = f.ClassifyWords(ctx, words)
		if err != nil {
			return classifyError(err)
		}
	}

	// todo: if isjunk is not nil (i.e. there was inconclusive reputation), use it in the probability calculation. give reputation a score of 0.25 or .75 perhaps?
	// todo: if there aren't enough historic messages, we should just let messages in.
	// todo: we could require nham and nspam to be above a certain number when there were plenty of words in the message, and in the database. can indicate a spammer is misspelling words. however, it can also mean a message in a different language/script...

	// If we don't accept, we may still respond with a "subjectpass" hint below.
	// We add some jitter to the threshold we use. So we don't act as too easy an
	// oracle for words that are a strong indicator of haminess.
	// todo: we should rate-limit uses of the junkfilter.
	jitter := (jitterRand.Float64() - 0.5) / 10
	threshold := jf.Threshold + jitter

	rcptToMatch := func(l []message.Address) bool {
		// todo: we use Go's net/mail to parse message header addresses. it does not allow empty quoted strings (contrary to spec), leaving To empty. so we don't verify To address for that unusual case for now. ../rfc/5322:961 ../rfc/5322:743
		if d.smtpRcptTo.Localpart == "" {
			return true
		}
		for _, a := range l {
			dom, err := dns.ParseDomain(a.Host)
			if err != nil {
				continue
			}
			lp, err := smtp.ParseLocalpart(a.User)
			if err == nil && dom == d.smtpRcptTo.IPDomain.Domain && lp == d.smtpRcptTo.Localpart {
				return true
			}
		}
		return false
	}

	// todo: some of these checks should also apply for reputation-based analysis with a weak signal, e.g. verified dkim/spf signal from new domain.
	// With an iprev fail, non-TLS connection or our address not in To/Cc header, we set a higher bar for content.
	r.reason = reasonJunkContent
	var thresholdRemark string
	if suspiciousIPrevFail && threshold > 0.25 {
		threshold = 0.25
		log.Info("setting junk threshold due to iprev fail", slog.Float64("threshold", threshold))
		r.reason = reasonJunkContentStrict
		thresholdRemark = " (stricter due to reverse ip mismatch)"
	} else if !d.tls && threshold > 0.25 {
		threshold = 0.25
		log.Info("setting junk threshold due to plaintext smtp", slog.Float64("threshold", threshold))
		r.reason = reasonJunkContentStrict
		thresholdRemark = " (stricter due to missing tls)"
	} else if (rs == nil || !rs.IsForward) && threshold > 0.25 && !rcptToMatch(d.msgTo) && !rcptToMatch(d.msgCc) {
		// A common theme in junk messages is your recipient address not being in the To/Cc
		// headers. We may be in Bcc, but that's unusual for first-time senders. Some
		// providers (e.g. gmail) does not DKIM-sign Bcc headers, so junk messages can be
		// sent with matching Bcc headers. We don't get here for known senders.
		threshold = 0.25
		log.Info("setting junk threshold due to smtp rcpt to and message to/cc address mismatch", slog.Float64("threshold", threshold))
		r.reason = reasonJunkContentStrict
		thresholdRemark = " (stricter due to recipient address not in to/cc header)"
	}
	r.accept = result.Probability <= threshold || (!result.Significant && !suspiciousIPrevFail)
	r.subjectpass = result.Probability < threshold-0.2
	log.Info("content analyzed",
		slog.Bool("accept", r.accept),
		slog.Float64("contentprob", result.Probability),
		slog.Bool("contentsignificant", result.Significant),
		slog.Bool("subjectpass", r.subjectpass))

	verdict := "junk"
	if r.accept {
		verdict = "not junk"
	}
	if !result.Significant {
		verdict += " (not significant)"
	}
	r.text = fmt.Sprintf("content: %s, spamscore %.2f, threshold %.2f%s (ham words: %s), (spam words: %s)", verdict, result.Probability, threshold, thresholdRemark, wordScores(result.Hams, d.smtputf8), wordScores(result.Spams, d.smtputf8))
	return r, nil
}

// wordScores formats words with their score for the reason header. Words are cut:
// the sender chooses them, and they can be 32 KB each.
func wordScores(l []junk.WordScore, smtputf8 bool) string {
	var b strings.Builder
	for i, w := range l {
		if i > 0 {
			b.WriteString(", ")
		}
		word := w.Word
		if !smtputf8 && !isASCII(word) {
			word = "(non-ascii)"
		} else if len(word) > 100 {
			word = strings.ToValidUTF8(word[:100], "") + "..."
		}
		fmt.Fprintf(&b, "%s %.3f", word, w.Score)
	}
	return b.String()
}

// dnsblListed returns whether the remote IP is in the DNS block list.
func dnsblListed(ctx context.Context, log mlog.Log, resolver dns.Resolver, zone dns.Domain, d delivery) bool {
	dnsblctx, dnsblcancel := context.WithTimeout(ctx, 30*time.Second)
	defer dnsblcancel()
	if !checkDNSBLHealth(dnsblctx, log, resolver, zone) {
		log.Info("dnsbl not healthy, skipping", slog.Any("zone", zone))
		return false
	}

	status, expl, err := dnsbl.Lookup(dnsblctx, log.Logger, resolver, zone, net.ParseIP(d.m.RemoteIP))
	dnsblcancel()
	if status == dnsbl.StatusFail {
		log.Info("rejecting due to listing in dnsbl", slog.Any("zone", zone), slog.String("explanation", expl))
		return true
	} else if err != nil {
		log.Infox("dnsbl lookup", err, slog.Any("zone", zone), slog.Any("status", status))
	}
	return false
}

func isASCII(s string) bool {
	for _, b := range []byte(s) {
		if b >= 0x80 {
			return false
		}
	}
	return true
}
