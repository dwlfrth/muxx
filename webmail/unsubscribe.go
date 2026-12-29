package webmail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/dwlfrth/muxx/dkim"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxvar"
	"github.com/dwlfrth/muxx/queue"
)

// parseUnsubscribe returns how to unsubscribe, or nil if the headers don't say.
func parseUnsubscribe(h textproto.MIMEHeader) *Unsubscribe {
	// With a second header, added in transit, it isn't clear which one was signed.
	l := h.Values("List-Unsubscribe")
	if len(l) != 1 {
		return nil
	}
	var r Unsubscribe
	for _, s := range parseListURLs(l[0]) {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		if r.URL == "" && u.Scheme == "https" && u.Host != "" {
			r.URL = u.String()
		} else if r.Mailto == "" && u.Scheme == "mailto" && u.Opaque != "" {
			// The webmail cannot compose to an address with bad percent-encoding.
			if _, err := url.PathUnescape(u.Opaque); err == nil {
				r.Mailto = u.String()
			}
		}
	}
	if r.URL == "" && r.Mailto == "" {
		return nil
	}
	// ../rfc/8058:183
	post := h.Values("List-Unsubscribe-Post")
	r.OneClick = r.URL != "" && len(post) == 1 && strings.EqualFold(strings.TrimSpace(post[0]), "List-Unsubscribe=One-Click")
	return &r
}

// unsubscribeClient is for requests to URLs chosen by senders: it only connects to
// addresses on the internet, checked after DNS, when connecting. It has no cookies,
// and does not follow redirects. ../rfc/8058:216
var unsubscribeClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Control: func(network, address string, c syscall.RawConn) error {
				ap, err := netip.ParseAddrPort(address)
				if err != nil {
					return err
				}
				if queue.InternalAddr(ap.Addr()) {
					return errors.New("connection to internal address refused")
				}
				return nil
			},
		}).DialContext,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// unsubscribeOneClick makes the one-click unsubscribe request for a message, if both
// headers for it are covered by a valid DKIM signature. ../rfc/8058:253
func unsubscribeOneClick(ctx context.Context, log mlog.Log, resolver dns.Resolver, client *http.Client, msg io.ReaderAt) error {
	p, err := message.Parse(log.Logger, false, msg)
	if err != nil {
		return fmt.Errorf("parsing message: %v", err)
	}
	h, err := p.Header()
	if err != nil {
		return fmt.Errorf("parsing headers: %v", err)
	}
	unsub := parseUnsubscribe(h)
	if unsub == nil || !unsub.OneClick {
		return errors.New("message has no one-click unsubscribe")
	}

	results, err := dkim.Verify(ctx, log.Logger, resolver, true, dkim.DefaultPolicy, msg, false)
	if err != nil {
		return fmt.Errorf("verifying dkim signatures: %v", err)
	}
	signed := slices.ContainsFunc(results, func(r dkim.Result) bool {
		covers := func(name string) bool {
			return slices.ContainsFunc(r.Sig.SignedHeaders, func(s string) bool { return strings.EqualFold(s, name) })
		}
		return r.Status == dkim.StatusPass && covers("List-Unsubscribe") && covers("List-Unsubscribe-Post")
	})
	if !signed {
		return errors.New("no valid dkim signature for the unsubscribe headers")
	}

	req, err := http.NewRequestWithContext(ctx, "POST", unsub.URL, strings.NewReader("List-Unsubscribe=One-Click"))
	if err != nil {
		return fmt.Errorf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", moxvar.ProductName())
	resp, err := client.Do(req)
	if err != nil {
		// Without the URL, which identifies the user.
		if uerr, ok := errors.AsType[*url.Error](err); ok {
			err = uerr.Err
		}
		return fmt.Errorf("http request: %v", err)
	}
	err = resp.Body.Close()
	log.Check(err, "closing response body")
	log.Debug("one-click unsubscribe", slog.Int("statuscode", resp.StatusCode))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("response status %d", resp.StatusCode)
	}
	return nil
}
