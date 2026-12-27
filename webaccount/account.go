// Package webaccount provides a web app for users to view and change their account
// settings, and to import/export email.
package webaccount

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	_ "embed"

	"github.com/mjl-/bstore"
	"github.com/mjl-/sherpa"
	"github.com/mjl-/sherpadoc"
	"github.com/mjl-/sherpaprom"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/moxvar"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/webapi"
	"github.com/dwlfrth/muxx/webauth"
	"github.com/dwlfrth/muxx/webhook"
	"github.com/dwlfrth/muxx/webops"
)

var pkglog = mlog.New("webaccount", nil)

//go:embed api.json
var accountapiJSON []byte

//go:embed account.html
var accountHTML []byte

//go:embed account.js
var accountJS []byte

var webaccountFile = &mox.WebappFile{
	HTML:       accountHTML,
	JS:         accountJS,
	HTMLPath:   filepath.FromSlash("webaccount/account.html"),
	JSPath:     filepath.FromSlash("webaccount/account.js"),
	CustomStem: "webaccount",
}

var accountDoc = mustParseAPI("account", accountapiJSON)

func mustParseAPI(api string, buf []byte) (doc sherpadoc.Section) {
	err := json.Unmarshal(buf, &doc)
	if err != nil {
		pkglog.Fatalx("parsing webaccount api docs", err, slog.String("api", api))
	}
	return doc
}

var sherpaHandlerOpts *sherpa.HandlerOpts

func makeSherpaHandler(cookiePath string, isForwarded bool) (http.Handler, error) {
	return sherpa.NewHandler("/api/", moxvar.Version, Account{cookiePath, isForwarded}, &accountDoc, sherpaHandlerOpts)
}

func init() {
	collector, err := sherpaprom.NewCollector("moxaccount", nil)
	if err != nil {
		pkglog.Fatalx("creating sherpa prometheus collector", err)
	}

	sherpaHandlerOpts = &sherpa.HandlerOpts{Collector: collector, AdjustFunctionNames: "none", NoCORS: true}
	// Just to validate.
	_, err = makeSherpaHandler("", false)
	if err != nil {
		pkglog.Fatalx("sherpa handler", err)
	}

	mox.NewWebaccountHandler = func(basePath string, isForwarded bool) http.Handler {
		return http.HandlerFunc(Handler(basePath, isForwarded))
	}
}

// Handler returns a handler for the webaccount endpoints, customized for the
// cookiePath.
func Handler(cookiePath string, isForwarded bool) func(w http.ResponseWriter, r *http.Request) {
	sh, err := makeSherpaHandler(cookiePath, isForwarded)
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil {
			http.Error(w, "500 - internal server error - cannot handle requests", http.StatusInternalServerError)
			return
		}
		if webauth.OIDCHandle(webauth.Accounts, "webaccount", cookiePath, isForwarded, w, r) {
			return
		}
		handle(sh, isForwarded, w, r)
	}
}

func xcheckf(ctx context.Context, err error, format string, args ...any) {
	webauth.Checkf(ctx, pkglog, err, format, args...)
}

func xcheckuserf(ctx context.Context, err error, format string, args ...any) {
	webauth.Checkuserf(ctx, pkglog, err, format, args...)
}

// Account exports web API functions for the account web interface. All its
// methods are exported under api/. Function calls require valid HTTP
// Authentication credentials of a user.
type Account struct {
	cookiePath  string // From listener, for setting authentication cookies.
	isForwarded bool   // From listener, whether we look at X-Forwarded-* headers.
}

func handle(apiHandler http.Handler, isForwarded bool, w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), mlog.CidKey, mox.Cid())
	log := pkglog.WithContext(ctx).With(slog.String("userauth", ""))

	// Without authentication. The token is unguessable.
	if r.URL.Path == "/importprogress" {
		if r.Method != "GET" {
			http.Error(w, "405 - method not allowed - get required", http.StatusMethodNotAllowed)
			return
		}

		q := r.URL.Query()
		token := q.Get("token")
		if token == "" {
			http.Error(w, "400 - bad request - missing token", http.StatusBadRequest)
			return
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			log.Error("internal error: ResponseWriter not a http.Flusher")
			http.Error(w, "500 - internal error - cannot access underlying connection", 500)
			return
		}

		l := importListener{token, make(chan importEvent, 100), make(chan []byte, 1)}
		importers.Register <- &l
		state := <-l.Register
		if state == nil {
			http.Error(w, "400 - bad request - unknown token, import may have finished more than a minute ago", http.StatusBadRequest)
			return
		}
		defer func() {
			importers.Unregister <- &l
		}()

		h := w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		_, err := w.Write(state)
		if err != nil {
			return
		}
		flusher.Flush()

		cctx := r.Context()
		for {
			select {
			case e := <-l.Events:
				_, err := w.Write(e.SSEMsg)
				flusher.Flush()
				if err != nil {
					return
				}

			case <-cctx.Done():
				return
			}
		}
	}

	// HTML/JS can be retrieved without authentication.
	if r.URL.Path == "/" {
		switch r.Method {
		case "GET", "HEAD":
			webaccountFile.Serve(ctx, log, w, r)
		default:
			http.Error(w, "405 - method not allowed - use get", http.StatusMethodNotAllowed)
		}
		return
	} else if r.URL.Path == "/licenses.txt" {
		switch r.Method {
		case "GET", "HEAD":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			mox.LicensesWrite(w)
		default:
			http.Error(w, "405 - method not allowed - use get", http.StatusMethodNotAllowed)
		}
		return
	}

	isAPI := strings.HasPrefix(r.URL.Path, "/api/")
	// Only allow POST for calls, they will not work cross-domain without CORS.
	if isAPI && r.URL.Path != "/api/" && r.Method != "POST" {
		http.Error(w, "405 - method not allowed - use post", http.StatusMethodNotAllowed)
		return
	}

	var loginAddress, accName string
	var sessionToken store.SessionToken
	// All other URLs, except the login endpoint require some authentication.
	if !webauth.PreLogin(log, w, r) {
		var ok bool
		isExport := r.URL.Path == "/export"
		requireCSRF := isAPI || r.URL.Path == "/import" || isExport
		accName, sessionToken, loginAddress, ok = webauth.Check(ctx, log, webauth.Accounts, "webaccount", isForwarded, w, r, isAPI, requireCSRF, isExport)
		if !ok {
			// Response has been written already.
			return
		}
	}

	if isAPI {
		// No call needs more, and the API reads a request into memory: it took any size.
		// Imports are uploaded to /import.
		r.Body = http.MaxBytesReader(w, r.Body, apiMaxBody)
		reqInfo := requestInfo{loginAddress, accName, sessionToken, w, r}
		ctx = context.WithValue(ctx, requestInfoCtxKey, reqInfo)
		apiHandler.ServeHTTP(w, r.WithContext(ctx))
		return
	}

	switch r.URL.Path {
	case "/export":
		webops.Export(log, accName, w, r)

	case "/import":
		if r.Method != "POST" {
			http.Error(w, "405 - method not allowed - post required", http.StatusMethodNotAllowed)
			return
		}

		// Messages are checked against the quota one by one while importing, after the
		// upload, which is stored twice in temporary files. An upload larger than the
		// whole quota cannot fit and would only fill the disk.
		acc, err := store.OpenAccount(log, accName, false)
		if err != nil {
			http.Error(w, "500 - internal server error - "+err.Error(), http.StatusInternalServerError)
			return
		}
		quota := acc.QuotaMessageSize()
		err = acc.Close()
		log.Check(err, "closing account")
		if quota > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, quota+1024*1024) // Some room for the form around the file.
		}

		// The HTTP server only removes them for the original request, not for this copy.
		defer func() {
			if r.MultipartForm != nil {
				err := r.MultipartForm.RemoveAll()
				log.Check(err, "removing temporary files of upload")
			}
		}()
		f, _, err := r.FormFile("file")
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.Is(err, http.ErrMissingFile) {
				http.Error(w, "400 - bad request - missing file", http.StatusBadRequest)
			} else if errors.As(err, &maxErr) {
				http.Error(w, fmt.Sprintf("400 - bad request - upload larger than account quota of %d bytes", quota), http.StatusBadRequest)
			} else {
				http.Error(w, "500 - internal server error - "+err.Error(), http.StatusInternalServerError)
			}
			return
		}
		defer func() {
			err := f.Close()
			log.Check(err, "closing form file")
		}()
		skipMailboxPrefix := r.FormValue("skipMailboxPrefix")
		tmpf, err := os.CreateTemp("", "mox-import")
		if err != nil {
			http.Error(w, "500 - internal server error - "+err.Error(), http.StatusInternalServerError)
			return
		}
		defer func() {
			if tmpf != nil {
				store.CloseRemoveTempFile(log, tmpf, "upload")
			}
		}()
		if _, err := io.Copy(tmpf, f); err != nil {
			log.Errorx("copying import to temporary file", err)
			http.Error(w, "500 - internal server error - "+err.Error(), http.StatusInternalServerError)
			return
		}
		token, isUserError, err := importStart(log, accName, tmpf, skipMailboxPrefix)
		if err != nil {
			log.Errorx("starting import", err, slog.Bool("usererror", isUserError))
			if isUserError {
				http.Error(w, "400 - bad request - "+err.Error(), http.StatusBadRequest)
			} else {
				http.Error(w, "500 - internal server error - "+err.Error(), http.StatusInternalServerError)
			}
			return
		}
		tmpf = nil // importStart is now responsible for cleanup.

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ImportProgress{Token: token})

	default:
		http.NotFound(w, r)
	}
}

// ImportProgress is returned after uploading a file to import.
type ImportProgress struct {
	// For fetching progress, or cancelling an import.
	Token string
}

// apiMaxBody is the maximum size of a request to the API, after login.
const apiMaxBody = 1 << 20

type ctxKey string

var requestInfoCtxKey ctxKey = "requestInfo"

type requestInfo struct {
	LoginAddress string
	AccountName  string
	SessionToken store.SessionToken
	Response     http.ResponseWriter
	Request      *http.Request // For Proto and TLS connection state during message submit.
}

// LoginOIDCEnabled returns whether login through single sign-on is available,
// at oidc/login.
func (Account) LoginOIDCEnabled(ctx context.Context) bool {
	return webauth.OIDCEnabled()
}

// LoginPrep returns a login token, and also sets it as cookie. Both must be
// present in the call to Login.
func (w Account) LoginPrep(ctx context.Context) string {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	var data [8]byte
	cryptorand.Read(data[:])
	loginToken := base64.RawURLEncoding.EncodeToString(data[:])

	webauth.LoginPrep(ctx, log, "webaccount", w.cookiePath, w.isForwarded, reqInfo.Response, reqInfo.Request, loginToken)

	return loginToken
}

// Login returns a session token for the credentials, or fails with error code
// "user:badLogin". Call LoginPrep to get a loginToken. Code is the two-factor
// authentication code or a recovery code, if enabled for the account: without
// it, Login fails with error code "user:totpRequired".
func (w Account) Login(ctx context.Context, loginToken, username, password, code string) store.CSRFToken {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	csrfToken, err := webauth.Login(ctx, log, webauth.Accounts, "webaccount", w.cookiePath, w.isForwarded, reqInfo.Response, reqInfo.Request, loginToken, username, password, code)
	if _, ok := err.(*sherpa.Error); ok {
		panic(err)
	}
	xcheckf(ctx, err, "login")
	return csrfToken
}

// Logout invalidates the session token.
func (w Account) Logout(ctx context.Context) {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	err := webauth.Logout(ctx, log, webauth.Accounts, "webaccount", w.cookiePath, w.isForwarded, reqInfo.Response, reqInfo.Request, reqInfo.AccountName, reqInfo.SessionToken)
	xcheckf(ctx, err, "logout")
}

// Version returns the version, goos and goarch.
func (Account) Version(ctx context.Context) (version, goos, goarch string) {
	return moxvar.Version, runtime.GOOS, runtime.GOARCH
}

// SetPassword saves a new password for the account, invalidating the previous
// password. Other sessions and connections of the account end.
//
// Password must be at least 8 characters.
//
// Setting a user-supplied password is not allowed if NoCustomPassword is set
// for the account.
//
// If two-factor authentication is enabled, code must be a current code or a
// recovery code. All app passwords are removed.
func (w Account) SetPassword(ctx context.Context, password, code string) {
	log := pkglog.WithContext(ctx)
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()

	accConf, _ := acc.Conf()
	if accConf.NoCustomPassword {
		xcheckuserf(ctx, errors.New("custom password not allowed"), "setting password")
	}
	xsetPassword(ctx, w.isForwarded, acc, password, code)
}

// xsetPassword sets the password, keeping only the current session.
func xsetPassword(ctx context.Context, isForwarded bool, acc *store.Account, password, code string) {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	xtotpVerify(ctx, isForwarded, acc, code)

	// Retrieve session, resetting password invalidates it.
	ls, err := store.SessionUse(ctx, log, reqInfo.AccountName, reqInfo.SessionToken, "")
	xcheckf(ctx, err, "get session")

	err = acc.SetPassword(log, password)
	xcheckf(ctx, err, "setting password")

	// Session has been invalidated. Add it again.
	err = store.SessionAddToken(ctx, log, &ls)
	xcheckf(ctx, err, "restoring session after password reset")
}

// GeneratePassword sets a new randomly generated password for the current
// account, as SetPassword does, with the same code.
func (w Account) GeneratePassword(ctx context.Context, code string) (password string) {
	log := pkglog.WithContext(ctx)
	acc := xopenAccount(ctx)
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()

	password = mox.GeneratePassword()
	xsetPassword(ctx, w.isForwarded, acc, password, code)
	return password
}

// Account returns information about the account.
// StorageUsed is the sum of the sizes of all messages, in bytes.
// StorageLimit is the maximum storage that can be used, or 0 if there is no limit.
func (Account) Account(ctx context.Context) (account config.Account, storageUsed, storageLimit int64, suppressions []webapi.Suppression) {
	log := pkglog.WithContext(ctx)
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	acc, err := store.OpenAccount(log, reqInfo.AccountName, false)
	xcheckf(ctx, err, "open account")
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()

	var accConf config.Account
	acc.WithRLock(func() {
		accConf, _ = acc.Conf()

		storageLimit = acc.QuotaMessageSize()
		err := acc.DB.Read(ctx, func(tx *bstore.Tx) error {
			du := store.DiskUsage{ID: 1}
			err := tx.Get(&du)
			storageUsed = du.MessageSize
			return err
		})
		xcheckf(ctx, err, "get disk usage")
	})

	suppressions, err = queue.SuppressionList(ctx, reqInfo.AccountName)
	xcheckf(ctx, err, "list suppressions")

	return accConf, storageUsed, storageLimit, suppressions
}

// AccountSaveFullName saves the full name (used as display name in email messages)
// for the account.
func (Account) AccountSaveFullName(ctx context.Context, fullName string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		acc.FullName = fullName
	})
	xcheckf(ctx, err, "saving account full name")
}

// DestinationSave updates a destination.
// OldDest is compared against the current destination. If it does not match, an
// error is returned. Otherwise newDest is saved and the configuration reloaded.
func (Account) DestinationSave(ctx context.Context, destName string, oldDest, newDest config.Destination) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	err := admin.AccountSave(ctx, reqInfo.AccountName, func(conf *config.Account) {
		curDest, ok := conf.Destinations[destName]
		if !ok {
			xcheckuserf(ctx, errors.New("not found"), "looking up destination")
		}
		if !curDest.Equal(oldDest) {
			xcheckuserf(ctx, errors.New("modified"), "checking stored destination")
		}

		conf.Destinations[destName] = newDest
	})
	xcheckf(ctx, err, "saving destination")
}

// ImportAbort aborts an import that is in progress. If the import exists and isn't
// finished, no changes will have been made by the import.
func (Account) ImportAbort(ctx context.Context, importToken string) error {
	req := importAbortRequest{importToken, make(chan error)}
	importers.Abort <- req
	return <-req.Response
}

// Types exposes types not used in API method signatures, such as the import form upload.
func (Account) Types() (importProgress ImportProgress) {
	return
}

// SuppressionList lists the addresses on the suppression list of this account.
func (Account) SuppressionList(ctx context.Context) (suppressions []webapi.Suppression) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	l, err := queue.SuppressionList(ctx, reqInfo.AccountName)
	xcheckf(ctx, err, "list suppressions")
	return l
}

// SuppressionAdd adds an email address to the suppression list.
func (Account) SuppressionAdd(ctx context.Context, address string, manual bool, reason string) (suppression webapi.Suppression) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	addr, err := smtp.ParseAddress(address)
	xcheckuserf(ctx, err, "parsing address")
	sup := webapi.Suppression{
		Account: reqInfo.AccountName,
		Manual:  manual,
		Reason:  reason,
	}
	err = queue.SuppressionAdd(ctx, addr.Path(), &sup)
	if err != nil && errors.Is(err, bstore.ErrUnique) {
		xcheckuserf(ctx, err, "add suppression")
	}
	xcheckf(ctx, err, "add suppression")
	return sup
}

// SuppressionRemove removes the email address from the suppression list.
func (Account) SuppressionRemove(ctx context.Context, address string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	addr, err := smtp.ParseAddress(address)
	xcheckuserf(ctx, err, "parsing address")
	err = queue.SuppressionRemove(ctx, reqInfo.AccountName, addr.Path())
	if err != nil && err == bstore.ErrAbsent {
		xcheckuserf(ctx, err, "remove suppression")
	}
	xcheckf(ctx, err, "remove suppression")
}

// OutgoingWebhookSave saves a new webhook url for outgoing deliveries. If url
// is empty, the webhook is disabled. If authorization is non-empty it is used for
// the Authorization header in HTTP requests. Events specifies the outgoing events
// to be delivered, or all if empty/nil.
func (Account) OutgoingWebhookSave(ctx context.Context, url, authorization string, events []string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		if url == "" {
			acc.OutgoingWebhook = nil
		} else {
			acc.OutgoingWebhook = &config.OutgoingWebhook{URL: url, Authorization: authorization, Events: events}
		}
	})
	xcheckf(ctx, err, "saving account outgoing webhook")
}

// OutgoingWebhookTest makes a test webhook call to urlStr, with optional
// authorization. If the HTTP request is made this call will succeed also for
// non-2xx HTTP status codes.
func (Account) OutgoingWebhookTest(ctx context.Context, urlStr, authorization string, data webhook.Outgoing) (code int, response string, errmsg string) {
	return xwebhookTest(ctx, urlStr, authorization, data)
}

func xwebhookTest(ctx context.Context, urlStr, authorization string, data any) (code int, response string, errmsg string) {
	log := pkglog.WithContext(ctx)

	u, err := url.Parse(urlStr)
	xcheckuserf(ctx, err, "parsing url")
	if u.Scheme != "http" && u.Scheme != "https" {
		xcheckuserf(ctx, errors.New("scheme must be http or https"), "parsing url")
	}

	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "\t")
	enc.SetEscapeHTML(false)
	err = enc.Encode(data)
	xcheckf(ctx, err, "encoding webhook data")

	code, response, err = queue.HookPost(ctx, log, 1, 1, urlStr, authorization, b.String())
	if err != nil {
		errmsg = err.Error()
	}
	// Only the host: the rest of the URL can hold credentials.
	log.Debugx("result for webhook test call", err, slog.String("host", u.Host), slog.Int("code", code))
	return code, response, errmsg
}

// IncomingWebhookSave saves a new webhook url for incoming deliveries. If url is
// empty, the webhook is disabled. If authorization is not empty, it is used in
// the Authorization header in requests.
func (Account) IncomingWebhookSave(ctx context.Context, url, authorization string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		if url == "" {
			acc.IncomingWebhook = nil
		} else {
			acc.IncomingWebhook = &config.IncomingWebhook{URL: url, Authorization: authorization}
		}
	})
	xcheckf(ctx, err, "saving account incoming webhook")
}

// IncomingWebhookTest makes a test webhook HTTP delivery request to urlStr,
// with optional authorization header. If the HTTP call is made, this function
// returns non-error regardless of HTTP status code.
func (Account) IncomingWebhookTest(ctx context.Context, urlStr, authorization string, data webhook.Incoming) (code int, response string, errmsg string) {
	return xwebhookTest(ctx, urlStr, authorization, data)
}

// FromIDLoginAddressesSave saves new login addresses to enable unique SMTP
// MAIL FROM addresses ("fromid") for deliveries from the queue.
func (Account) FromIDLoginAddressesSave(ctx context.Context, loginAddresses []string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		acc.FromIDLoginAddresses = loginAddresses
	})
	xcheckf(ctx, err, "saving account fromid login addresses")
}

// KeepRetiredPeriodsSave saves periods to save retired messages and webhooks.
func (Account) KeepRetiredPeriodsSave(ctx context.Context, keepRetiredMessagePeriod, keepRetiredWebhookPeriod time.Duration) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		acc.KeepRetiredMessagePeriod = keepRetiredMessagePeriod
		acc.KeepRetiredWebhookPeriod = keepRetiredWebhookPeriod
	})
	xcheckf(ctx, err, "saving account keep retired periods")
}

// AutomaticJunkFlagsSave saves settings for automatically marking messages as
// junk/nonjunk when moved to mailboxes matching certain regular expressions.
func (Account) AutomaticJunkFlagsSave(ctx context.Context, enabled bool, junkRegexp, neutralRegexp, notJunkRegexp string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		acc.AutomaticJunkFlags = config.AutomaticJunkFlags{
			Enabled:              enabled,
			JunkMailboxRegexp:    junkRegexp,
			NeutralMailboxRegexp: neutralRegexp,
			NotJunkMailboxRegexp: notJunkRegexp,
		}
	})
	xcheckf(ctx, err, "saving account automatic junk flags")
}

// JunkFilterSave saves junk filter settings. If junkFilter is nil, the junk filter
// is disabled. Otherwise all fields except Threegrams are stored.
func (Account) JunkFilterSave(ctx context.Context, junkFilter *config.JunkFilter) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		if junkFilter == nil {
			acc.JunkFilter = nil
			return
		}
		old := acc.JunkFilter
		acc.JunkFilter = junkFilter
		acc.JunkFilter.Params.Threegrams = false
		if old != nil {
			acc.JunkFilter.Params.Threegrams = old.Params.Threegrams
		}
	})
	xcheckf(ctx, err, "saving account junk filter settings")
}

// RejectsSave saves the RejectsMailbox and KeepRejects settings.
func (Account) RejectsSave(ctx context.Context, mailbox string, keep bool) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		acc.RejectsMailbox = mailbox
		acc.KeepRejects = keep
	})
	xcheckf(ctx, err, "saving account rejects settings")
}

// IntroboxSave saves the mailbox for messages from senders with no established
// reputation, creating it if it does not exist. The mailbox cannot be Inbox and
// must be different from RejectsMailbox. If empty, the introbox is disabled.
func (Account) IntroboxSave(ctx context.Context, mailbox string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		acc.Introbox = mailbox
	})
	xcheckf(ctx, err, "saving account introbox settings")

	if mailbox == "" {
		return
	}

	accConf, ok := mox.Conf.Account(reqInfo.AccountName)
	if !ok {
		xcheckf(ctx, fmt.Errorf("account not found after saving introbox settings"), "getting account")
	}
	mailbox = accConf.Introbox
	if mailbox == "" {
		return
	}

	log := pkglog.WithContext(ctx)
	acc, err := store.OpenAccount(log, reqInfo.AccountName, false)
	xcheckf(ctx, err, "open account")
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()

	acc.WithWLock(func() {
		var changes []store.Change
		err := acc.DB.Write(ctx, func(tx *bstore.Tx) error {
			var modseq store.ModSeq
			var err error
			_, changes, err = acc.MailboxEnsure(tx, mailbox, true, store.SpecialUse{}, &modseq)
			return err
		})
		xcheckf(ctx, err, "creating introbox mailbox")
		store.BroadcastChanges(acc, changes)
	})
}

// TLSPublicKeys returns the TLS public keys for logging in to the account with a
// client certificate.
func (Account) TLSPublicKeys(ctx context.Context) ([]store.TLSPublicKey, error) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	return store.TLSPublicKeyList(ctx, reqInfo.AccountName)
}

// TLSPublicKeyAdd adds the public key of a certificate, for logging in to the
// account as loginAddress. An empty name is replaced with the common name of the
// certificate.
func (Account) TLSPublicKeyAdd(ctx context.Context, loginAddress, name string, noIMAPPreauth bool, certPEM string) (store.TLSPublicKey, error) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)

	block, rest := pem.Decode([]byte(certPEM))
	var err error
	if block == nil {
		err = errors.New("no pem data found")
	} else if block.Type != "CERTIFICATE" {
		err = fmt.Errorf("unexpected type %q, need CERTIFICATE", block.Type)
	} else if len(rest) != 0 {
		err = errors.New("only single pem block allowed")
	}
	xcheckuserf(ctx, err, "parsing pem file")

	xcheckLoginAddress(ctx, loginAddress)

	tpk, err := store.ParseTLSPublicKeyCert(block.Bytes)
	xcheckuserf(ctx, err, "parsing certificate")
	if name != "" {
		tpk.Name = name
	}
	tpk.Account = reqInfo.AccountName
	tpk.LoginAddress = loginAddress
	tpk.NoIMAPPreauth = noIMAPPreauth
	err = store.TLSPublicKeyAdd(ctx, &tpk)
	if err != nil && (errors.Is(err, bstore.ErrUnique) || errors.Is(err, store.ErrTLSPublicKeyLimit)) {
		xcheckuserf(ctx, err, "add tls public key")
	} else {
		xcheckf(ctx, err, "add tls public key")
	}
	return tpk, nil
}

// xcheckLoginAddress fails with a user error if address is not of the account:
// logging in with it would be refused.
func xcheckLoginAddress(ctx context.Context, address string) {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	addr, err := smtp.ParseAddress(address)
	xcheckuserf(ctx, err, "parsing login address")
	if addr.String() != address {
		xcheckuserf(ctx, fmt.Errorf("must be written as %q", addr.String()), "checking login address")
	}
	accName, _, _, _, err := mox.LookupAddress(addr.Localpart, addr.Domain, false, false, false)
	if err == nil && accName != reqInfo.AccountName {
		err = mox.ErrAddressNotFound
	}
	xcheckuserf(ctx, err, "looking up login address")
}

func xtlspublickey(ctx context.Context, account string, fingerprint string) store.TLSPublicKey {
	tpk, err := store.TLSPublicKeyGet(ctx, fingerprint)
	if err == nil && tpk.Account != account {
		err = bstore.ErrAbsent
	}
	if err == bstore.ErrAbsent {
		xcheckuserf(ctx, err, "get tls public key")
	}
	xcheckf(ctx, err, "get tls public key")
	return tpk
}

// TLSPublicKeyRemove removes a TLS public key, and closes the connections logged
// in with it.
func (Account) TLSPublicKeyRemove(ctx context.Context, fingerprint string) error {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	xtlspublickey(ctx, reqInfo.AccountName, fingerprint)
	return store.TLSPublicKeyRemove(ctx, fingerprint)
}

// TLSPublicKeyUpdate changes the name, login address and NoIMAPPreauth of the TLS
// public key with the fingerprint of pubKey.
func (Account) TLSPublicKeyUpdate(ctx context.Context, pubKey store.TLSPublicKey) error {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	tpk := xtlspublickey(ctx, reqInfo.AccountName, pubKey.Fingerprint)
	xcheckLoginAddress(ctx, pubKey.LoginAddress)
	tpk.Name = pubKey.Name
	tpk.LoginAddress = pubKey.LoginAddress
	tpk.NoIMAPPreauth = pubKey.NoIMAPPreauth
	err := store.TLSPublicKeyUpdate(ctx, &tpk)
	xcheckf(ctx, err, "updating tls public key")
	return nil
}

// LoginAttempts returns recent login attempts of the account, most recent first,
// at most limit if above 0.
func (Account) LoginAttempts(ctx context.Context, limit int) []store.LoginAttempt {
	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	l, err := store.LoginAttemptList(ctx, reqInfo.AccountName, limit)
	xcheckf(ctx, err, "listing login attempts")
	return l
}

// IMAPSave saves the IMAP capabilities, in upper case, that are not offered to
// clients of the account.
func (Account) IMAPSave(ctx context.Context, capabilitiesDisabled []string) {
	// Basic check for capabilities.
	for _, s := range capabilitiesDisabled {
		if strings.ToUpper(s) != s {
			xcheckuserf(ctx, errors.New("capability must be in upper case"), "checking capabilities")
		}
		for _, c := range s {
			if c <= ' ' {
				xcheckuserf(ctx, errors.New("capability cannot contain control characters"), "checking capabilities")
			}
		}
	}

	reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
	err := admin.AccountSave(ctx, reqInfo.AccountName, func(acc *config.Account) {
		acc.IMAPCapabilitiesDisabled = capabilitiesDisabled
	})
	xcheckf(ctx, err, "saving disabled imap capabilities")
}
