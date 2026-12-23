package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mlog"
)

// Protocols a password is checked for. App passwords can be limited to some of
// them, and are never accepted for web logins.
const (
	ProtocolIMAP   = "imap"
	ProtocolSMTP   = "smtp" // Submission.
	ProtocolWebAPI = "webapi"
	ProtocolWeb    = "web" // Webmail and account pages.
)

// AppPassword is a server-generated password for one device or application,
// limited to some protocols, removable on its own. Like Google's and Apple's,
// it is 16 lowercase letters, shown as xxxx-xxxx-xxxx-xxxx.
type AppPassword struct {
	ID       int64
	Name     string    `bstore:"nonzero"` // E.g. the device it is used on.
	Created  time.Time `bstore:"nonzero,default now"`
	LastUsed time.Time // Updated at most once per appPasswordUsedInterval.

	IMAP   bool
	SMTP   bool
	WebAPI bool

	// SHA-256 of the 16 letters. A fast hash suffices for a random password of 75
	// bits.
	Hash []byte `json:"-"`

	// Salted passwords for SCRAM, which muxx no longer offers. Always empty, see
	// clearDerivedSecrets. They stay, so the database format is unchanged.
	SCRAMSHA1   [][]byte `json:"-"`
	SCRAMSHA256 [][]byte `json:"-"`

	Connections int `bstore:"-"` // Open IMAP and SMTP connections logged in with it, set by AppPasswordList.
}

const appPasswordUsedInterval = time.Hour

func (ap AppPassword) allows(protocol string) bool {
	switch protocol {
	case ProtocolIMAP:
		return ap.IMAP
	case ProtocolSMTP:
		return ap.SMTP
	case ProtocolWebAPI:
		return ap.WebAPI
	}
	return false
}

// Limits on app passwords: each login with what may be one reads all of the
// account's, and there was no limit.
const (
	appPasswordsMax    = 100
	appPasswordNameMax = 256
)

// ErrAppPasswordLimit is returned by AppPasswordAdd past a limit.
var ErrAppPasswordLimit = errors.New("app password limit")

func appPasswordHash(letters string) []byte {
	h := sha256.Sum256([]byte(letters))
	return h[:]
}

func appPasswordFormat(letters string) string {
	return letters[0:4] + "-" + letters[4:8] + "-" + letters[8:12] + "-" + letters[12:16]
}

// AppPasswordAdd generates a new app password and returns it in its shown form.
// It is only stored in derived form, so this is the only time it is available.
func (a *Account) AppPasswordAdd(ctx context.Context, log mlog.Log, ap *AppPassword) (string, error) {
	if !ap.IMAP && !ap.SMTP && !ap.WebAPI {
		return "", errors.New("app password must allow at least one of imap, smtp and webapi")
	}
	if len(ap.Name) > appPasswordNameMax {
		return "", fmt.Errorf("%w: name longer than %d bytes", ErrAppPasswordLimit, appPasswordNameMax)
	}

	letters, err := randomLetters(16)
	if err != nil {
		return "", fmt.Errorf("generating password: %v", err)
	}
	shown := appPasswordFormat(letters)

	err = a.DB.Write(ctx, func(tx *bstore.Tx) error {
		if n, err := bstore.QueryTx[AppPassword](tx).Count(); err != nil {
			return err
		} else if n >= appPasswordsMax {
			return fmt.Errorf("%w: at most %d app passwords", ErrAppPasswordLimit, appPasswordsMax)
		}
		ap.ID = 0
		ap.Created = time.Time{}
		ap.LastUsed = time.Time{}
		ap.Hash = appPasswordHash(letters)
		ap.SCRAMSHA1, ap.SCRAMSHA256 = nil, nil
		return tx.Insert(ap)
	})
	if err != nil {
		return "", err
	}
	log.Info("app password added", slog.String("account", a.Name), slog.String("name", ap.Name))
	return shown, nil
}

// AppPasswordList returns the app passwords of the account, with their number of
// open connections.
func (a *Account) AppPasswordList(ctx context.Context) ([]AppPassword, error) {
	l, err := bstore.QueryDB[AppPassword](ctx, a.DB).SortAsc("ID").List()
	if err == nil {
		conns := liveAppPasswordConnections(a.Name)
		for i := range l {
			l[i].Connections = conns[l[i].ID]
		}
	}
	return l, err
}

// AppPasswordRemove removes an app password, and closes the connections logged
// in with it.
func (a *Account) AppPasswordRemove(ctx context.Context, log mlog.Log, id int64) error {
	err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
		return tx.Delete(&AppPassword{ID: id})
	})
	if err == nil {
		log.Info("app password removed", slog.String("account", a.Name), slog.Int64("id", id))
		liveLoginsEnd(a.Name, func(l *liveLogin) bool { return l.appPassword == id })
	}
	return err
}

// AppPasswordRemoveAll removes all app passwords of the account, and closes the
// connections logged in with them.
func (a *Account) AppPasswordRemoveAll(ctx context.Context, log mlog.Log) error {
	var n int
	err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
		var err error
		n, err = bstore.QueryTx[AppPassword](tx).Delete()
		return err
	})
	if err == nil {
		log.Info("app passwords removed", slog.String("account", a.Name), slog.Int("count", n))
		liveLoginsEnd(a.Name, func(l *liveLogin) bool { return l.appPassword != 0 })
	}
	return err
}

// appPasswordCheck returns the ID of the account's app password that password
// is, if it allows protocol, and 0 otherwise.
func (a *Account) appPasswordCheck(ctx context.Context, log mlog.Log, password, protocol string) (int64, error) {
	letters := normalizeLetters(password, 16)
	if letters == "" {
		return 0, nil
	}
	h := appPasswordHash(letters)
	aps, err := bstore.QueryDB[AppPassword](ctx, a.DB).List()
	if err != nil {
		return 0, fmt.Errorf("listing app passwords: %v", err)
	}
	for _, ap := range aps {
		if subtle.ConstantTimeCompare(ap.Hash, h) == 1 {
			if !ap.allows(protocol) {
				return 0, nil
			}
			a.appPasswordUsed(ctx, log, ap)
			return ap.ID, nil
		}
	}
	return 0, nil
}

func (a *Account) appPasswordUsed(ctx context.Context, log mlog.Log, ap AppPassword) {
	if time.Since(ap.LastUsed) < appPasswordUsedInterval {
		return
	}
	// Errors are not fatal: the login itself succeeded.
	err := a.DB.Write(ctx, func(tx *bstore.Tx) error {
		_, err := bstore.QueryTx[AppPassword](tx).FilterID(ap.ID).UpdateField("LastUsed", time.Now())
		return err
	})
	log.Check(err, "updating app password last used", slog.String("account", a.Name))
}

// clearDerivedSecrets empties the CRAM-MD5 and SCRAM secrets of the account
// password and app passwords, stored by mox and earlier muxx versions. muxx
// offers neither mechanism, and the CRAM-MD5 secret alone is enough to log in.
func clearDerivedSecrets(tx *bstore.Tx) error {
	pw, err := bstore.QueryTx[Password](tx).Get()
	if err != nil && err != bstore.ErrAbsent {
		return err
	}
	if err == nil && (pw.CRAMMD5.Ipad != nil || len(pw.SCRAMSHA1.Salt) > 0 || len(pw.SCRAMSHA256.Salt) > 0) {
		pw.CRAMMD5, pw.SCRAMSHA1, pw.SCRAMSHA256 = CRAMMD5{}, SCRAM{}, SCRAM{}
		if err := tx.Update(&pw); err != nil {
			return fmt.Errorf("updating password: %v", err)
		}
	}
	aps, err := bstore.QueryTx[AppPassword](tx).List()
	if err != nil {
		return fmt.Errorf("listing app passwords: %v", err)
	}
	for _, ap := range aps {
		if ap.SCRAMSHA1 != nil || ap.SCRAMSHA256 != nil {
			ap.SCRAMSHA1, ap.SCRAMSHA256 = nil, nil
			if err := tx.Update(&ap); err != nil {
				return fmt.Errorf("updating app password: %v", err)
			}
		}
	}
	return nil
}
