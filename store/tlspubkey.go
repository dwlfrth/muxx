package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/smtp"
)

// TLSPublicKey is a public key for use with TLS client authentication based on the
// public key of the certificate.
type TLSPublicKey struct {
	// Raw-url-base64-encoded Subject Public Key Info of certificate.
	Fingerprint string
	Created     time.Time `bstore:"nonzero,default now"`
	Type        string    // E.g. "rsa-2048", "ecdsa-p256", "ed25519"

	// Descriptive name to identify the key, e.g. the device where key is used.
	Name string `bstore:"nonzero"`

	// If set, new immediate authenticated TLS connections are not moved to
	// "authenticated" state. For clients that don't understand it, and will try an
	// authenticate command anyway.
	NoIMAPPreauth bool

	CertDER      []byte `bstore:"nonzero"`
	Account      string `bstore:"nonzero"` // Key authenticates this account.
	LoginAddress string `bstore:"nonzero"` // Must belong to account.
}

// ParseTLSPublicKeyCert parses a certificate, preparing a TLSPublicKey for
// insertion into the database. Caller must set fields that are not in the
// certificat, such as Account and LoginAddress.
func ParseTLSPublicKeyCert(certDER []byte) (TLSPublicKey, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return TLSPublicKey{}, fmt.Errorf("parsing certificate: %v", err)
	}
	name := cert.Subject.CommonName
	if name == "" && cert.SerialNumber != nil {
		name = fmt.Sprintf("serial %x", cert.SerialNumber.Bytes())
	}

	var typ string
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		if bits < 2048 {
			return TLSPublicKey{}, fmt.Errorf("rsa keys smaller than 2048 bits not accepted")
		}
		typ = "rsa-" + fmt.Sprintf("%d", bits)
	case *ecdsa.PublicKey:
		typ = "ecdsa-" + strings.ReplaceAll(strings.ToLower(k.Params().Name), "-", "")
	case ed25519.PublicKey:
		typ = "ed25519"
	default:
		return TLSPublicKey{}, fmt.Errorf("public key type %T not implemented", cert.PublicKey)
	}

	return TLSPublicKey{Fingerprint: tlsPublicKeyFingerprint(cert), Type: typ, Name: name, CertDER: certDER}, nil
}

// TLSPublicKeyList returns tls public keys. If accountOpt is empty, keys for all
// accounts are returned.
func TLSPublicKeyList(ctx context.Context, accountOpt string) ([]TLSPublicKey, error) {
	q := bstore.QueryDB[TLSPublicKey](ctx, AuthDB)
	if accountOpt != "" {
		q.FilterNonzero(TLSPublicKey{Account: accountOpt})
	}
	return q.List()
}

// TLSPublicKeyGet retrieves a single tls public key by fingerprint.
// If absent, bstore.ErrAbsent is returned.
func TLSPublicKeyGet(ctx context.Context, fingerprint string) (TLSPublicKey, error) {
	pubKey := TLSPublicKey{Fingerprint: fingerprint}
	err := AuthDB.Get(ctx, &pubKey)
	return pubKey, err
}

func tlsPublicKeyFingerprint(cert *x509.Certificate) string {
	buf := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

// OpenTLSPublicKey opens the account that the public key of a TLS client
// certificate logs in to, and fills in la. Only call it after the TLS handshake:
// before, the client has not proven it has the private key.
//
// An account with its login disabled is only opened if disabledOK returns true for
// the key: the caller must then check for it when the login is used.
func OpenTLSPublicKey(log mlog.Log, cert *x509.Certificate, disabledOK func(TLSPublicKey) bool, la *LoginAttempt) (*Account, TLSPublicKey, error) {
	fp := tlsPublicKeyFingerprint(cert)
	la.TLSPubKeyFingerprint = fp
	pubKey, err := TLSPublicKeyGet(context.TODO(), fp)
	if err != nil {
		if err == bstore.ErrAbsent {
			la.Result = AuthBadCredentials
		}
		return nil, pubKey, fmt.Errorf("looking up tls public key with fingerprint %s, subject %q, issuer %q: %w", fp, cert.Subject, cert.Issuer, err)
	}
	la.LoginAddress = pubKey.LoginAddress

	acc, accName, _, err := OpenEmail(log, pubKey.LoginAddress, !disabledOK(pubKey))
	la.AccountName = accName
	if err != nil {
		if errors.Is(err, ErrLoginDisabled) {
			la.Result = AuthLoginDisabled
		}
		return nil, pubKey, fmt.Errorf("opening account for address %s for public key %s: %w", pubKey.LoginAddress, fp, err)
	}
	if acc.Name != pubKey.Account {
		err := fmt.Errorf("tls client public key %s is for account %s, but email address %s is for account %s", fp, pubKey.Account, pubKey.LoginAddress, acc.Name)
		log.Check(acc.Close(), "close account")
		return nil, pubKey, err
	}
	la.Result = AuthSuccess
	return acc, pubKey, nil
}

// TLSPublicKeyAdd adds a new tls public key.
//
// Caller is responsible for checking the account and email address are valid.
func TLSPublicKeyAdd(ctx context.Context, pubKey *TLSPublicKey) error {
	if err := checkTLSPublicKeyAddress(pubKey.LoginAddress); err != nil {
		return err
	}
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		// Keys of all accounts share the database, and there was no limit.
		n, err := bstore.QueryTx[TLSPublicKey](tx).FilterNonzero(TLSPublicKey{Account: pubKey.Account}).Count()
		if err != nil {
			return err
		} else if n >= TLSPublicKeysMax {
			return fmt.Errorf("%w: at most %d tls public keys per account", ErrTLSPublicKeyLimit, TLSPublicKeysMax)
		}
		return tx.Insert(pubKey)
	})
}

// TLSPublicKeysMax is the maximum number of TLS public keys per account.
const TLSPublicKeysMax = 100

// ErrTLSPublicKeyLimit is returned by TLSPublicKeyAdd past TLSPublicKeysMax.
var ErrTLSPublicKeyLimit = errors.New("tls public key limit")

// TLSPublicKeyUpdate updates an existing tls public key.
//
// Caller is responsible for checking the account and email address are valid.
func TLSPublicKeyUpdate(ctx context.Context, pubKey *TLSPublicKey) error {
	if err := checkTLSPublicKeyAddress(pubKey.LoginAddress); err != nil {
		return err
	}
	return AuthDB.Update(ctx, pubKey)
}

func checkTLSPublicKeyAddress(addr string) error {
	a, err := smtp.ParseAddress(addr)
	if err != nil {
		return fmt.Errorf("parsing login address %q: %v", addr, err)
	}
	if a.String() != addr {
		return fmt.Errorf("login address %q must be specified in canonical form %q", addr, a.String())
	}
	return nil
}

// TLSPublicKeyRemove removes a tls public key, and closes the connections logged
// in with it.
func TLSPublicKeyRemove(ctx context.Context, fingerprint string) error {
	k := TLSPublicKey{Fingerprint: fingerprint}
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		if err := tx.Get(&k); err != nil {
			return err
		}
		return tx.Delete(&k)
	})
	if err == nil {
		liveLoginsEnd(k.Account, func(l *liveLogin) bool { return l.tlsKey == fingerprint })
	}
	return err
}

// tlsPublicKeyRemoveForAccount removes all tls public keys for an account.
func tlsPublicKeyRemoveForAccount(tx *bstore.Tx, account string) error {
	q := bstore.QueryTx[TLSPublicKey](tx)
	q.FilterNonzero(TLSPublicKey{Account: account})
	_, err := q.Delete()
	return err
}
