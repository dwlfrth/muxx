package dkim

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/mjl-/adns"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/stub"
)

type labelRecorder map[string]bool

func (r labelRecorder) ObserveLabels(v float64, labels ...string) { r[labels[0]] = true }

// TestVerifyMetricLabels checks that signatures cannot add metric series: the
// algorithm in a signature is the sender's to choose, and each new label value is
// kept in memory until a restart.
func TestVerifyMetricLabels(t *testing.T) {
	var _ stub.HistogramVec = labelRecorder{}
	labels := labelRecorder{}
	orig := MetricVerify
	MetricVerify = labels
	defer func() { MetricVerify = orig }()

	var b strings.Builder
	for i := range 100 {
		fmt.Fprintf(&b, "DKIM-Signature: v=1; a=x%d-y; d=mox.example; s=a; h=from:subject; bh=; b=\r\n", i)
	}
	b.WriteString("DKIM-Signature: v=1; a=RSA-sha1; d=mox.example; s=a; h=subject; bh=" + base64Encode(make([]byte, 20)) + "; b=\r\n")
	b.WriteString("From: <x@mox.example>\r\n\r\ntest\r\n")
	results, err := Verify(context.Background(), pkglog.Logger, dns.MockResolver{}, false, DefaultPolicy, strings.NewReader(b.String()), false)
	if err != nil || len(results) != 101 {
		t.Fatalf("got %d results, err %v", len(results), err)
	}
	if len(labels) != 2 || !labels["other"] || !labels["rsa-sha1"] {
		t.Fatalf("got metric labels %v, expected other and rsa-sha1", labels)
	}
}

// TestSignatureLongValues checks that a signature with values that cannot be
// valid does not parse: they are added to the message in Authentication-Results.
func TestSignatureLongValues(t *testing.T) {
	long := strings.Repeat("a", 1000)
	many := strings.Repeat("a.", 500) + "a"
	for _, s := range []string{
		"a=rsa-" + long + "; d=mox.example; s=a",
		"a=" + long + "-sha256; d=mox.example; s=a",
		"a=rsa-sha256; d=mox.example; s=" + many,
		"a=rsa-sha256; d=" + many + ".example; s=a",
	} {
		h := "DKIM-Signature: v=1; " + s + "; h=from; bh=" + base64Encode(make([]byte, 32)) + "; b=\r\n"
		if _, _, err := parseSignature([]byte(h), false); err == nil {
			t.Errorf("signature with long value was parsed: %.60s...", h)
		}
	}
}

// TestSignatureTrailingSpace checks that whitespace at the end of the header is
// not made part of the last value.
func TestSignatureTrailingSpace(t *testing.T) {
	h := "DKIM-Signature: v=1; a=rsa-sha256; s=a; h=from; bh=" + base64Encode(make([]byte, 32)) + "; b=; d=mox.example \r\n"
	sig, _, err := parseSignature([]byte(h), false)
	if err != nil || sig.Domain.ASCII != "mox.example" {
		t.Fatalf("got sig %v, err %v", sig, err)
	}
}

// Unknown tags are ignored, also when empty. ../rfc/6376-eid5070 ../rfc/6376:692
func TestSignatureEmptyTag(t *testing.T) {
	const h = "DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=s; h=from; foo=; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=aGk=\r\n"
	if _, _, err := parseSignature([]byte(h), false); err != nil {
		t.Fatalf("parsing signature: %v", err)
	}
}

// TestRSAKeyTooLarge checks that an RSA key that takes long to verify is refused: the
// sender publishes the key, and a TXT record has room for one of 380,000 bits.
func TestRSAKeyTooLarge(t *testing.T) {
	for _, bits := range []uint{maxRSABits, maxRSABits + 8} {
		n := new(big.Int).SetBit(big.NewInt(1), int(bits)-1, 1)
		buf, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		resolver := dns.MockResolver{TXT: map[string][]string{"a._domainkey.mox.example.": {"v=DKIM1; p=" + base64.StdEncoding.EncodeToString(buf)}}}
		msg := "DKIM-Signature: v=1; a=rsa-sha256; d=mox.example; s=a; h=from:subject; bh=" + base64Encode(make([]byte, 32)) + "; b=dGVzdA==\r\nFrom: <x@mox.example>\r\n\r\ntest\r\n"
		results, err := Verify(context.Background(), pkglog.Logger, resolver, false, DefaultPolicy, strings.NewReader(msg), false)
		if err != nil || len(results) != 1 {
			t.Fatalf("got results %v, err %v", results, err)
		}
		expStatus, expErr := StatusFail, ErrSigVerify
		if bits > maxRSABits {
			expStatus, expErr = StatusPermerror, ErrKeyTooLarge
		}
		if results[0].Status != expStatus || !errors.Is(results[0].Err, expErr) {
			t.Fatalf("%d bits: got %v %v, expected %v %v", bits, results[0].Status, results[0].Err, expStatus, expErr)
		}
	}
}

// TestBodyHashMemory checks that hashing a body does not keep it in memory: a
// message of only empty lines, or of one long line, was.
func TestBodyHashMemory(t *testing.T) {
	const size = 16 << 20
	for name, line := range map[string]string{"empty lines": "\r\n", "one line": "a", "whitespace": " "} {
		body := strings.Repeat(line, size/len(line)) + "\r\n"
		for _, simple := range []bool{true, false} {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			if _, err := bodyHash(sha256.New(), simple, bufio.NewReader(strings.NewReader(body))); err != nil {
				t.Fatalf("body hash: %v", err)
			}
			runtime.ReadMemStats(&after)
			if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
				t.Errorf("%s, simple %v: allocated %d bytes for a body of %d", name, simple, n, len(body))
			}
		}
	}
}

// writerHash keeps what is written, to compare canonicalized bodies.
type writerHash struct{ bytes.Buffer }

func (w *writerHash) Sum(b []byte) []byte { return append(b, w.Bytes()...) }
func (w *writerHash) Size() int           { return 0 }
func (w *writerHash) BlockSize() int      { return 1 }

func TestBodyCanonicalization(t *testing.T) {
	for _, tc := range []struct{ body, simple, relaxed string }{
		{"", "\r\n", ""},
		{"\r\n\r\n", "\r\n", ""},
		{" \t\r\n", " \t\r\n", ""},
		{"a", "a\r\n", "a\r\n"},
		{"a \t b \r\n", "a \t b \r\n", "a b\r\n"},
		{"a\r\n \r\n\t\r\nb\r\n\r\n", "a\r\n \r\n\t\r\nb\r\n", "a\r\n\r\n\r\nb\r\n"},
		{"a \n b\r\n", "a \n b\r\n", "a \n b\r\n"},
		{"a \r b\r\r\n", "a \r b\r\r\n", "a \r b\r\r\n"},
		{"a\r", "a\r\r\n", "a\r\r\n"},
	} {
		for simple, exp := range map[bool]string{true: tc.simple, false: tc.relaxed} {
			// One byte at a time too, so a line ending is split over reads.
			for _, r := range []io.Reader{strings.NewReader(tc.body), iotest.OneByteReader(strings.NewReader(tc.body))} {
				got, err := bodyHash(&writerHash{}, simple, bufio.NewReader(r))
				if err != nil || string(got) != exp {
					t.Errorf("body %q, simple %v: got %q, err %v, expected %q", tc.body, simple, got, err, exp)
				}
			}
		}
	}
}

// slowResolver answers TXT lookups below slow.example only when the context is
// done, as for a DNS server that does not answer.
type slowResolver struct {
	dns.MockResolver
}

func (r slowResolver) LookupTXT(ctx context.Context, name string) ([]string, adns.Result, error) {
	if strings.HasSuffix(name, ".slow.example.") {
		<-ctx.Done()
		return nil, adns.Result{}, ctx.Err()
	}
	return r.MockResolver.LookupTXT(ctx, name)
}

// TestVerifyLookupTimeout checks that a signature of a domain with slow DNS does
// not use up the time of the signatures after it: one of the From domain would
// get a temporary error without a lookup, and DMARC does not reject on those.
func TestVerifyLookupTimeout(t *testing.T) {
	orig := lookupTimeout
	lookupTimeout = 50 * time.Millisecond
	defer func() { lookupTimeout = orig }()

	sig := func(domain string) string {
		return "DKIM-Signature: v=1; a=ed25519-sha256; d=" + domain + "; s=sel; c=relaxed/relaxed; h=from:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + "\r\n"
	}
	msg := sig("slow.example") + sig("mox.example") + "From: <mjl@mox.example>\r\nSubject: test\r\n\r\ntest\r\n"

	// As the SMTP server until this check: one timeout for all signatures.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	results, err := Verify(ctx, pkglog.Logger, slowResolver{}, false, DefaultPolicy, strings.NewReader(msg), false)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(results) != 2 || results[0].Status != StatusTemperror || !errors.Is(results[0].Err, ErrDNS) {
		t.Fatalf("got results %v, expected a temporary dns error for the first of two", results)
	}
	if results[1].Status != StatusPermerror || !errors.Is(results[1].Err, ErrNoRecord) {
		t.Fatalf("second signature: got status %q, err %v, expected a permanent error for the missing record", results[1].Status, results[1].Err)
	}
}
