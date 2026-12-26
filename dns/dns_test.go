package dns

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseDomain(t *testing.T) {
	test := func(lax bool, s string, exp Domain, expErr error) {
		t.Helper()
		var dom Domain
		var err error
		if lax {
			dom, err = ParseDomainLax(s)
		} else {
			dom, err = ParseDomain(s)
		}
		if (err == nil) != (expErr == nil) || expErr != nil && !errors.Is(err, expErr) {
			t.Fatalf("parse domain %q: err %v, expected %v", s, err, expErr)
		}
		if expErr == nil && dom != exp {
			t.Fatalf("parse domain %q: got %#v, epxected %#v", s, dom, exp)
		}
	}

	// We rely on normalization of names throughout the code base.
	test(false, "xmox.nl", Domain{"xmox.nl", ""}, nil)
	test(false, "XMOX.NL", Domain{"xmox.nl", ""}, nil)
	test(false, "TEST☺.XMOX.NL", Domain{"xn--test-3o3b.xmox.nl", "test☺.xmox.nl"}, nil)
	test(false, "TEST☺.XMOX.NL", Domain{"xn--test-3o3b.xmox.nl", "test☺.xmox.nl"}, nil)
	test(false, "ℂᵤⓇℒ。𝐒🄴", Domain{"curl.se", ""}, nil) // https://daniel.haxx.se/blog/2022/12/14/idn-is-crazy/
	test(false, "xmox.nl.", Domain{}, errTrailingDot)
	name253 := strings.Repeat("a.", 126) + "a"
	test(false, name253, Domain{name253, ""}, nil)
	test(false, name253+"a", Domain{}, errTooLong)
	test(true, "_"+name253, Domain{}, errUnderscore)

	label63 := strings.Repeat("a", 63)
	test(false, label63+".example", Domain{label63 + ".example", ""}, nil)
	test(false, label63+"a.example", Domain{}, errLabelLength)
	test(false, "bad..example", Domain{}, errLabelLength)
	test(false, ".example", Domain{}, errLabelLength)
	test(false, "xmox.nl。", Domain{}, errLabelLength)
	test(false, "", Domain{}, nil)

	test(false, "_underscore.xmox.nl", Domain{}, errIDNA)
	test(true, "_underscore.xmox.NL", Domain{ASCII: "_underscore.xmox.nl"}, nil)
	test(true, "_underscore.☺.xmox.nl", Domain{}, errUnderscore)
	test(true, "_underscore.xn--test-3o3b.xmox.nl", Domain{}, errUnderscore)
}

// TestWithPackage checks that the package is set, for metrics and logging: it was
// set on the wrong copy, and a package already set is kept.
func TestWithPackage(t *testing.T) {
	if pkg := WithPackage(StrictResolver{}, "spf").(StrictResolver).Pkg; pkg != "spf" {
		t.Fatalf("got package %q, expected spf", pkg)
	}
	if pkg := WithPackage(StrictResolver{Pkg: "queue"}, "spf").(StrictResolver).Pkg; pkg != "queue" {
		t.Fatalf("got package %q, expected queue", pkg)
	}
}

// Names are always absolute: without a trailing dot, the resolver would also try the
// search domains of the machine.
func TestStrictResolverRelative(t *testing.T) {
	r := StrictResolver{Pkg: "test"}
	ctx := context.Background()
	const name = "mox.example"
	for what, fn := range map[string]func() error{
		"cname": func() error { _, _, err := r.LookupCNAME(ctx, name); return err },
		"host":  func() error { _, _, err := r.LookupHost(ctx, name); return err },
		"ip":    func() error { _, _, err := r.LookupIP(ctx, "ip", name); return err },
		"addr":  func() error { _, _, err := r.LookupIPAddr(ctx, name); return err },
		"mx":    func() error { _, _, err := r.LookupMX(ctx, name); return err },
		"ns":    func() error { _, _, err := r.LookupNS(ctx, name); return err },
		"srv":   func() error { _, _, _, err := r.LookupSRV(ctx, "imaps", "tcp", name); return err },
		"txt":   func() error { _, _, err := r.LookupTXT(ctx, name); return err },
		"tlsa":  func() error { _, _, err := r.LookupTLSA(ctx, 25, "tcp", name); return err },
	} {
		if err := fn(); !errors.Is(err, ErrRelativeDNSName) {
			t.Errorf("%s: got error %v, expected ErrRelativeDNSName", what, err)
		}
	}
}
