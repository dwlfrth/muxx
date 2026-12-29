package mox

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/mlog"
)

// The default system user and the environment variable for the config file are
// named after muxx.
func TestConfigNames(t *testing.T) {
	log := mlog.New("mox", nil)

	// No user configured: the default is muxx. The user does not exist
	// here, so the error names it, with a hint for adding it.
	var conf Config
	conf.Static.LogLevel = "info"
	errs := PrepareStaticConfig(log, filepath.FromSlash("testdata/none/muxx.conf"), &conf, true, false)
	if conf.Static.User != "muxx" {
		t.Fatalf("default user: got %q, expected muxx", conf.Static.User)
	}
	var found bool
	for _, err := range errs {
		found = found || strings.Contains(err.Error(), "unknown user muxx") && strings.Contains(err.Error(), `hint: add user muxx with "useradd -d $PWD muxx"`)
	}
	if !found {
		t.Fatalf("expected error about unknown user muxx, got %v", errs)
	}

	// A missing config file gets a hint, unless MUXXCONF is set. MOXCONF does not
	// count.
	missing := filepath.FromSlash("testdata/none/muxx.conf")
	hint := func() bool {
		t.Helper()
		_, errs := ParseConfig(context.Background(), log, missing, true, false, false)
		if len(errs) == 0 {
			t.Fatalf("expected error for missing config file")
		}
		msg := errs[0].Error()
		if strings.Contains(msg, "hint:") && !strings.Contains(msg, "hint: use muxx -config ... or set MUXXCONF=...") {
			t.Fatalf("hint does not name muxx: %q", msg)
		}
		return strings.Contains(msg, "hint:")
	}
	t.Setenv("MUXXCONF", "")
	t.Setenv("MOXCONF", "x")
	if !hint() {
		t.Fatalf("expected hint with only MOXCONF set")
	}
	t.Setenv("MUXXCONF", missing)
	if hint() {
		t.Fatalf("expected no hint with MUXXCONF set")
	}
}
