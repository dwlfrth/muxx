package mox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
)

// TestWriteDynamic checks writing domains.conf: a ruleset header field with a
// newline was accepted and written as is, and the file no longer loaded; the file
// is replaced through a rename, so a failed write leaves the old one, except when
// it is a symlink.
func TestWriteDynamic(t *testing.T) {
	log := mlog.New("mox", nil)
	dir := t.TempDir()
	for _, name := range []string{"mox.conf", "domains.conf", "testsel.rsakey.pkcs8.pem"} {
		buf, err := os.ReadFile(filepath.Join("../testdata/webmail", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), buf, 0o640); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	defer func(s, d string) { ConfigStaticPath, ConfigDynamicPath = s, d }(ConfigStaticPath, ConfigDynamicPath)
	ConfigStaticPath = filepath.Join(dir, "mox.conf")
	ConfigDynamicPath = filepath.Join(dir, "domains.conf")
	MustLoadConfig(true, false)

	save := func(key string) error {
		defer Conf.DynamicLockUnlock()()
		c := Conf.Dynamic
		c.Accounts = map[string]config.Account{}
		for name, acc := range Conf.Dynamic.Accounts {
			c.Accounts[name] = acc
		}
		acc := c.Accounts["mjl"]
		dests := map[string]config.Destination{}
		for addr, d := range acc.Destinations {
			d.Rulesets = append(d.Rulesets, config.Ruleset{HeadersRegexp: map[string]string{key: "x"}, Mailbox: "Inbox"})
			dests[addr] = d
		}
		acc.Destinations = dests
		c.Accounts["mjl"] = acc
		return WriteDynamicLocked(context.Background(), log, c)
	}
	inode := func() uint64 {
		t.Helper()
		fi, err := os.Stat(ConfigDynamicPath)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		return fi.Sys().(*syscall.Stat_t).Ino
	}

	before, err := os.ReadFile(ConfigDynamicPath)
	tcheck(t, err, "read domains.conf")
	if err := save("^list-id$\n"); !errors.Is(err, ErrConfig) {
		t.Fatalf("saving header field with newline: got %v, expected ErrConfig", err)
	}
	after, err := os.ReadFile(ConfigDynamicPath)
	tcheck(t, err, "read domains.conf")
	if string(after) != string(before) {
		t.Fatalf("domains.conf changed by a refused save")
	}

	ino := inode()
	tcheck(t, save("^list-id$"), "save")
	if inode() == ino {
		t.Fatalf("domains.conf written in place, expected a rename")
	}
	if fi, err := os.Stat(ConfigDynamicPath); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("domains.conf mode after write: %v, %v, expected 0640", fi.Mode(), err)
	}
	if _, errs := ParseConfig(context.Background(), log, ConfigStaticPath, true, false, false); len(errs) > 0 {
		t.Fatalf("loading written config: %v", errs)
	}
	entries, err := os.ReadDir(dir)
	tcheck(t, err, "read dir")
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".domains.conf-") {
			t.Fatalf("temporary file %s left", e.Name())
		}
	}

	// A symlink is kept, and the file it points to written.
	target := filepath.Join(dir, "domains-target.conf")
	tcheck(t, os.Rename(ConfigDynamicPath, target), "move domains.conf")
	tcheck(t, os.Symlink("domains-target.conf", ConfigDynamicPath), "symlink")
	tcheck(t, save("^list-post$"), "save through symlink")
	if fi, err := os.Lstat(ConfigDynamicPath); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("domains.conf no longer a symlink after write: %v, %v", fi.Mode(), err)
	}
	if buf, err := os.ReadFile(target); err != nil || !strings.Contains(string(buf), "list-post") {
		t.Fatalf("target of symlink not written: %v", err)
	}
}

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", msg, err)
	}
}
