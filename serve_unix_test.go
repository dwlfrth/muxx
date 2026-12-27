//go:build !windows

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/dwlfrth/muxx/mlog"
)

// Fixing permissions runs as root in directories the muxx user can write in. It
// must not change files a symlink in there points to.
func TestFixpermsSymlink(t *testing.T) {
	mode := func(p string) fs.FileMode {
		t.Helper()
		fi, err := os.Stat(p)
		tcheck(t, err, "stat")
		return fi.Mode() & 0777
	}

	outside := filepath.Join(t.TempDir(), "outside")
	tcheck(t, os.WriteFile(outside, []byte("x"), 0600), "write")
	dir := t.TempDir()
	tcheck(t, os.Mkdir(filepath.Join(dir, "sub"), 0700), "mkdir")
	inside := filepath.Join(dir, "sub", "inside")
	tcheck(t, os.WriteFile(inside, []byte("x"), 0600), "write")
	tcheck(t, os.Symlink(outside, filepath.Join(dir, "sub", "link")), "symlink")

	fixpermsDir(mlog.New("main", nil), dir, uint32(os.Getuid()))
	if m := mode(outside); m != 0600 {
		t.Fatalf("mode of file outside directory changed to %03o", m)
	}
	if m := mode(inside); m != 0640 {
		t.Fatalf("mode of file inside directory is %03o, expected 0640", m)
	}
	if m := mode(filepath.Join(dir, "sub")); m != 0750 {
		t.Fatalf("mode of directory is %03o, expected 0750", m)
	}
}

// A failure while writing a config for localserve must not remove a directory that
// already existed.
func TestLocalConfigExistingDir(t *testing.T) {
	log := mlog.New("main", nil)

	dir := t.TempDir()
	keep := filepath.Join(dir, "keep")
	tcheck(t, os.WriteFile(keep, []byte("x"), 0600), "write")
	tcheck(t, os.Mkdir(filepath.Join(dir, "localhost.key"), 0700), "mkdir") // Causes the failure.
	if err := writeLocalConfig(log, dir, ""); err == nil {
		t.Fatalf("writing config succeeded, expected error")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("existing file gone after failure: %v", err)
	}
}
