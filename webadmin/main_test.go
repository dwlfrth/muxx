package webadmin

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/dwlfrth/muxx/metrics"
	"github.com/dwlfrth/muxx/mox-"
)

func TestMain(m *testing.M) {
	m.Run()
	if metrics.Panics.Load() > 0 {
		fmt.Println("unhandled panics encountered")
		os.Exit(2)
	}
}

// loadTestConfig loads a copy of the test config in a temporary directory, which
// also holds the data directory: tests save settings and write key files.
func loadTestConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	err := os.CopyFS(dir, os.DirFS("../testdata/webadmin"))
	tcheck(t, err, "copy test config")
	err = os.RemoveAll(filepath.Join(dir, "data"))
	tcheck(t, err, "remove old test data")
	mox.ConfigStaticPath = filepath.Join(dir, "mox.conf")
	mox.ConfigDynamicPath = filepath.Join(dir, "domains.conf")
	mox.MustLoadConfig(true, false)

	// Without it, web handlers and redirects are refused.
	l := mox.Conf.Static.Listeners["local"]
	l.WebserverHTTP.Enabled = true
	mox.Conf.Static.Listeners["local"] = l
}
