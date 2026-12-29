package main

import (
	"context"
	"flag"
	"log"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/adns"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

// quickstartTestResolver answers the lookup of the "com" name servers too, which
// quickstart uses to check for DNSSEC.
type quickstartTestResolver struct {
	dns.MockResolver
}

func (quickstartTestResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, adns.Result, error) {
	return []*net.NS{{Host: "a.gtld-servers.net."}}, adns.Result{Authentic: true}, nil
}

// Quickstart writes configuration files that load, for a new installation. It
// exits the program on an error, so a failure ends the test run.
func TestQuickstart(t *testing.T) {
	origResolver, origStaticPath, origDynamicPath := quickstartResolver, mox.ConfigStaticPath, mox.ConfigDynamicPath
	defer func() {
		quickstartResolver, mox.ConfigStaticPath, mox.ConfigDynamicPath = origResolver, origStaticPath, origDynamicPath
		log.SetOutput(os.Stderr) // Quickstart leaves it at its own, closed output.
		// Quickstart loads the configuration it wrote, in a directory that is gone after
		// the test: back to no configuration, and the log levels of a program start.
		mox.SetConfig(&mox.Config{})
		mlog.SetConfig(map[string]slog.Level{"": mlog.LevelDebug})
	}()
	quickstartResolver = quickstartTestResolver{dns.MockResolver{
		A:            map[string][]string{"mail.mox.example.": {"192.0.2.1"}},
		PTR:          map[string][]string{"192.0.2.1": {"mail.mox.example."}},
		AllAuthentic: true,
	}}
	t.Chdir(t.TempDir())

	c := cmd{
		flag: flag.NewFlagSet("", flag.ExitOnError),
		// With a uid: the default user muxx need not exist where the test runs.
		flagArgs: []string{"-skipdial", "-hostname", "mail.mox.example", "mjl@mox.example", "1000"},
		log:      mlog.New("quickstart", nil),
	}
	cmdQuickstart(&c)

	for _, name := range []string{"config/muxx.conf", "config/domains.conf", "config/adminpasswd", "quickstart.log"} {
		if _, err := os.Stat(filepath.FromSlash(name)); err != nil {
			t.Fatalf("quickstart did not write %s: %v", name, err)
		}
	}
	fi, err := os.Stat("quickstart.log")
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("quickstart.log, which has passwords: mode %v, err %v, expected 0600", fi.Mode().Perm(), err)
	}

	conf, errs := mox.ParseConfig(context.Background(), c.log, filepath.FromSlash("config/muxx.conf"), true, false, false)
	if len(errs) > 0 {
		t.Fatalf("loading the written configuration: %v", errs)
	}
	if conf.Static.Hostname != "mail.mox.example" || conf.Static.UID != 1000 {
		t.Fatalf("got hostname %q and uid %d", conf.Static.Hostname, conf.Static.UID)
	}
	if _, ok := conf.Dynamic.Accounts["mjl"]; !ok || len(conf.Dynamic.Domains) != 1 {
		t.Fatalf("got accounts %v and domains %v, expected account mjl and one domain", conf.Dynamic.Accounts, conf.Dynamic.Domains)
	}
	// The comments in the written files name the program and its files as they are.
	buf, err := os.ReadFile(filepath.FromSlash("config/muxx.conf"))
	if err != nil || !strings.Contains(string(buf), "muxx.conf") || strings.Contains(string(buf), "mox.conf") {
		t.Fatalf("comments in muxx.conf do not name it, err %v", err)
	}
}
