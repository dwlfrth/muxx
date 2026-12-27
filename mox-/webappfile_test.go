package mox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxvar"
)

// For builds as a distribution, served web pages have its name in their title,
// as shown before their JavaScript runs, e.g. on the login screen.
func TestWebappFileDistributionTitle(t *testing.T) {
	orig := moxvar.Distribution
	moxvar.Distribution = "muxx-202611191730"
	defer func() { moxvar.Distribution = orig }()

	a := &WebappFile{
		HTML:       []byte("<html><head><title>Mox Admin</title><style>/* css placeholder */</style></head><body><script>/* js placeholder */</script></body></html>"),
		JS:         []byte("let x = 'Mox Admin'"),
		CustomStem: "webadmin-distribution-test",
	}
	w := httptest.NewRecorder()
	a.Serve(context.Background(), mlog.New("test", nil), w, httptest.NewRequest("GET", "/admin/", nil))
	body, _ := io.ReadAll(w.Result().Body)
	page := string(body)
	if w.Code != 200 || !strings.Contains(page, "<title>Muxx Admin</title>") {
		t.Fatalf("got status %d, page %q, expected title Muxx Admin", w.Code, page)
	}
	// Only the title, not the JavaScript.
	if !strings.Contains(page, "let x = 'Mox Admin'") {
		t.Fatalf("javascript changed: %q", page)
	}
}

// TestAcceptsGzip checks Accept-Encoding with parameters: a single coding with a
// parameter made AcceptsGzip index past the list and panic, and q=0 was ignored.
func TestAcceptsGzip(t *testing.T) {
	for s, exp := range map[string]bool{
		"":                false,
		"gzip":            true,
		"GZip":            true,
		"br, gzip":        true,
		"gzip;q=1":        true,
		"gzip; q=0.5":     true,
		"gzip;q=0":        false,
		"gzip;q=0.000":    false,
		"br;q=1":          false,
		"br;q=0, gzip":    true,
		"gzip;q=0, br":    false,
		"identity, *;q=0": false,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", s)
		if got := AcceptsGzip(r); got != exp {
			t.Errorf("AcceptsGzip(%q) = %v, expected %v", s, got, exp)
		}
	}
}

// TestWebappFileCache checks that a page is only sent again when it changed, that
// both customizations are used, also for a file older than the page, and that a
// removed one is not.
func TestWebappFileCache(t *testing.T) {
	defer func(p string) { ConfigStaticPath = p }(ConfigStaticPath)
	dir := t.TempDir()
	ConfigStaticPath = filepath.Join(dir, "mox.conf")

	a := &WebappFile{
		HTML:       []byte("<html><style>/* css placeholder */</style><script>/* js placeholder */</script></html>"),
		JS:         []byte("let x = 1"),
		CustomStem: "webtest",
	}
	get := func(etag, acceptEncoding string) (int, http.Header, string) {
		t.Helper()
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", acceptEncoding)
		// As browsers did for a page with a modification time.
		r.Header.Set("If-Modified-Since", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
		if etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		w := httptest.NewRecorder()
		a.Serve(context.Background(), mlog.New("test", nil), w, r)
		return w.Code, w.Header(), w.Body.String()
	}
	check := func(etag string, expStatus int, contains, notContains string) string {
		t.Helper()
		status, h, body := get(etag, "")
		if status != expStatus || !strings.Contains(body, contains) || notContains != "" && strings.Contains(body, notContains) {
			t.Fatalf("got status %d, body %q, expected %d, with %q, without %q", status, body, expStatus, contains, notContains)
		}
		return h.Get("ETag")
	}
	write := func(name, data string, mtime time.Time) {
		t.Helper()
		p := filepath.Join(dir, name)
		tcheck(t, os.WriteFile(p, []byte(data), 0o600), "write file")
		tcheck(t, os.Chtimes(p, mtime, mtime), "set mtime")
	}

	etag := check("", http.StatusOK, "let x = 1", "")
	check(etag, http.StatusNotModified, "", "")

	now := time.Now()
	write("webtest.css", "body{color:red}", now)
	write("webtest.js", "let custom = 1", now.Add(-24*time.Hour))
	netag := check(etag, http.StatusOK, "body{color:red}", "")
	check("", http.StatusOK, "let custom = 1", "")
	check(netag, http.StatusNotModified, "", "")

	tcheck(t, os.Remove(filepath.Join(dir, "webtest.js")), "remove")
	check(netag, http.StatusOK, "body{color:red}", "let custom = 1")

	// Another page with the same files, e.g. after an upgrade.
	a = &WebappFile{HTML: a.HTML, JS: []byte("let x = 2"), CustomStem: a.CustomStem}
	netag = check(netag, http.StatusOK, "let x = 2", "")

	status, h, _ := get("", "gzip;q=1")
	if status != http.StatusOK || h.Get("Content-Encoding") != "gzip" || h.Get("ETag") != netag {
		t.Fatalf("got status %d, headers %v, expected gzip", status, h)
	}
}
