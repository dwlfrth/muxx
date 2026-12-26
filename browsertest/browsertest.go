// Package browsertest runs tests of the web interfaces in a real browser: Chrome or
// Chromium, headless. The test script runs in its own page, with the web interface
// in an iframe, so tests can also load and reload it.
//
// Tests are skipped if no browser is found, unless the environment variable
// MUXX_BROWSERTEST is "required", as in CI. CHROME can be set to the browser to use.
package browsertest

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

//go:embed browsertest.js
var helpersJS string

func browser(t *testing.T) string {
	names := []string{
		"google-chrome", "chromium", "chromium-browser", "chrome",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	}
	if s := os.Getenv("CHROME"); s != "" {
		names = []string{s}
	}
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if os.Getenv("MUXX_BROWSERTEST") == "required" {
		t.Fatalf("no chrome or chromium found")
	}
	t.Skip("no chrome or chromium found")
	return ""
}

// frameWriter allows the page to be loaded in the iframe of the test.
type frameWriter struct {
	http.ResponseWriter
}

func (w frameWriter) WriteHeader(status int) {
	w.Header().Del("X-Frame-Options")
	w.ResponseWriter.WriteHeader(status)
}

func (w frameWriter) Write(buf []byte) (int, error) {
	w.Header().Del("X-Frame-Options")
	return w.ResponseWriter.Write(buf)
}

// Run serves handler at path, e.g. "/webmail/", and runs script in a browser. Calls
// has functions that the script can call with "await call(name)". See browsertest.js
// for the functions available to the script. Run returns when the script is done,
// after having reported the failed tests.
func Run(t *testing.T, path string, handler http.Handler, script string, calls map[string]func()) {
	t.Helper()
	chrome := browser(t)

	type result struct {
		Name  string
		Error string
	}
	results := make(chan result, 100)
	mux := http.NewServeMux()
	mux.Handle(path, http.StripPrefix(strings.TrimSuffix(path, "/"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w = frameWriter{w}
		}
		handler.ServeHTTP(w, r)
	})))
	mux.HandleFunc("GET /browsertest/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><title>browsertest</title><script>const appPath = %q\n%s\nrun(async () => {\n%s\n})</script>", path, helpersJS, script)
	})
	mux.HandleFunc("POST /browsertest/call/{name}", func(w http.ResponseWriter, r *http.Request) {
		fn, ok := calls[r.PathValue("name")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fn()
	})
	mux.HandleFunc("POST /browsertest/result", func(w http.ResponseWriter, r *http.Request) {
		var res result
		if err := json.NewDecoder(r.Body).Decode(&res); err != nil {
			res = result{"parsing result", err.Error()}
		}
		results <- res
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	defer server.CloseClientConnections()

	// Not t.TempDir: the browser's processes may still write to it for a moment, and
	// failing to remove it is not a test failure.
	dir, err := os.MkdirTemp("", "browsertest")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(dir)

	// The sandbox doesn't work as root or in many containers. Only our own pages are
	// loaded. With localhost, webmail enables its consistency checks.
	url := strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/browsertest/"
	cmd := exec.Command(chrome, "--headless", "--no-sandbox", "--no-first-run", "--disable-gpu", "--disable-dev-shm-usage", "--window-size=1600,1000", "--user-data-dir="+dir, url)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = io.Discard
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting browser: %v", err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	timeout := time.After(90 * time.Second)
	n := 0
	for {
		select {
		case res := <-results:
			if res.Name == "" {
				if n == 0 {
					t.Errorf("no tests were run")
				}
				return
			}
			n++
			if res.Error != "" {
				t.Errorf("%s: %s", res.Name, res.Error)
			} else {
				t.Logf("%s: ok", res.Name)
			}
		case <-timeout:
			t.Fatalf("timeout after %d results, browser output:\n%s", n, stderr.String())
		}
	}
}
