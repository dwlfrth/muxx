package http

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/ratelimit"
)

// forwardServer returns a running webserver that forwards all requests to target.
func forwardServer(t *testing.T, target string) *httptest.Server {
	t.Helper()
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webserver/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	t.Cleanup(func() { mox.MustLoadConfig(true, false) })

	u, err := url.Parse(target)
	tcheck(t, err, "parse target url")
	mox.Conf.Dynamic.WebHandlers = []config.WebHandler{{
		Name:                  "forward",
		DNSDomain:             dns.Domain{ASCII: "localhost"},
		Path:                  regexp.MustCompile("^/"),
		DontRedirectPlainHTTP: true,
		WebForward:            &config.WebForward{TargetURL: u},
	}}
	server := httptest.NewServer(&serve{Webserver: true})
	t.Cleanup(server.Close)
	return server
}

// localURL returns the URL of the server with the hostname of the web handler.
func localURL(t *testing.T, server *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	tcheck(t, err, "split host port")
	return "http://localhost:" + port
}

// TestForwardInformational checks that the status of a response is passed on after
// an informational response of the backend: a 404 after "100 Continue" became 200.
func TestForwardInformational(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()

	resp, err := http.Get(localURL(t, forwardServer(t, backend.URL)) + "/x")
	tcheck(t, err, "get")
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("got status %d, expected 404 from backend", resp.StatusCode)
	}
}

// TestForwardHeaders checks that a client cannot remove our X-Forwarded headers by
// naming them in Connection, and that we do not pass on an upgrade to a protocol
// other than websocket.
func TestForwardHeaders(t *testing.T) {
	headers := make(chan http.Header, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header
		if r.Header.Get("Upgrade") == "" {
			io.WriteString(w, r.URL.RequestURI())
			return
		}
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "h2c")
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer backend.Close()
	server := forwardServer(t, backend.URL+"/base")

	req, err := http.NewRequest("GET", localURL(t, server)+"/x?a=1;b&c=%zz", nil)
	tcheck(t, err, "new request")
	req.Header.Set("Connection", "Upgrade, X-Forwarded-Host, X-Forwarded-Proto, X-Forwarded-For")
	req.Header.Set("Upgrade", "h2c")
	req.Header.Set("X-Forwarded-For", "10.0.0.99")
	resp, err := http.DefaultClient.Do(req)
	tcheck(t, err, "request")
	defer resp.Body.Close()
	h := <-headers
	if h.Get("X-Forwarded-Proto") != "http" || !strings.HasPrefix(h.Get("X-Forwarded-Host"), "localhost:") || h.Get("X-Forwarded-For") != "127.0.0.1" && h.Get("X-Forwarded-For") != "::1" {
		t.Errorf("forwarded headers at backend: %v", h)
	}
	if h.Get("Upgrade") != "" || resp.StatusCode != http.StatusOK {
		t.Fatalf("upgrade at backend %q, status %d, expected no upgrade and status 200", h.Get("Upgrade"), resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	tcheck(t, err, "read response")
	if string(body) != "/base/x?a=1;b&c=%zz" {
		t.Fatalf("backend got request for %q", body)
	}
}

// TestForwardWebsocketTLS checks that websocket requests are forwarded to a backend
// with TLS, at the path of its URL, with X-Forwarded headers.
func TestForwardWebsocketTLS(t *testing.T) {
	requests := make(chan *http.Request, 1)
	ws := websocket.Handler(func(c *websocket.Conn) { io.Copy(c, c) })
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r
		ws.ServeHTTP(w, r)
	}))
	backend.EnableHTTP2 = true
	backend.StartTLS()
	defer backend.Close()

	transport := http.DefaultTransport.(*http.Transport)
	orig := transport.TLSClientConfig
	defer func() { transport.TLSClientConfig = orig }()
	pool := x509.NewCertPool()
	pool.AddCert(backend.Certificate())
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}}

	server := forwardServer(t, backend.URL+"/base")
	c, err := websocket.Dial(strings.Replace(localURL(t, server), "http://", "ws://", 1)+"/ws?q=1", "", "http://localhost")
	tcheck(t, err, "websocket dial")
	defer c.Close()
	_, err = io.WriteString(c, "test")
	tcheck(t, err, "write")
	buf := make([]byte, 4)
	_, err = io.ReadFull(c, buf)
	tcheck(t, err, "read")
	if string(buf) != "test" {
		t.Fatalf("got %q", buf)
	}
	r := <-requests
	if r.URL.RequestURI() != "/base/ws?q=1" || r.Header.Get("X-Forwarded-Proto") != "http" || r.Header.Get("X-Forwarded-For") == "" {
		t.Fatalf("backend got request for %q, headers %v", r.URL.RequestURI(), r.Header)
	}
}

// TestRedirectOtherHost checks that a request path cannot turn a redirect to a path
// into one to another host.
func TestRedirectOtherHost(t *testing.T) {
	h := &config.WebRedirect{OrigPath: regexp.MustCompile("^/old(.*)$"), ReplacePath: "/$1"}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/old/other.example/", nil)
	if !HandleRedirect(h, rec, r) || rec.Header().Get("Location") != "/other.example/" {
		t.Fatalf("got location %q, expected /other.example/", rec.Header().Get("Location"))
	}
}

// TestStaticDirRedirect checks the redirect to a directory with a special character.
func TestStaticDirRedirect(t *testing.T) {
	dir := t.TempDir()
	err := os.Mkdir(filepath.Join(dir, "a?b"), 0o755)
	tcheck(t, err, "mkdir")
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/a%3Fb?q=1", nil)
	HandleStatic(&config.WebStatic{Root: dir}, false, &loggingWriter{W: rec, R: r}, r)
	if loc := rec.Header().Get("Location"); loc != "/a%3Fb/?q=1" {
		t.Fatalf("got location %q", loc)
	}
}

// TestStaticGzipCacheWriteError checks that a file is served completely when it
// cannot be stored in the cache, e.g. on a full disk: it was served from where
// compressing had stopped.
func TestStaticGzipCacheWriteError(t *testing.T) {
	dir := t.TempDir()
	content := []byte(strings.Repeat("test content\n", 1000))
	p := filepath.Join(dir, "a.txt")
	err := os.WriteFile(p, content, 0o644)
	tcheck(t, err, "write file")

	f, err := os.Open(p)
	tcheck(t, err, "open")
	defer f.Close()
	fi, err := f.Stat()
	tcheck(t, err, "stat")
	loadStaticGzipCache(filepath.Join(dir, "cache"), 1024*1024)

	orig := gzipCacheCopy
	defer func() { gzipCacheCopy = orig }()
	gzipCacheCopy = func(dst io.Writer, src io.Reader) (int64, error) {
		n, _ := io.CopyN(dst, src, 5000)
		return n, io.ErrShortWrite
	}

	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/a.txt", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	lw := &loggingWriter{W: rec, R: r}
	xw := &staticgzcacheReplacer{lw, r, p, f, fi.ModTime(), fi.Size(), 0, false}
	http.ServeContent(xw, r, "a.txt", fi.ModTime(), f)
	if !bytes.Equal(rec.Body.Bytes(), content) {
		t.Fatalf("got %d bytes, expected %d", rec.Body.Len(), len(content))
	}
	if n := len(staticgzcache.paths); n != 0 {
		t.Fatalf("%d paths in cache after error, expected none", n)
	}
}

// TestServer checks HTTP/2 next to other protocols on a TLS port, and the limit on
// open connections per address.
func TestServer(t *testing.T) {
	orig := limiterConnections
	defer func() { limiterConnections = orig }()
	limiterConnections = &ratelimit.Limiter{WindowLimits: []ratelimit.WindowLimit{{Window: orig.WindowLimits[0].Window, Limits: [...]int64{2, 2, 2}}}}

	// waitConns waits until at most n connections are counted: the server closes them
	// some time after we do.
	waitConns := func(n int64) {
		t.Helper()
		for range 500 {
			if limiterConnections.CanAdd(net.IPv4(127, 0, 0, 1), time.Now(), 2-n) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("still more than %d connections after others were closed", n)
	}

	backend := httptest.NewTLSServer(nil) // For its certificate.
	defer backend.Close()

	mox.ConfigStaticPath = filepath.FromSlash("../testdata/web/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	l := mox.Conf.Static.Listeners["local"]
	l.TLS = &config.TLS{Config: &tls.Config{Certificates: backend.TLS.Certificates}}
	l.AdminHTTPS.Enabled = true
	l.IMAPS.Enabled = true
	l.IMAPS.EnabledOnHTTPS = true
	srv := portServes("local", l)[443]
	imap := make(chan net.Conn, 1)
	nextProto := tlsNextProtoMap{"imap": func(_ *http.Server, conn *tls.Conn, _ http.Handler) { imap <- conn.NetConn() }}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tcheck(t, err, "listen")
	server, ln := newServer(srv, ln, "https", nextProto)
	served := make(chan struct{})
	go func() {
		defer close(served)
		server.Serve(ln)
	}()
	defer func() {
		// Connections must not use the limiter anymore when we restore it.
		server.Close()
		<-served
		waitConns(0)
	}()

	dial := func(proto string) *tls.Conn {
		t.Helper()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}})
		tcheck(t, err, "tls dial for "+proto)
		if got := conn.ConnectionState().NegotiatedProtocol; got != proto {
			t.Fatalf("negotiated %q, expected %q", got, proto)
		}
		return conn
	}

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
	client := http.Client{Transport: tr}
	resp, err := client.Get("https://" + ln.Addr().String() + "/admin/")
	tcheck(t, err, "get over http/2")
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		t.Fatalf("got protocol %s, status %d", resp.Proto, resp.StatusCode)
	}

	conn := dial("imap")
	// IMAP sets keepalive on the TCP connection.
	if x, ok := (<-imap).(interface{ NetConn() net.Conn }); !ok {
		t.Fatalf("tcp connection not available to imap")
	} else if _, ok := x.NetConn().(*net.TCPConn); !ok {
		t.Fatalf("got %T, expected tcp connection", x.NetConn())
	}
	conn.Close()
	waitConns(1)

	// The first connection is still open.
	conn = dial("http/1.1")
	if _, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}); err == nil {
		t.Fatalf("third connection accepted, expected at most 2")
	}
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	_, err = http.ReadResponse(bufio.NewReader(conn), nil)
	tcheck(t, err, "read response")
	io.Copy(io.Discard, conn)
	conn.Close()
	tr.CloseIdleConnections()
	waitConns(1)
	dial("http/1.1").Close()
}
