package mox

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/moxvar"
)

// WebappFile serves a merged HTML and JS webapp as a single compressed, cacheable
// file. It merges the JS, and the CSS and JS customizations of the admin, into the
// HTML when first needed and when one of the files changes.
type WebappFile struct {
	HTML, JS         []byte // Embedded html/js data.
	HTMLPath, JSPath string // Paths to load html/js from during development.
	CustomStem       string // For trying to read css/js customizations from $configdir/$stem.{css,js}.

	sync.Mutex
	version      string // Of the files that combined was made from.
	combined     []byte
	combinedGzip []byte
	etag         string // Hash of combined.
}

// FallbackMtime returns a time to use for the Last-Modified header in case we
// cannot find a file, e.g. when used in production.
func FallbackMtime(log mlog.Log) time.Time {
	p, err := os.Executable()
	log.Check(err, "finding executable for mtime")
	if err == nil {
		st, err := os.Stat(p)
		log.Check(err, "stat on executable for mtime")
		if err == nil {
			return st.ModTime()
		}
	}
	log.Info("cannot find executable for webappfile mtime, using current time")
	return time.Now()
}

// fileVersion returns a string that changes when the file at path does. It is
// empty if the file does not exist.
func fileVersion(path string) (string, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%d", fi.ModTime().UnixNano(), fi.Size()), nil
}

// update makes the combined file again if one of its files changed. Must be called
// with lock held.
func (a *WebappFile) update() error {
	customCSSPath := ConfigDirPath(a.CustomStem + ".css")
	customJSPath := ConfigDirPath(a.CustomStem + ".js")
	var versions [4]string
	for i, p := range []string{a.HTMLPath, a.JSPath, customCSSPath, customJSPath} {
		var err error
		if versions[i], err = fileVersion(p); err != nil {
			return fmt.Errorf("checking for changed file: %v", err)
		}
	}
	version := strings.Join(versions[:], ",")
	if a.combined != nil && version == a.version {
		return nil
	}

	// We typically return the embedded file, but during development it's handy
	// to load from disk.
	html, js := a.HTML, a.JS
	var customCSS, customJS []byte
	var err error
	if versions[0] != "" && versions[1] != "" {
		if html, err = os.ReadFile(a.HTMLPath); err != nil {
			return fmt.Errorf("reading html: %v", err)
		}
		if js, err = os.ReadFile(a.JSPath); err != nil {
			return fmt.Errorf("reading js: %v", err)
		}
	}
	if versions[2] != "" {
		if customCSS, err = os.ReadFile(customCSSPath); err != nil {
			return fmt.Errorf("reading custom css: %v", err)
		}
	}
	if versions[3] != "" {
		if customJS, err = os.ReadFile(customJSPath); err != nil {
			return fmt.Errorf("reading custom js: %v", err)
		}
	}

	// For builds as a distribution, the page title uses its name.
	html = moxvar.RenameTitle(html)

	beforeCSS, rest, ok := bytes.Cut(html, []byte(`/* css placeholder */`))
	if !ok {
		return errors.New("css placeholder not found")
	}
	beforeJS, afterJS, ok := bytes.Cut(rest, []byte(`/* js placeholder */`))
	if !ok {
		return errors.New("js placeholder not found")
	}
	var b bytes.Buffer
	b.Write(beforeCSS)
	fmt.Fprintf(&b, "/* Custom CSS by admin from $configdir/%s.css: */\n", a.CustomStem)
	b.Write(customCSS)
	b.Write(beforeJS)
	fmt.Fprintf(&b, "// Custom JS by admin from $configdir/%s.js:\n", a.CustomStem)
	b.Write(customJS)
	fmt.Fprintf(&b, "\n// Javascript is generated from typescript, don't modify the javascript because changes will be lost.\n")
	b.Write(js)
	b.Write(afterJS)

	a.version = version
	a.combined = b.Bytes()
	a.combinedGzip = nil
	// Weak, as it is the same for the gzipped file.
	a.etag = fmt.Sprintf(`W/"%x"`, sha256.Sum256(a.combined))
	return nil
}

// content returns the combined file, gzipped if gz is set.
func (a *WebappFile) content(gz bool) (out []byte, etag string, origSize int64, rerr error) {
	a.Lock()
	defer a.Unlock()

	if err := a.update(); err != nil {
		return nil, "", 0, err
	}
	if !gz {
		return a.combined, a.etag, 0, nil
	}
	if a.combinedGzip == nil {
		var b bytes.Buffer
		gzw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
		if err == nil {
			_, err = gzw.Write(a.combined)
		}
		if err == nil {
			err = gzw.Close()
		}
		if err != nil {
			return nil, "", 0, fmt.Errorf("gzipping combined html: %v", err)
		}
		a.combinedGzip = b.Bytes()
	}
	return a.combinedGzip, a.etag, int64(len(a.combined)), nil
}

// Serve serves a combined file, with headers for caching and possibly gzipped.
func (a *WebappFile) Serve(ctx context.Context, log mlog.Log, w http.ResponseWriter, r *http.Request) {
	gz := AcceptsGzip(r)
	out, etag, origSize, err := a.content(gz)
	if err != nil {
		log.Errorx("serve webappfile", err)
		http.Error(w, "500 - internal server error", http.StatusInternalServerError)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Vary", "Accept-Encoding")
	// By content only, without modification time: the files changing with an upgrade
	// are not newer than a page cached before it.
	h.Set("ETag", etag)
	h.Set("Cache-Control", "no-cache") // Cache, but check for a new version on each use.
	http.ServeContent(gzipInjector{w, gz, origSize}, r, "", time.Time{}, bytes.NewReader(out))
}

// gzipInjector is a http.ResponseWriter that optionally injects a
// Content-Encoding: gzip header, only in case of status 200 OK. Used with
// http.ServeContent to serve gzipped content if the client supports it. We cannot
// just unconditionally add the content-encoding header, because we don't know
// enough if we will be sending data: http.ServeContent may be sending a "not
// modified" response, and possibly others.
type gzipInjector struct {
	http.ResponseWriter // Keep most methods.
	gz                  bool
	origSize            int64
}

// WriteHeader adds a Content-Encoding: gzip header before actually writing the
// headers and status.
func (w gzipInjector) WriteHeader(statusCode int) {
	if w.gz && statusCode == http.StatusOK {
		w.ResponseWriter.Header().Set("Content-Encoding", "gzip")
		if lw, ok := w.ResponseWriter.(interface{ SetUncompressedSize(int64) }); ok {
			lw.SetUncompressedSize(w.origSize)
		}
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

// AcceptsGzip returns whether the request accepts a gzip-encoded response: it
// lists gzip, without q=0 (RFC 9110, section 12.5.3).
func AcceptsGzip(r *http.Request) bool {
	for e := range strings.SplitSeq(r.Header.Get("Accept-Encoding"), ",") {
		coding, params, _ := strings.Cut(e, ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		for p := range strings.SplitSeq(params, ";") {
			if q, ok := strings.CutPrefix(strings.TrimSpace(p), "q="); ok {
				if v, err := strconv.ParseFloat(q, 64); err == nil && v == 0 {
					return false
				}
			}
		}
		return true
	}
	return false
}
