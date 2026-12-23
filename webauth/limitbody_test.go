package webauth

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/mlog"
)

// TestCheckFormLimit checks that a form with the CSRF token, read before the
// session is checked, is read up to PreLoginMaxBody: anyone could send a form of
// any size to /export, and its file parts were written to temporary files.
func TestCheckFormLimit(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	var n int
	body := io.TeeReader(strings.NewReader("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n"+strings.Repeat("a", 2<<20)+"\r\n--b--\r\n"), writerFunc(func(p []byte) { n += len(p) }))
	r := httptest.NewRequest("POST", "/export", body)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	rec := httptest.NewRecorder()
	_, _, _, ok := Check(context.Background(), mlog.New("test", nil), Accounts, "webaccount", false, rec, r, false, true, true)
	if ok {
		t.Fatalf("request without session accepted")
	}
	var stored int64
	filepath.Walk(tmp, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			stored += fi.Size()
		}
		return nil
	})
	if n > PreLoginMaxBody+64*1024 || stored > 0 {
		t.Fatalf("read %d bytes and stored %d bytes of a form without session, expected at most about %d read and none stored", n, stored, PreLoginMaxBody)
	}
}

type writerFunc func(p []byte)

func (f writerFunc) Write(p []byte) (int, error) {
	f(p)
	return len(p), nil
}
