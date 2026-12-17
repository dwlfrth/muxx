package http

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/mox-"
)

// muxx offers no CRAM-MD5 or SCRAM, so client configuration must ask for the
// normal password method, or the client fails to log in.
func TestClientConfigPasswordMethod(t *testing.T) {
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/web/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	for name, l := range mox.Conf.Static.Listeners {
		l.IMAPS.Enabled = true
		l.Submissions.Enabled = true
		mox.Conf.Static.Listeners[name] = l
	}
	defer mox.MustLoadConfig(true, false) // Without the listeners, for other tests.

	w := httptest.NewRecorder()
	autoconfHandle(w, httptest.NewRequest("GET", "/mail/config-v1.1.xml?emailaddress=mjl@mox.example", nil))
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "password-encrypted") || strings.Count(body, "<authentication>password-cleartext</authentication>") < 2 {
		t.Fatalf("autoconfig: status %d, body %s", w.Code, body)
	}

	buf, err := MobileConfig([]string{"mjl@mox.example"}, "mjl")
	if err != nil {
		t.Fatalf("mobileconfig: %v", err)
	}
	if s := string(buf); strings.Contains(s, "EmailAuthCRAMMD5") || strings.Count(s, "<string>EmailAuthPassword</string>") != 2 {
		t.Fatalf("mobileconfig: %s", s)
	}
}
