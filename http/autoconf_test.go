package http

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	dto "github.com/prometheus/client_model/go"

	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/webauth"
)

func TestAutodiscover(t *testing.T) {
	// Request by Thunderbird.
	const body = `<?xml version="1.0" encoding="utf-8"?>
    <Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
      <Request>
        <EMailAddress>test@example.org</EMailAddress>
        <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
      </Request>
    </Autodiscover>
`
	var req autodiscoverRequest
	if err := xml.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("unmarshal autodiscover request: %v", err)
	}

	if req.Request.EmailAddress != "test@example.org" {
		t.Fatalf("emailaddress: got %q, expected %q", req.Request.EmailAddress, "test@example.org")
	}
}

// countReader counts the bytes read from r.
type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(buf []byte) (int, error) {
	n, err := c.r.Read(buf)
	c.n += n
	return n, err
}

// TestAutoconfPreLogin checks that autoconfig and autodiscover, which anyone can
// call, read little of a request: autodiscover read a body of any size into
// memory, 859 MB for one of 200 MB, and autoconfig's form parsing wrote file parts
// of any size to temporary files. And that requests are counted per configured
// domain, a label that was never set.
func TestAutoconfPreLogin(t *testing.T) {
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/web/mox.conf")
	mox.ConfigDynamicPath = filepath.Join(filepath.Dir(mox.ConfigStaticPath), "domains.conf")
	mox.MustLoadConfig(true, false)
	for name, l := range mox.Conf.Static.Listeners {
		l.IMAPS.Enabled = true
		l.Submissions.Enabled = true
		mox.Conf.Static.Listeners[name] = l
	}
	defer mox.MustLoadConfig(true, false) // Without the listeners, for other tests.

	cr := &countReader{r: io.MultiReader(strings.NewReader("<Autodiscover><Request><EMailAddress>"), strings.NewReader(strings.Repeat("a", 10<<20)))}
	r := httptest.NewRequest("POST", "/autodiscover/autodiscover.xml", cr)
	rec := httptest.NewRecorder()
	autodiscoverHandle(rec, r)
	if rec.Code != http.StatusBadRequest || cr.n > webauth.PreLoginMaxBody+64*1024 {
		t.Fatalf("autodiscover: status %d after reading %d bytes, expected 400 after at most about %d", rec.Code, cr.n, webauth.PreLoginMaxBody)
	}

	cr = &countReader{r: strings.NewReader("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n" + strings.Repeat("a", 1<<20) + "\r\n--b--\r\n")}
	r = httptest.NewRequest("POST", "/mail/config-v1.1.xml?emailaddress=mjl%40mox.example", cr)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	rec = httptest.NewRecorder()
	count := func() float64 {
		var m dto.Metric
		err := metricAutoconf.WithLabelValues("mox.example").Write(&m)
		if err != nil {
			t.Fatalf("reading metric: %v", err)
		}
		return m.GetCounter().GetValue()
	}
	before := count()
	autoconfHandle(rec, r)
	if cr.n != 0 {
		t.Fatalf("autoconfig read %d bytes of the request body", cr.n)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("autoconfig: status %d, %s", rec.Code, rec.Body.String())
	}
	if after := count(); after != before+1 {
		t.Fatalf("autoconfig metric for mox.example went from %v to %v, expected one more", before, after)
	}
}
