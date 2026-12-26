package rdap

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/mlog"
)

func TestLookupLastDomainRegistration(t *testing.T) {
	log := mlog.New("rdap", nil)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer func(s string) { bootstrapURL = s }(bootstrapURL)
	bootstrapURL = srv.URL + "/dns.json"

	mux.HandleFunc("GET /dns.json", func(w http.ResponseWriter, r *http.Request) {
		// The first server for .example fails, the next is tried. co.example has its own.
		fmt.Fprintf(w, `{"version": "1.0", "services": [
			[["example"], ["%[1]s/bad/", "%[1]s/tld/"]],
			[["co.example"], ["%[1]s/co/"]]
		]}`, srv.URL)
	})
	mux.HandleFunc("GET /bad/domain/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"title": "try later"}`, http.StatusServiceUnavailable)
	})
	mux.HandleFunc("GET /co/domain/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}]}`)
	})
	mux.HandleFunc("GET /tld/domain/{name}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("name") {
		case "a.example":
			fmt.Fprint(w, `{"events": [
				{"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
				{"eventAction": "reregistration", "eventDate": "2023-01-01T00:00:00Z"},
				{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"},
				{"eventAction": "registration", "eventDate": "2999-01-01T00:00:00Z"}
			]}`)
		case "noevents.example":
			fmt.Fprint(w, `{}`)
		case "large.example":
			fmt.Fprint(w, `{"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}], "ldhName": "`+strings.Repeat("a", responseSizeMax)+`"}`)
		default:
			http.NotFound(w, r)
		}
	})

	check := func(domain, exp string, expErr error) {
		t.Helper()
		tm, err := LookupLastDomainRegistration(context.Background(), log, dns.Domain{ASCII: domain})
		if !errors.Is(err, expErr) || err == nil && tm.Format(time.DateOnly) != exp {
			t.Fatalf("%s: got %v, %v, expected %v, %v", domain, tm, err, exp, expErr)
		}
	}
	check("a.example", "2023-01-01", nil)
	check("x.co.example", "2020-01-01", nil)
	check("noevents.example", "", ErrNoRegistration)
	check("unknown.example", "", ErrNoDomain)
	check("a.other", "", ErrNoRDAP)

	if _, err := LookupLastDomainRegistration(context.Background(), log, dns.Domain{ASCII: "large.example"}); err == nil {
		t.Fatalf("lookup with too large response succeeded")
	}
}
