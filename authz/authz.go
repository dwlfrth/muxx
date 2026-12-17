// Package authz decides what an authenticated account may do. Every
// permission decision goes through Check, so new permissions and backends are
// added here without changing callers.
//
// Backends, any one granting is enough: the Admin flag of an account in the
// configuration, the groups from the identity provider (OIDC AdminGroups), and
// OpenFGA if configured.
package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

// Actions. In OpenFGA, an action is the relation checked.
const (
	ActionAdmin = "admin" // Use the web admin pages.
)

// Request asks whether Account may do Action on Object. An empty Object means
// the server itself, OpenFGA.Object in the configuration.
type Request struct {
	Account string
	Groups  []string // From the identity provider, for single sign-on sessions.
	Action  string
	Object  string
}

// Check returns whether req is allowed. An error means no backend could decide;
// the caller must deny.
func Check(ctx context.Context, log mlog.Log, req Request) (bool, error) {
	if req.Action == ActionAdmin && req.Object == "" {
		if acc, ok := mox.Conf.Account(req.Account); ok && acc.Admin {
			return true, nil
		}
		if oidc := mox.Conf.Static.OIDC; oidc != nil && slices.ContainsFunc(req.Groups, func(g string) bool { return slices.Contains(oidc.AdminGroups, g) }) {
			return true, nil
		}
	}
	if fga := mox.Conf.Static.OpenFGA; fga != nil {
		allowed, err := openFGACheck(ctx, *fga, req)
		if err != nil {
			log.Errorx("openfga check", err, slog.String("account", req.Account), slog.String("action", req.Action))
		}
		return allowed, err
	}
	return false, nil
}

var openFGAClient = &http.Client{Timeout: 10 * time.Second}

// shortcut: no caching, one OpenFGA call per admin request; add a short-lived
// cache if it shows in latency.
func openFGACheck(ctx context.Context, fga config.OpenFGA, req Request) (bool, error) {
	object := req.Object
	if object == "" {
		object = fga.Object
	}
	type tupleKey struct {
		User     string `json:"user"`
		Relation string `json:"relation"`
		Object   string `json:"object"`
	}
	body := struct {
		TupleKey             tupleKey `json:"tuple_key"`
		AuthorizationModelID string   `json:"authorization_model_id,omitempty"`
	}{tupleKey{"user:" + req.Account, req.Action, object}, fga.AuthorizationModelID}
	buf, err := json.Marshal(body)
	if err != nil {
		return false, err
	}
	u := strings.TrimRight(fga.URL, "/") + "/stores/" + fga.StoreID + "/check"
	hreq, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(buf))
	if err != nil {
		return false, fmt.Errorf("making request: %v", err)
	}
	hreq.Header.Set("Content-Type", "application/json")
	if fga.APITokenFile != "" {
		token, err := os.ReadFile(mox.ConfigDirPath(fga.APITokenFile))
		if err != nil {
			return false, fmt.Errorf("reading api token file: %v", err)
		}
		hreq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	resp, err := openFGAClient.Do(hreq)
	if err != nil {
		return false, fmt.Errorf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Only the status: the body may echo the request.
		return false, fmt.Errorf("response status %s", resp.Status)
	}
	var result struct {
		Allowed bool `json:"allowed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&result); err != nil {
		return false, fmt.Errorf("parsing response: %v", err)
	}
	return result.Allowed, nil
}
