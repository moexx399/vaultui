package main

import (
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hashicorp/vault/api"
)

// fakeTokens serves auth/token/accessors and auth/token/lookup-accessor:
// "mine-old" and "mine-new" belong to entity e1, "other" to e2, "gone" was
// revoked after the listing and "broken" fails. With denied, the listing
// is refused.
func fakeTokens(t *testing.T, denied bool) *api.Client {
	t.Helper()
	tokens := map[string]map[string]any{
		"mine-old": {"accessor": "mine-old", "display_name": "ldap-jane", "type": "service", "entity_id": "e1",
			"path": "auth/ldap/login/jane", "policies": []string{"default", "ldap-admins"}, "identity_policies": []string{"grp"},
			"creation_time": 1000, "expire_time": "2030-01-01T00:00:00Z"},
		"mine-new": {"accessor": "mine-new", "display_name": "oidc-jane@example.com", "type": "service", "entity_id": "e1",
			"path": "auth/oidc/oidc/callback", "policies": []string{"default", "oidc-role"}, "creation_time": 2000, "expire_time": nil},
		"other": {"accessor": "other", "display_name": "ldap-bob", "entity_id": "e2", "path": "auth/ldap/login/bob", "policies": []string{"bob"}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token/accessors":
			if denied {
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": []string{"mine-old", "other", "gone", "broken", "mine-new"}}})
		case "/v1/auth/token/lookup-accessor":
			var body struct{ Accessor string }
			json.NewDecoder(r.Body).Decode(&body)
			switch tok, ok := tokens[body.Accessor]; {
			case ok:
				json.NewEncoder(w).Encode(map[string]any{"data": tok})
			case body.Accessor == "gone":
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]any{"errors": []string{"1 error occurred:\n\t* invalid accessor\n\n"}})
			default:
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]any{"errors": []string{"storage unavailable"}})
			}
		case "/v1/sys/policies/acl/ldap-admins":
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"policy": `path "kv/team/*" { capabilities = ["read"] }`}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	cfg.MaxRetries = 0
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken("test")
	return client
}

func TestScanTokens(t *testing.T) {
	progress := &scanProgress{}
	tokens, scan, err := scanTokens(context.Background(), fakeTokens(t, false), []string{"e1"}, progress)
	if err != nil {
		t.Fatal(err)
	}
	if scan.Scanned != 3 || scan.Gone != 1 || scan.Failed != 1 || !strings.Contains(scan.FailErr, "storage unavailable") {
		t.Fatalf("scan: %+v", scan)
	}
	if progress.done.Load() != 5 || progress.total.Load() != 5 {
		t.Fatalf("progress %d/%d", progress.done.Load(), progress.total.Load())
	}
	// Only e1's tokens, newest first.
	if len(tokens) != 2 || tokens[0].Accessor != "mine-new" || tokens[1].Accessor != "mine-old" {
		t.Fatalf("tokens: %+v", tokens)
	}
	old := tokens[1]
	if !old.Created.Equal(time.Unix(1000, 0)) || old.Expires.Year() != 2030 || !slices.Equal(old.IdentityPolicies, []string{"grp"}) || !tokens[0].Expires.IsZero() {
		t.Fatalf("token fields: %+v", old)
	}

	if _, _, err := scanTokens(context.Background(), fakeTokens(t, true), []string{"e1"}, nil); err != errTokenScanDenied {
		t.Fatalf("denied: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := scanTokens(ctx, fakeTokens(t, false), []string{"e1"}, nil); err == nil {
		t.Fatal("a cancelled scan should fail")
	}
}

func tokenReport() *Report {
	return &Report{
		Context: "prd", Address: "https://vault", Username: "jane",
		Entities: []Entity{{ID: "e1", Name: "jane",
			Aliases: []Alias{{Name: "jane", MountPath: "auth/ldap/"}, {Name: "jane@example.com", MountPath: "auth/oidc/"}},
			Groups: []Group{
				{ID: "g1", Name: "okta-admins", Policies: []string{"grp"}, Membership: "direct", External: true, Alias: &Alias{Name: "vault-admins", MountPath: "auth/oidc/"}},
				{ID: "g2", Name: "orphan", Membership: "direct", External: true},
			}}},
		Policies:     map[string]string{"grp": `path "kv/*" { capabilities = ["list"] }`},
		PolicyErrors: map[string]string{},
	}
}

func TestReportWithLiveTokens(t *testing.T) {
	now = func() time.Time { return time.Date(2029, 12, 30, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { now = time.Now })
	r := tokenReport()
	text := r.Text()
	for _, s := range []string{"okta-admins  external: vault-admins [auth/oidc/]", "orphan       external, no group alias",
		"as of the user's last login", "Live tokens: not scanned (ctrl+t", "Only group-attached ACL policies"} {
		if !strings.Contains(text, s) {
			t.Errorf("before the scan, missing %q:\n%s", s, text)
		}
	}
	if o := r.Overview(200); !strings.Contains(o, "okta-admins (external: vault-admins [auth/oidc/])") || !strings.Contains(o, "Live tokens: not scanned (ctrl+t)") {
		t.Errorf("overview:\n%s", o)
	}

	ids, known := r.scanInput()
	m, err := liveTokens(context.Background(), fakeTokens(t, false), ids, known, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.applyTokens(m)
	if _, ok := r.Policies["ldap-admins"]; !ok {
		t.Fatalf("token policy not read: %v", r.PolicyErrors)
	}
	if _, ok := r.PolicyErrors["oidc-role"]; !ok {
		t.Fatalf("missing token policy not flagged: %v", r.PolicyErrors)
	}
	e := r.Entities[0]
	if e.Tokens[0].Mount != "auth/oidc/" || e.Tokens[1].Mount != "auth/ldap/" {
		t.Fatalf("mounts: %+v", e.Tokens)
	}
	text = r.Text()
	for _, s := range []string{
		"Live tokens (2, of 3 tokens looked up):",
		"WARNING: INCOMPLETE - 1 token lookups failed: ",
		"ldap-jane  [auth/ldap/]  service, expires " + time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).Local().Format("2006-01-02 15:04"),
		"(in 2d)",
		"oidc-jane@example.com  [auth/oidc/]  service, never expires",
		"Token policies: default, ldap-admins",
		"Identity policies: grp",
		"GROUP AND LIVE-TOKEN POLICY DECLARATIONS",
		"Group-attached and live-token ACL policies are included.",
		"From: token ldap-jane (auth/ldap/)",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("after the scan, missing %q:\n%s", s, text)
		}
	}
	paths := r.Paths()
	i := slices.IndexFunc(paths, func(p pathEntry) bool { return p.Path == "kv/team/*" })
	if i < 0 || !strings.Contains(paths[i].Detail, "ldap-admins: token ldap-jane (auth/ldap/)") ||
		!strings.Contains(paths[i].Detail, "Group and live-token policy declarations") {
		t.Fatalf("paths: %+v", paths)
	}
	if o := r.Overview(200); !strings.Contains(o, "Live tokens (2): oidc-jane@example.com [auth/oidc/]: default, oidc-role; ldap-jane [auth/ldap/]: default, ldap-admins") {
		t.Errorf("overview:\n%s", o)
	}
}

func TestUserPoliciesTokenScan(t *testing.T) {
	fs := flag.NewFlagSet("user-policies", flag.ContinueOnError)
	newFn := userPoliciesDef.flags(fs)
	if err := fs.Parse([]string{"-username", "jane", "-tokens"}); err != nil {
		t.Fatal(err)
	}
	f := newFn(session{Client: fakeTokens(t, false)})
	u := f.(*userPolicies)
	f.Update(tea.WindowSizeMsg{Width: 120, Height: 40})

	// --tokens scans straight after the search.
	if _, cmd := f.Update(reportMsg{report: tokenReport()}); cmd == nil || u.screen != upScanning {
		t.Fatalf("--tokens: screen %d", u.screen)
	}
	if !strings.Contains(u.View(), "Scanning live tokens") || !strings.Contains(u.View(), "esc cancel") {
		t.Fatalf("scanning view:\n%s", u.View())
	}
	// esc cancels, and the cancelled scan's result is ignored.
	cancelled := u.scanSeq
	f.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if u.screen != upBrowsing {
		t.Fatalf("esc: screen %d", u.screen)
	}
	f.Update(tokensMsg{seq: cancelled, scan: tokenScan{Scanned: 9}})
	if u.browser.report.TokensScanned {
		t.Fatal("a cancelled scan was applied")
	}

	// ctrl+t scans again; its result updates the browser, keeping the filter.
	u.browser.filter.SetValue("kv")
	u.browser.refilter()
	if _, cmd := f.Update(tea.KeyMsg{Type: tea.KeyCtrlT}); cmd == nil || u.screen != upScanning {
		t.Fatalf("ctrl+t: screen %d", u.screen)
	}
	ids, known := u.browser.report.scanInput()
	m, err := liveTokens(context.Background(), u.session.Client, ids, known, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.seq = u.scanSeq
	f.Update(m)
	if u.screen != upBrowsing || len(u.browser.report.Entities[0].Tokens) != 2 || u.browser.filter.Value() != "kv" || len(u.browser.entries) != 2 {
		t.Fatalf("after the scan: screen %d, entries %d, filter %q", u.screen, len(u.browser.entries), u.browser.filter.Value())
	}
	if v := u.View(); !strings.Contains(v, "ctrl+t rescan live tokens") || !strings.Contains(v, "failed token lookups") {
		t.Fatalf("browser:\n%s", v)
	}

	// A refused scan says why.
	f.Update(tea.KeyMsg{Type: tea.KeyCtrlT})
	f.Update(tokensMsg{seq: u.scanSeq, err: errTokenScanDenied})
	if u.screen != upBrowsing || !strings.Contains(u.browser.report.Overview(300), `needs "list" and "sudo" on auth/token/accessors`) ||
		strings.Contains(u.browser.report.Overview(300), "ldap-jane") {
		t.Fatalf("denied:\n%s", u.browser.report.Overview(300))
	}
}
