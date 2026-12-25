package main

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/charmbracelet/lipgloss"
	"github.com/hashicorp/vault/api"

	tea "github.com/charmbracelet/bubbletea"
)

// evil has an OSC 52 sequence, a CSI sequence, a C1 control sequence
// introducer, DEL, and a line of its own.
const evil = "x\x1b]52;c;ZXZpbA==\x07\x1b[2J\u009b31m\x7f\nFORGED"

// checkPlain fails if out has a control character other than newline. Tests
// run without a terminal, so lipgloss adds no escape sequences of its own.
func checkPlain(t *testing.T, name, out string) {
	t.Helper()
	if i := strings.IndexFunc(out, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }); i >= 0 {
		t.Errorf("%s: control character %q in output: %q", name, out[i:i+1], out[max(0, i-30):min(len(out), i+30)])
	}
	for l := range strings.Lines(out) {
		if strings.HasPrefix(strings.TrimLeft(l, " │"), "FORGED") {
			t.Errorf("%s: a server string started a line of its own: %q", name, l)
		}
	}
}

// serveJSON serves each path's value as JSON (with a 403 for errors) and
// returns a client for it.
func serveJSON(t *testing.T, paths map[string]any) *api.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := paths[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			body = map[string]any{"errors": []string{evil}}
		}
		json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func data(v map[string]any) map[string]any { return map[string]any{"data": v} }

func TestUserPoliciesShowsNoControlCharacters(t *testing.T) {
	client := serveJSON(t, map[string]any{
		"identity/entity/id": data(map[string]any{"keys": []string{"e1"}, "key_info": map[string]any{
			"e1": map[string]any{"name": "jane"}}}),
		"identity/entity/id/e1": data(map[string]any{
			"name": evil, "policies": []string{evil}, "direct_group_ids": []string{"g1"},
			"aliases": []any{map[string]any{"name": evil, "mount_path": evil}}}),
		"identity/group/id/g1": data(map[string]any{"name": evil, "policies": []string{"hcl", "json", "raw", "denied", evil}}),
		// The escapes in the path label and in the JSON policy only become
		// control characters once parsed.
		"sys/policies/acl/hcl":  data(map[string]any{"policy": "path \"a\\u001b]52;c;eA==\\u0007\\u009b\" {\n\tcapabilities = [\"read\"] # \x1b]52;c;eA==\x07\r\n\tmin_wrapping_ttl = 1\n}"}),
		"sys/policies/acl/json": data(map[string]any{"policy": `{"path": {"b\u001b[2J\u009b": {"capabilities": ["\u001b[2J\u009b\u007f"]}}}`}),
		"sys/policies/acl/raw":  data(map[string]any{"policy": "unknown \"\x1b]52;c;eA==\x07\" {}\nsecond line"}),
	})
	r, err := lookup(context.Background(), client, "", "jane")
	if err != nil {
		t.Fatal(err)
	}
	u := newUserPolicies(session{Client: client}, "", "jane").(*userPolicies)
	u.Update(tea.WindowSizeMsg{Width: 200, Height: 200})
	u.Update(reportMsg{report: r})
	if len(u.browser.entries) != 2 {
		t.Fatalf("entries: %+v", u.browser.entries)
	}
	for range u.browser.entries {
		checkPlain(t, "paths", u.View())
		u.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	u.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	full := u.View()
	checkPlain(t, "full report", full)
	// Policy text keeps its line breaks and indentation.
	for _, s := range []string{"\n  min_wrapping_ttl = 1", "\nsecond line"} {
		if !strings.Contains(full, s) {
			t.Errorf("full report is missing %q:\n%s", s, full)
		}
	}

	_, err = client.Logical().Read("denied")
	u.Update(reportMsg{err: err})
	checkPlain(t, "error", u.View())
	if !strings.Contains(u.View(), "Code: 403") {
		t.Errorf("error not shown:\n%s", u.View())
	}
}

func TestIdentitySearchShowsNoControlCharacters(t *testing.T) {
	entity := data(map[string]any{
		"name": evil, "id": evil, "policies": []string{evil}, "group_ids": []string{evil},
		"metadata": map[string]any{"system": "pay", evil: evil},
		"aliases": []any{map[string]any{"name": evil, "mount_path": evil, "mount_accessor": evil,
			"metadata": map[string]any{"system": "pay", evil: evil}, "custom_metadata": map[string]any{evil: evil}}},
	})
	client := serveJSON(t, map[string]any{
		"identity/entity/name":       data(map[string]any{"keys": []string{"a-ok", "a-" + evil}}),
		"identity/entity/name/a-ok":  entity,
		"identity/entity/name/a-bad": entity,
	})
	queries := []metadataQuery{{"system", "pay"}}
	u := &identitySearch{session: session{Client: client}, queries: queries, cfg: config{NamePattern: "a-{system}"}}
	u.Update(tea.WindowSizeMsg{Width: 200, Height: 200})
	u.Update(searchResultMsg{result: searchResult{Rejected: []string{str(evil)},
		Matches: []identityMatch{{entity["data"].(map[string]any), matchEntity(entityData(t, client), queries)}}}})
	checkPlain(t, "results", u.View())
	if !strings.Contains(u.View(), "Verified") {
		t.Fatalf("no match shown:\n%s", u.View())
	}

	_, err := searchIdentities(context.Background(), client, nil, queries, 0)
	if err == nil {
		t.Fatal("expected the second entity to be denied")
	}
	u.Update(searchResultMsg{err: err})
	checkPlain(t, "error", u.View())
	if !strings.Contains(u.View(), "Code: 403") {
		t.Errorf("error not shown:\n%s", u.View())
	}
}

func entityData(t *testing.T, client *api.Client) map[string]any {
	t.Helper()
	s, err := client.Logical().Read("identity/entity/name/a-ok")
	if err != nil {
		t.Fatal(err)
	}
	return s.Data
}

func TestReplicationStatusShowsNoControlCharacters(t *testing.T) {
	srv := fakeVault(t, true, 200, evil, func() map[string]any {
		peers := []map[string]any{{"node_id": evil, "api_address": evil, "connection_status": evil, "last_heartbeat": evil,
			"clock_skew_ms": evil, "replication_primary_canary_age_ms": evil}}
		return map[string]any{
			"dr": map[string]any{"mode": "primary", "state": evil, "cluster_id": evil, "merkle_root": evil,
				"known_secondaries": []string{evil + "2"}, "secondaries": peers},
			"performance": map[string]any{"mode": "secondary", "state": evil, "secondary_id": evil, "connection_state": evil,
				"primary_cluster_addr": evil, "primaries": peers},
		}
	})
	env := map[string]string{"VAULT_ADDR": srv.URL, "VAULT_SKIP_VERIFY": "true"}
	c := fetchCluster(context.Background(), []string{"prd"}, env, statusOptions{Timeout: 2 * time.Second})
	if c.Err != "" || len(c.Modes) != 2 {
		t.Fatalf("cluster: %+v", c)
	}
	name := pkix.Name{CommonName: evil}
	describeCert(c.TLS, &x509.Certificate{Subject: name, Issuer: name, DNSNames: []string{evil}, SerialNumber: big.NewInt(1)}, time.Now())

	r := newWatchingStatus(t)
	r.Update(tea.WindowSizeMsg{Width: 400, Height: 200})
	r.Update(statusMsg{id: r.id, tops: buildTopologies([]*cluster{c})})
	checkPlain(t, "status", r.View())
	r.Update(statusMsg{id: r.id, err: errors.New(evil)})
	checkPlain(t, "error", r.View())
}

func TestAppErrorsShowNoControlCharacters(t *testing.T) {
	var m tea.Model = newApp("", nil, nil)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m, _ = m.Update(connectedMsg{err: errors.New(evil + strings.Repeat(" word", 30) + " permission denied")})
	checkPlain(t, "no contexts", m.View())
	m, _ = m.Update(contextsMsg{names: []string{"prd"}})
	checkPlain(t, "contexts", m.View())
	if !strings.Contains(m.View(), "permission denied") || lipgloss.Width(m.View()) > 80 {
		t.Errorf("a long error should wrap:\n%s", m.View())
	}
}

func TestCleanText(t *testing.T) {
	const in = "a\tb\r\nc\rd\x1b\u0085\u009b\x7f\x00é"
	if got, want := cleanText(in), "a\tb\nc d\ufffd \ufffd\ufffd\ufffdé"; got != want {
		t.Errorf("cleanText: %q, want %q", got, want)
	}
	if got, want := clean(in), "a b  c d\ufffd \ufffd\ufffd\ufffdé"; got != want {
		t.Errorf("clean: %q, want %q", got, want)
	}
	if got := clean("a\x9bb"); got != "a\ufffdb" { // a raw C1 byte, not UTF-8
		t.Errorf("invalid UTF-8: %q", got)
	}
}
