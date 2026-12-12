package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hashicorp/vault/api"
)

// fakeEntities serves identity/entity/name for entities named
// component-sys-0 .. component-sys-(n-1), each with system=sys metadata,
// and counts the entity reads.
func fakeEntities(t *testing.T, n int) (*api.Client, *atomic.Int64) {
	t.Helper()
	var reads atomic.Int64
	names := make([]any, n)
	for i := range n {
		names[i] = fmt.Sprintf("component-sys-%d", i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := strings.CutPrefix(r.URL.Path, "/v1/identity/entity/name")
		switch {
		case !ok:
			http.NotFound(w, r)
		case name == "" || name == "/": // the listing
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": names}})
		default:
			reads.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"name": strings.TrimPrefix(name, "/"), "metadata": map[string]any{"system": "sys"},
			}})
		}
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken("test")
	return client, &reads
}

func TestSearchAsksBeforeReadingManyCandidates(t *testing.T) {
	pattern, err := parseNamePattern("component-{system}-{name}")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	queries := []metadataQuery{{"name", "x"}} // blank system: prefix "component-"

	client, reads := fakeEntities(t, confirmCandidates+1)
	r, err := searchIdentities(ctx, client, pattern, queries, confirmCandidates)
	if err != nil {
		t.Fatal(err)
	}
	if r.Unread != confirmCandidates+1 || r.Prefix != "component-" || r.Listed != confirmCandidates+1 || reads.Load() != 0 {
		t.Fatalf("over the limit: unread %d, prefix %q, listed %d, %d reads", r.Unread, r.Prefix, r.Listed, reads.Load())
	}
	// Confirmed (no limit), every candidate is read.
	if r, err = searchIdentities(ctx, client, pattern, queries, 0); err != nil {
		t.Fatal(err)
	}
	if r.Unread != 0 || reads.Load() != confirmCandidates+1 || len(r.Rejected) != confirmCandidates+1 {
		t.Fatalf("confirmed: unread %d, %d reads, %d rejected", r.Unread, reads.Load(), len(r.Rejected))
	}

	// At the limit, the search reads without asking.
	client, reads = fakeEntities(t, confirmCandidates)
	r, err = searchIdentities(ctx, client, pattern, []metadataQuery{{"system", "sys"}}, confirmCandidates)
	if err != nil {
		t.Fatal(err)
	}
	if r.Unread != 0 || reads.Load() != confirmCandidates || len(r.Matches) != confirmCandidates {
		t.Fatalf("at the limit: unread %d, %d reads, %d matches", r.Unread, reads.Load(), len(r.Matches))
	}
}

func TestLoadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "no config at "+path) {
		t.Fatalf("missing file: %v", err)
	}
	write(`{"name_pattern": "component-{system}-{name}", "metadata_keys": [" email ", "name", "email"]}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.MetadataKeys, []string{"system", "name", "email"}) {
		t.Fatalf("keys: %v", c.MetadataKeys)
	}
	if want := []patternPart{{Literal: "component-"}, {Key: "system"}, {Literal: "-"}, {Key: "name"}}; !slices.Equal(c.pattern, want) {
		t.Fatalf("pattern: %+v", c.pattern)
	}
	for name, content := range map[string]string{
		"misspelled field": `{"name_pattern": "a-{b}", "metadata_key": ["email"]}`,
		"no pattern":       `{"metadata_keys": ["email"]}`,
		"no keys":          `{"name_pattern": "literal-"}`,
		"blank key":        `{"name_pattern": "a-{b}", "metadata_keys": ["email", " "]}`,
		"empty {}":         `{"name_pattern": "a-{}"}`,
		"unclosed {":       `{"name_pattern": "a-{b"}`,
		"nested {":         `{"name_pattern": "a-{{b}}"}`,
		"stray }":          `{"name_pattern": "a-b}"}`,
		"invalid JSON":     `{"name_pattern": `,
		"trailing content": `{"name_pattern": "a-{b}"} {}`,
	} {
		write(content)
		if _, err := loadConfig(path); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestNamePrefix(t *testing.T) {
	pattern, err := parseNamePattern("component-{system}-{name}-x")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		queries []metadataQuery
		want    string
	}{
		{[]metadataQuery{{"system", "pay"}, {"name", "api"}}, "component-pay-api-x"},
		{[]metadataQuery{{"name", "api"}, {"system", "pay"}}, "component-pay-api-x"},
		{[]metadataQuery{{"system", "pay"}}, "component-pay-"},
		{[]metadataQuery{{"name", "api"}}, "component-"}, // a blank key ends the prefix
		{[]metadataQuery{{"other", "1"}}, "component-"},
	} {
		if got := namePrefix(pattern, c.queries); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.queries, got, c.want)
		}
	}
}

func TestMatchEntity(t *testing.T) {
	alias := func(name, mount string, metadata, custom map[string]any) any {
		return map[string]any{"name": name, "mount_path": mount, "mount_accessor": "acc_" + mount, "metadata": metadata, "custom_metadata": custom}
	}
	jane := map[string]any{
		"metadata": map[string]any{"Team": "Infra"},
		"aliases": []any{
			alias("jane", "auth/oidc/", map[string]any{"email": "Jane@Example.com"}, nil),
			alias("jdoe", "auth/ldap/", nil, map[string]any{"employee_id": "42"}),
		},
	}
	noAliases := map[string]any{"metadata": map[string]any{"email": "svc@example.com"}, "aliases": nil}

	if got := matchEntity(noAliases, []metadataQuery{{"email", "svc@example.com"}}); !slices.Equal(got, []metadataMatch{{Key: "email", Value: "svc@example.com"}}) {
		t.Errorf("entity metadata, no aliases: %+v", got)
	}
	if got := matchEntity(jane, []metadataQuery{{"EMAIL", "jane@example.com"}}); len(got) != 1 || got[0].Value != "Jane@Example.com" {
		t.Errorf("keys and values should match case-insensitively: %+v", got)
	}
	if got := matchEntity(jane, []metadataQuery{{"email", "jane@example.com"}, {"employee_id", "7"}}); got != nil {
		t.Errorf("every query must match: %+v", got)
	}
	if got := matchEntity(jane, []metadataQuery{{"team", "other"}}); got != nil {
		t.Errorf("wrong value: %+v", got)
	}

	// Queries may be satisfied by the entity and by aliases on different mounts.
	got := matchEntity(jane, []metadataQuery{{"team", "infra"}, {"employee_id", "42"}, {"email", "jane@example.com"}})
	want := []metadataMatch{
		{"email", "Jane@Example.com", "jane", "auth/oidc/", "acc_auth/oidc/"},
		{"employee_id", "42", "jdoe", "auth/ldap/", "acc_auth/ldap/"},
		{Key: "team", Value: "Infra"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("matches %+v, want %+v", got, want)
	}
}

func TestIdentitySearchForm(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	path, err := configPath()
	if err != nil {
		t.Fatal(err)
	}

	f := newIdentitySearch(session{})
	if v := f.View(); !strings.Contains(v, "no config at") {
		t.Fatalf("missing config view:\n%s", v)
	}
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyEnter}) // must not panic without fields
	if _, cmd := f.Update(tea.KeyMsg{Type: tea.KeyEsc}); cmd == nil || cmd() != (backMsg{}) {
		t.Fatal("esc should go back")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"name_pattern": "user-{email}", "metadata_keys": ["employee_id", "team"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f = newIdentitySearch(session{})
	v := f.View()
	for _, k := range []string{"email", "employee_id", "team"} {
		if !strings.Contains(v, k) {
			t.Fatalf("form missing %q:\n%s", k, v)
		}
	}
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(f.View(), "enter a value for at least one key") {
		t.Fatalf("empty search:\n%s", f.View())
	}

	// shift+tab wraps to the last field and tab comes back around to it.
	u := f.(*identitySearch)
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if u.focus != 2 {
		t.Fatalf("shift+tab: focus %d", u.focus)
	}
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyTab})
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("Jane")})
	if u.inputs[0].Value() != "Jane" {
		t.Fatalf("typed into the wrong field: %q", u.inputs[0].Value())
	}
	f, cmd := f.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || u.screen != isSearching || !slices.Equal(u.queries, []metadataQuery{{"email", "Jane"}}) {
		t.Fatalf("search: screen %d, queries %+v", u.screen, u.queries)
	}

	f, _ = f.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	f, _ = f.Update(searchResultMsg{result: searchResult{
		Prefix: "user-Jane", Listed: 5, Rejected: []string{"user-janet"},
		Matches: []identityMatch{{
			Data: map[string]any{
				"name": "user-jane", "id": "e1", "disabled": true,
				"metadata": map[string]any{"team": "infra", "email": "jane"},
				"policies": []any{"dev"}, "group_ids": []any{"g1"},
				"aliases": []any{map[string]any{"name": "jane", "mount_path": "auth/oidc/", "mount_accessor": "acc", "custom_metadata": map[string]any{"email": "jane"}}},
			},
			Matches: []metadataMatch{{"email", "jane", "jane", "auth/oidc/", "acc"}, {Key: "email", Value: "jane"}},
		}},
	}})
	for _, s := range []string{
		"1 verified identity for email=Jane", `5 names listed • 2 candidates starting with "user-Jane" • 1 rejected on metadata`,
		"user-jane e1 disabled", "email=jane  alias jane on auth/oidc/ (acc)", "email=jane  entity metadata",
		"Metadata: email=jane, team=infra", "jane on auth/oidc/ (acc)", "custom metadata: email=jane",
		"Policies: dev", "Group IDs: g1", "Rejected: user-janet",
	} {
		if !strings.Contains(f.View(), s) {
			t.Fatalf("results missing %q:\n%s", s, f.View())
		}
	}
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if u.screen != isForm || u.inputs[0].Value() != "Jane" {
		t.Fatalf("esc should return to the filled form: screen %d", u.screen)
	}
	f, _ = f.Update(searchResultMsg{result: searchResult{Prefix: "user-Jane", Listed: 3}})
	if !strings.Contains(f.View(), "0 verified identities for email=Jane") || !strings.Contains(f.View(), "3 names listed • 0 candidates") {
		t.Fatalf("no results:\n%s", f.View())
	}

	// Too many candidates: ask, and esc goes back to the form or enter reads them all.
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyEsc})
	f, _ = f.Update(searchResultMsg{result: searchResult{Prefix: "user-", Listed: 900, Unread: 812}})
	if u.screen != isConfirm || !strings.Contains(f.View(), `812 of 900 entity names start with "user-"`) || !strings.Contains(f.View(), "enter read all 812") {
		t.Fatalf("confirm: screen %d\n%s", u.screen, f.View())
	}
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if u.screen != isForm {
		t.Fatalf("esc from confirm: screen %d", u.screen)
	}
	f, _ = f.Update(searchResultMsg{result: searchResult{Prefix: "user-", Listed: 900, Unread: 812}})
	if _, cmd := f.Update(tea.KeyMsg{Type: tea.KeyEnter}); cmd == nil || u.screen != isSearching {
		t.Fatalf("enter from confirm: screen %d", u.screen)
	}
}
