package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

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
	write(`{"metadata_keys": [" email ", "employee_id", "email"]}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.MetadataKeys, []string{"email", "employee_id"}) {
		t.Fatalf("keys: %v", c.MetadataKeys)
	}
	for name, content := range map[string]string{
		"misspelled field": `{"metadata_key": ["email"]}`,
		"no keys":          `{"metadata_keys": []}`,
		"blank key":        `{"metadata_keys": ["email", " "]}`,
		"invalid JSON":     `{"metadata_keys": `,
		"trailing content": `{"metadata_keys": ["email"]} {}`,
	} {
		write(content)
		if _, err := loadConfig(path); err == nil {
			t.Errorf("%s: expected an error", name)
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
	if err := os.WriteFile(path, []byte(`{"metadata_keys": ["email", "employee_id", "team"]}`), 0o600); err != nil {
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
	f, _ = f.Update(identityMatchesMsg{matches: []identityMatch{{
		Entity:  Entity{ID: "e1", Name: "jane", Aliases: []Alias{{"jane", "auth/oidc/"}}},
		Matches: []metadataMatch{{"email", "jane", "jane", "auth/oidc/", "acc"}, {Key: "email", Value: "jane"}},
	}}})
	for _, s := range []string{"1 identity match email=Jane", "alias jane on auth/oidc/ (acc)", "email=jane  entity metadata", "Aliases: jane [auth/oidc/]", "Groups: (none)"} {
		if !strings.Contains(f.View(), s) {
			t.Fatalf("results missing %q:\n%s", s, f.View())
		}
	}
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if u.screen != isForm || u.inputs[0].Value() != "Jane" {
		t.Fatalf("esc should return to the filled form: screen %d", u.screen)
	}
	f, _ = f.Update(identityMatchesMsg{scanned: 3})
	if !strings.Contains(f.View(), "No identities match email=Jane (searched 3 entities).") {
		t.Fatalf("no results:\n%s", f.View())
	}
}
