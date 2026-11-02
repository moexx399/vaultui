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

func TestMatchAliases(t *testing.T) {
	alias := func(entity, name, mount string, metadata, custom map[string]any) map[string]any {
		return map[string]any{"canonical_id": entity, "name": name, "mount_path": mount, "mount_accessor": "acc_" + mount, "metadata": metadata, "custom_metadata": custom}
	}
	keyInfo := map[string]any{
		"a1": alias("e1", "jane", "auth/oidc/", map[string]any{"email": "Jane@Example.com"}, nil),
		"a2": alias("e1", "jdoe", "auth/ldap/", nil, map[string]any{"employee_id": "42"}),
		"a3": alias("e2", "bob", "auth/oidc/", map[string]any{"email": "bob@example.com"}, map[string]any{"employee_id": "42"}),
		"a4": alias("e3", "svc", "auth/approle/", nil, nil),
	}
	entities := func(qs ...metadataQuery) []string {
		var ids []string
		for id := range matchAliases(keyInfo, qs) {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		return ids
	}

	if got := entities(metadataQuery{"email", "jane@example.com"}); !slices.Equal(got, []string{"e1"}) {
		t.Errorf("value should match case-insensitively: %v", got)
	}
	if got := entities(metadataQuery{"employee_id", "42"}); !slices.Equal(got, []string{"e1", "e2"}) {
		t.Errorf("should search metadata and custom_metadata on every mount: %v", got)
	}
	if got := entities(metadataQuery{"email", "jane@example.com"}, metadataQuery{"employee_id", "42"}); !slices.Equal(got, []string{"e1"}) {
		t.Errorf("queries may be satisfied by aliases on different mounts: %v", got)
	}
	if got := entities(metadataQuery{"email", "bob@example.com"}, metadataQuery{"employee_id", "7"}); len(got) != 0 {
		t.Errorf("every query must match: %v", got)
	}
	if got := entities(metadataQuery{"EMAIL", "jane@example.com"}); len(got) != 0 {
		t.Errorf("keys should match exactly: %v", got)
	}

	ms := matchAliases(keyInfo, []metadataQuery{{"employee_id", "42"}, {"email", "jane@example.com"}})["e1"]
	want := []metadataMatch{
		{"email", "Jane@Example.com", "jane", "auth/oidc/", "acc_auth/oidc/"},
		{"employee_id", "42", "jdoe", "auth/ldap/", "acc_auth/ldap/"},
	}
	if !slices.Equal(ms, want) {
		t.Fatalf("matches %+v, want %+v", ms, want)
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
		Matches: []metadataMatch{{"email", "jane", "jane", "auth/oidc/", "acc"}},
	}}})
	for _, s := range []string{"1 identity match email=Jane", "alias jane on auth/oidc/ (acc)", "Aliases: jane [auth/oidc/]", "Groups: (none)"} {
		if !strings.Contains(f.View(), s) {
			t.Fatalf("results missing %q:\n%s", s, f.View())
		}
	}
	f, _ = f.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if u.screen != isForm || u.inputs[0].Value() != "Jane" {
		t.Fatalf("esc should return to the filled form: screen %d", u.screen)
	}
	f, _ = f.Update(identityMatchesMsg{})
	if !strings.Contains(f.View(), "No identities match email=Jane.") {
		t.Fatalf("no results:\n%s", f.View())
	}
}
