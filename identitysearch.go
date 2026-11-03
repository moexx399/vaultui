package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/hashicorp/vault/api"
)

var identitySearchDef = functionDef{
	name:         "identity-search",
	needsSession: true,
	description:  "Find identities by the metadata keys in your config file, on entities and aliases across all auth mounts",
	flags: func(*flag.FlagSet) func(session) function {
		return newIdentitySearch
	},
}

// metadataQuery is a value to look for under one metadata key.
type metadataQuery struct{ Key, Value string }

// metadataMatch is where a query was satisfied: on an alias, or on the entity
// itself when Alias is empty.
type metadataMatch struct {
	Key, Value                 string
	Alias, MountPath, Accessor string
}

// identityMatch is an entity satisfying every query of a search.
type identityMatch struct {
	Entity  Entity
	Matches []metadataMatch
}

// searchIdentities finds the entities satisfying every query and reports how
// many entities it searched. No listing carries entity metadata, and the alias
// listing omits entities without aliases, so it reads every entity; each read
// also carries the metadata of the entity's aliases on every mount accessor.
func searchIdentities(ctx context.Context, client *api.Client, queries []metadataQuery) ([]identityMatch, int, error) {
	list, err := client.Logical().ListWithContext(ctx, "identity/entity/id")
	if err != nil {
		return nil, 0, fmt.Errorf("list entities: %w", err)
	}
	if list == nil {
		return nil, 0, nil
	}
	all := strs(list.Data["keys"])
	found, errs := make([][]metadataMatch, len(all)), make([]error, len(all))
	parallel(len(all), func(i int) {
		s, err := client.Logical().ReadWithContext(ctx, "identity/entity/id/"+all[i])
		switch {
		case err != nil:
			errs[i] = fmt.Errorf("read entity %s: %w", all[i], err)
		case s != nil: // otherwise deleted since the listing
			found[i] = matchEntity(s.Data, queries)
		}
	})
	byEntity := map[string][]metadataMatch{}
	var ids []string
	for i, id := range all {
		if errs[i] != nil {
			return nil, 0, errs[i]
		}
		if found[i] != nil {
			byEntity[id] = found[i]
			ids = append(ids, id)
		}
	}
	entities, err := readEntities(ctx, client, ids)
	if err != nil {
		return nil, 0, err
	}
	out := make([]identityMatch, len(entities))
	for i, e := range entities {
		out[i] = identityMatch{e, byEntity[e.ID]}
	}
	return out, len(all), nil
}

// matchEntity returns where a read entity satisfies queries, or nil unless it
// satisfies all of them. They may be satisfied by the entity's own metadata or
// by different aliases, so on different mounts. An alias's metadata (set by
// the auth method) and custom_metadata both count; keys and values match
// case-insensitively.
func matchEntity(data map[string]any, queries []metadataQuery) []metadataMatch {
	aliases, _ := data["aliases"].([]any)
	var out []metadataMatch
	for _, q := range queries {
		before := len(out)
		if value, ok := metadataValue(data["metadata"], q); ok {
			out = append(out, metadataMatch{Key: q.Key, Value: value})
		}
		for _, a := range aliases {
			am, _ := a.(map[string]any)
			for _, field := range []string{"metadata", "custom_metadata"} {
				if value, ok := metadataValue(am[field], q); ok {
					out = append(out, metadataMatch{q.Key, value, str(am["name"]), str(am["mount_path"]), str(am["mount_accessor"])})
					break
				}
			}
		}
		if len(out) == before {
			return nil
		}
	}
	slices.SortFunc(out, func(a, b metadataMatch) int {
		return cmp.Or(cmp.Compare(a.Key, b.Key), cmp.Compare(a.MountPath, b.MountPath), cmp.Compare(a.Alias, b.Alias))
	})
	return out
}

// metadataValue returns the value in metadata that satisfies q, as stored.
func metadataValue(metadata any, q metadataQuery) (string, bool) {
	md, _ := metadata.(map[string]any)
	for k, v := range md {
		if value := str(v); strings.EqualFold(k, q.Key) && strings.EqualFold(value, q.Value) {
			return value, true
		}
	}
	return "", false
}

func renderIdentityMatches(matches []identityMatch, scanned int, queries []metadataQuery) string {
	var terms []string
	for _, q := range queries {
		terms = append(terms, q.Key+"="+q.Value)
	}
	searched := strings.Join(terms, ", ")
	if len(matches) == 0 {
		return fmt.Sprintf("No identities match %s (searched %d %s).", searched, scanned, plural(scanned, "entity", "entities"))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s match %s\n", len(matches), plural(len(matches), "identity", "identities"), searched)
	for _, m := range matches {
		e := m.Entity
		b.WriteString("\n" + headSt.Render(e.Name) + " " + dimSt.Render(e.ID) + "\n")
		for _, mm := range m.Matches {
			source := "entity metadata"
			if mm.Alias != "" {
				source = fmt.Sprintf("alias %s on %s (%s)", mm.Alias, mm.MountPath, mm.Accessor)
			}
			fmt.Fprintf(&b, "  %s=%s  %s\n", mm.Key, mm.Value, dimSt.Render(source))
		}
		var aliases []string
		for _, a := range e.Aliases {
			aliases = append(aliases, fmt.Sprintf("%s [%s]", a.Name, a.MountPath))
		}
		var groups []string
		for _, g := range e.Groups {
			groups = append(groups, fmt.Sprintf("%s (%s)", g.Name, g.Membership))
		}
		fmt.Fprintf(&b, "  Aliases: %s\n  Groups: %s\n", orNone(aliases), orNone(groups))
	}
	return b.String()
}

func orNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

type isScreen int

const (
	isForm isScreen = iota
	isSearching
	isResults
)

type identityMatchesMsg struct {
	matches []identityMatch
	scanned int
	err     error
}

// identitySearch asks for a value for each configured metadata key and lists
// the matching identities.
type identitySearch struct {
	session session
	screen  isScreen
	keys    []string
	inputs  []textinput.Model
	focus   int
	spin    spinner.Model
	results viewport.Model
	queries []metadataQuery
	matches []identityMatch
	scanned int
	err     error
	size    tea.WindowSizeMsg
}

func newIdentitySearch(s session) function {
	u := &identitySearch{
		session: s,
		spin:    spinner.New(spinner.WithSpinner(spinner.Dot), spinner.WithStyle(headSt)),
		results: viewport.New(0, 0),
	}
	path, err := configPath()
	var cfg config
	if err == nil {
		cfg, err = loadConfig(path)
	}
	if err != nil {
		u.err = err
		return u
	}
	u.keys = cfg.MetadataKeys
	label := lipgloss.NewStyle().Width(longest(u.keys) + 2)
	for _, k := range u.keys {
		u.inputs = append(u.inputs, newInput(label.Render(k), "", ""))
	}
	u.inputs[0].Focus()
	return u
}

func longest(items []string) int {
	n := 0
	for _, s := range items {
		n = max(n, lipgloss.Width(s))
	}
	return n
}

func (u *identitySearch) Init() tea.Cmd { return textinput.Blink }

func (u *identitySearch) search() tea.Cmd {
	var queries []metadataQuery
	for i, in := range u.inputs {
		if v := strings.TrimSpace(in.Value()); v != "" {
			queries = append(queries, metadataQuery{u.keys[i], v})
		}
	}
	if len(queries) == 0 {
		u.err = errors.New("enter a value for at least one key")
		return nil
	}
	u.screen, u.queries, u.err = isSearching, queries, nil
	client := u.session.Client
	return tea.Batch(u.spin.Tick, func() tea.Msg {
		matches, scanned, err := searchIdentities(context.Background(), client, queries)
		return identityMatchesMsg{matches, scanned, err}
	})
}

// layoutResults fits the results to the window, below their help line.
func (u *identitySearch) layoutResults() {
	u.results.Width, u.results.Height = u.size.Width, max(1, u.size.Height-2)
	u.results.SetContent(lipgloss.NewStyle().Width(u.size.Width).Render(renderIdentityMatches(u.matches, u.scanned, u.queries)))
}

func (u *identitySearch) Update(msg tea.Msg) (function, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		u.size = msg
		if u.screen == isResults {
			u.layoutResults()
		}
		return u, nil
	case spinner.TickMsg:
		if u.screen != isSearching {
			return u, nil
		}
		var cmd tea.Cmd
		u.spin, cmd = u.spin.Update(msg)
		return u, cmd
	case identityMatchesMsg:
		if msg.err != nil {
			u.screen, u.err = isForm, msg.err
			return u, nil
		}
		u.screen, u.matches, u.scanned = isResults, msg.matches, msg.scanned
		u.layoutResults()
		u.results.GotoTop()
		return u, nil
	}

	switch u.screen {
	case isForm:
		k, isKey := msg.(tea.KeyMsg)
		if isKey && k.String() == "esc" {
			return u, back
		}
		if len(u.inputs) == 0 { // the config could not be loaded
			return u, nil
		}
		if isKey {
			step := 0
			switch k.String() {
			case "tab", "down":
				step = 1
			case "shift+tab", "up":
				step = len(u.inputs) - 1
			case "enter":
				return u, u.search()
			}
			if step != 0 {
				u.inputs[u.focus].Blur()
				u.focus = (u.focus + step) % len(u.inputs)
				return u, u.inputs[u.focus].Focus()
			}
		}
		var cmd tea.Cmd
		u.inputs[u.focus], cmd = u.inputs[u.focus].Update(msg)
		return u, cmd
	case isResults:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "esc":
				u.screen = isForm
				return u, textinput.Blink
			case "q":
				return u, tea.Quit
			}
		}
		var cmd tea.Cmd
		u.results, cmd = u.results.Update(msg)
		return u, cmd
	}
	return u, nil
}

func (u *identitySearch) View() string {
	switch u.screen {
	case isSearching:
		return u.spin.View() + " Searching every entity and its aliases..."
	case isResults:
		return dimSt.Render("↑/↓ scroll • esc new search • q quit") + "\n\n" + u.results.View()
	}
	var b strings.Builder
	if len(u.inputs) > 0 {
		b.WriteString(dimSt.Render("Find identities by entity or alias metadata. Fill in any keys; an identity must match all of them.") + "\n\n")
		for _, in := range u.inputs {
			b.WriteString(in.View() + "\n")
		}
	}
	if u.err != nil {
		b.WriteString("\n" + errSt.Render(u.err.Error()) + "\n")
	}
	help := "esc back • ctrl+c quit"
	if len(u.inputs) > 0 {
		help = "tab switch field • enter search • " + help
	}
	b.WriteString("\n" + dimSt.Render(help))
	return b.String()
}
