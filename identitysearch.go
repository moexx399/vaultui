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
	description:  "Find identities by the alias metadata keys in your config file, across all auth mounts",
	flags: func(*flag.FlagSet) func(session) function {
		return newIdentitySearch
	},
}

// metadataQuery is a value to look for under one metadata key.
type metadataQuery struct{ Key, Value string }

// metadataMatch is an alias whose metadata satisfied a query.
type metadataMatch struct {
	Key, Value                 string
	Alias, MountPath, Accessor string
}

// identityMatch is an entity satisfying every query of a search.
type identityMatch struct {
	Entity  Entity
	Matches []metadataMatch
}

// searchIdentities finds the entities satisfying every query. The alias
// listing carries each alias's metadata and mount, so one request covers
// every mount accessor.
func searchIdentities(ctx context.Context, client *api.Client, queries []metadataQuery) ([]identityMatch, error) {
	list, err := client.Logical().ListWithContext(ctx, "identity/entity-alias/id")
	if err != nil {
		return nil, fmt.Errorf("list entity aliases: %w", err)
	}
	if list == nil {
		return nil, nil
	}
	byEntity := matchAliases(list.Data["key_info"], queries)
	ids := make([]string, 0, len(byEntity))
	for id := range byEntity {
		ids = append(ids, id)
	}
	entities, err := readEntities(ctx, client, ids)
	if err != nil {
		return nil, err
	}
	out := make([]identityMatch, len(entities))
	for i, e := range entities {
		out[i] = identityMatch{e, byEntity[e.ID]}
	}
	return out, nil
}

// matchAliases filters the key_info of a detailed alias listing, returning
// the matches of each entity that satisfies every query. Queries may be
// satisfied by different aliases of the entity, so on different mounts. Both
// metadata (set by the auth method) and custom_metadata count; keys match
// exactly and values case-insensitively.
func matchAliases(keyInfo any, queries []metadataQuery) map[string][]metadataMatch {
	info, _ := keyInfo.(map[string]any)
	byEntity := map[string][]metadataMatch{}
	for _, v := range info {
		a, _ := v.(map[string]any)
		for _, q := range queries {
			for _, field := range []string{"metadata", "custom_metadata"} {
				md, _ := a[field].(map[string]any)
				if value := str(md[q.Key]); value != "" && strings.EqualFold(value, q.Value) {
					id := str(a["canonical_id"])
					byEntity[id] = append(byEntity[id], metadataMatch{q.Key, value, str(a["name"]), str(a["mount_path"]), str(a["mount_accessor"])})
					break
				}
			}
		}
	}
	for id, ms := range byEntity {
		for _, q := range queries {
			if !slices.ContainsFunc(ms, func(m metadataMatch) bool { return m.Key == q.Key }) {
				delete(byEntity, id)
				break
			}
		}
		slices.SortFunc(ms, func(a, b metadataMatch) int {
			return cmp.Or(cmp.Compare(a.Key, b.Key), cmp.Compare(a.MountPath, b.MountPath), cmp.Compare(a.Alias, b.Alias))
		})
	}
	return byEntity
}

func renderIdentityMatches(matches []identityMatch, queries []metadataQuery) string {
	var terms []string
	for _, q := range queries {
		terms = append(terms, q.Key+"="+q.Value)
	}
	searched := strings.Join(terms, ", ")
	if len(matches) == 0 {
		return "No identities match " + searched + "."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s match %s\n", len(matches), plural(len(matches), "identity", "identities"), searched)
	for _, m := range matches {
		e := m.Entity
		b.WriteString("\n" + headSt.Render(e.Name) + " " + dimSt.Render(e.ID) + "\n")
		for _, mm := range m.Matches {
			fmt.Fprintf(&b, "  %s=%s  %s\n", mm.Key, mm.Value, dimSt.Render(fmt.Sprintf("alias %s on %s (%s)", mm.Alias, mm.MountPath, mm.Accessor)))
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
		matches, err := searchIdentities(context.Background(), client, queries)
		return identityMatchesMsg{matches, err}
	})
}

// layoutResults fits the results to the window, below their help line.
func (u *identitySearch) layoutResults() {
	u.results.Width, u.results.Height = u.size.Width, max(1, u.size.Height-2)
	u.results.SetContent(lipgloss.NewStyle().Width(u.size.Width).Render(renderIdentityMatches(u.matches, u.queries)))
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
		u.screen, u.matches = isResults, msg.matches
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
		return u.spin.View() + " Searching identity aliases across all auth mounts..."
	case isResults:
		return dimSt.Render("↑/↓ scroll • esc new search • q quit") + "\n\n" + u.results.View()
	}
	var b strings.Builder
	if len(u.inputs) > 0 {
		b.WriteString(dimSt.Render("Find identities by alias metadata. Fill in any keys; an identity must match all of them.") + "\n\n")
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
