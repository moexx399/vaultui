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
	description:  "Find identities by the name pattern and metadata keys in your config file, verifying each candidate's metadata",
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

// identityMatch is an entity, as read, that satisfied every query of a search.
type identityMatch struct {
	Data    map[string]any
	Matches []metadataMatch
}

// searchResult is the outcome of each step of a search.
type searchResult struct {
	Prefix   string
	Listed   int
	Rejected []string // candidates whose metadata did not verify
	Matches  []identityMatch
	// Unread is the number of candidates when there were more than the
	// search's limit, so none were read.
	Unread int
}

// confirmCandidates is how many candidates a search reads without asking:
// each is one Vault request, and a blank leading key can make every entity
// named like the pattern a candidate.
const confirmCandidates = 100

// namePrefix fills the pattern with the query values, up to the first key
// without one. Names are only a filter: a value can run on into the next part
// of a name, so a candidate's metadata still has to be verified.
func namePrefix(pattern []patternPart, queries []metadataQuery) string {
	var b strings.Builder
	for _, p := range pattern {
		if p.Key == "" {
			b.WriteString(p.Literal)
			continue
		}
		i := slices.IndexFunc(queries, func(q metadataQuery) bool { return q.Key == p.Key })
		if i < 0 {
			break
		}
		b.WriteString(queries[i].Value)
	}
	return b.String()
}

// searchIdentities lists the entity names, reads those starting with the
// prefix the queries give the pattern, and keeps the ones whose metadata
// satisfies every query. When limit is positive and there are more
// candidates than that, it reads none and reports their number in Unread.
func searchIdentities(ctx context.Context, client *api.Client, pattern []patternPart, queries []metadataQuery, limit int) (searchResult, error) {
	r := searchResult{Prefix: namePrefix(pattern, queries)}
	list, err := client.Logical().ListWithContext(ctx, "identity/entity/name")
	if err != nil {
		return r, fmt.Errorf("list entity names: %w", err)
	}
	if list == nil {
		return r, nil
	}
	names := strs(list.Data["keys"])
	r.Listed = len(names)
	prefix := strings.ToLower(r.Prefix)
	names = slices.DeleteFunc(names, func(n string) bool { return !strings.HasPrefix(strings.ToLower(n), prefix) })
	slices.Sort(names)
	if limit > 0 && len(names) > limit {
		r.Unread = len(names)
		return r, nil
	}

	read, errs := make([]map[string]any, len(names)), make([]error, len(names))
	parallel(len(names), func(i int) {
		s, err := client.Logical().ReadWithContext(ctx, "identity/entity/name/"+names[i])
		switch {
		case err != nil:
			errs[i] = fmt.Errorf("read entity %s: %w", names[i], err)
		case s != nil: // otherwise deleted since the listing
			read[i] = s.Data
		}
	})
	for i, name := range names {
		if errs[i] != nil {
			return r, errs[i]
		}
		if ms := matchEntity(read[i], queries); ms != nil {
			r.Matches = append(r.Matches, identityMatch{read[i], ms})
		} else {
			r.Rejected = append(r.Rejected, name)
		}
	}
	return r, nil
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

func renderSearchResult(r searchResult, queries []metadataQuery) string {
	var terms []string
	for _, q := range queries {
		terms = append(terms, q.Key+"="+q.Value)
	}
	var b strings.Builder
	candidates := len(r.Matches) + len(r.Rejected)
	fmt.Fprintf(&b, "%d %s for %s\n", len(r.Matches), plural(len(r.Matches), "verified identity", "verified identities"), strings.Join(terms, ", "))
	b.WriteString(dimSt.Render(fmt.Sprintf("%d %s listed • %d %s starting with %q • %d rejected on metadata",
		r.Listed, plural(r.Listed, "name", "names"), candidates, plural(candidates, "candidate", "candidates"), r.Prefix, len(r.Rejected))) + "\n")
	for _, m := range r.Matches {
		d := m.Data
		b.WriteString("\n" + headSt.Render(str(d["name"])) + " " + dimSt.Render(str(d["id"])))
		if disabled, _ := d["disabled"].(bool); disabled {
			b.WriteString(" " + errSt.Render("disabled"))
		}
		b.WriteString("\n  Verified\n")
		for _, mm := range m.Matches {
			source := "entity metadata"
			if mm.Alias != "" {
				source = fmt.Sprintf("alias %s on %s (%s)", mm.Alias, mm.MountPath, mm.Accessor)
			}
			fmt.Fprintf(&b, "    %s=%s  %s\n", mm.Key, mm.Value, dimSt.Render(source))
		}
		fmt.Fprintf(&b, "  Metadata: %s\n", orNone(metadataPairs(d["metadata"])))
		aliases, _ := d["aliases"].([]any)
		if len(aliases) == 0 {
			b.WriteString("  Aliases: (none)\n")
		} else {
			b.WriteString("  Aliases\n")
		}
		for _, a := range aliases {
			am, _ := a.(map[string]any)
			fmt.Fprintf(&b, "    %s on %s %s\n", str(am["name"]), str(am["mount_path"]), dimSt.Render("("+str(am["mount_accessor"])+")"))
			if pairs := metadataPairs(am["metadata"]); len(pairs) > 0 {
				fmt.Fprintf(&b, "      metadata: %s\n", strings.Join(pairs, ", "))
			}
			if pairs := metadataPairs(am["custom_metadata"]); len(pairs) > 0 {
				fmt.Fprintf(&b, "      custom metadata: %s\n", strings.Join(pairs, ", "))
			}
		}
		fmt.Fprintf(&b, "  Policies: %s\n  Group IDs: %s\n", orNone(strs(d["policies"])), orNone(strs(d["group_ids"])))
	}
	if len(r.Rejected) > 0 {
		b.WriteString("\n" + dimSt.Render("Rejected: "+strings.Join(r.Rejected, ", ")) + "\n")
	}
	return b.String()
}

// metadataPairs is metadata as sorted key=value strings.
func metadataPairs(metadata any) []string {
	md, _ := metadata.(map[string]any)
	pairs := make([]string, 0, len(md))
	for k, v := range md {
		pairs = append(pairs, clean(k)+"="+str(v))
	}
	slices.Sort(pairs)
	return pairs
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
	isConfirm // too many candidates to read without asking
	isResults
)

type searchResultMsg struct {
	result searchResult
	err    error
}

// identitySearch asks for a value for each configured metadata key and lists
// the matching identities.
type identitySearch struct {
	session session
	screen  isScreen
	cfg     config
	inputs  []textinput.Model
	focus   int
	spin    spinner.Model
	results viewport.Model
	queries []metadataQuery
	result  searchResult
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
	if err == nil {
		u.cfg, err = loadConfig(path)
	}
	if err != nil {
		u.err = err
		return u
	}
	label := lipgloss.NewStyle().Width(longest(u.cfg.MetadataKeys) + 2)
	for _, k := range u.cfg.MetadataKeys {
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
			queries = append(queries, metadataQuery{u.cfg.MetadataKeys[i], v})
		}
	}
	if len(queries) == 0 {
		u.err = errors.New("enter a value for at least one key")
		return nil
	}
	u.queries = queries
	return u.run(confirmCandidates)
}

// run searches for u.queries, reading at most limit candidates (any number
// when limit is 0) without asking.
func (u *identitySearch) run(limit int) tea.Cmd {
	u.screen, u.err = isSearching, nil
	client, pattern, queries := u.session.Client, u.cfg.pattern, u.queries
	return tea.Batch(u.spin.Tick, func() tea.Msg {
		result, err := searchIdentities(context.Background(), client, pattern, queries, limit)
		return searchResultMsg{result, err}
	})
}

// layoutResults fits the results to the window, below their help line.
func (u *identitySearch) layoutResults() {
	u.results.Width, u.results.Height = u.size.Width, max(1, u.size.Height-2)
	u.results.SetContent(lipgloss.NewStyle().Width(u.size.Width).Render(renderSearchResult(u.result, u.queries)))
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
	case searchResultMsg:
		if msg.err != nil {
			u.screen, u.err = isForm, msg.err
			return u, nil
		}
		u.result = msg.result
		if msg.result.Unread > 0 {
			u.screen = isConfirm
			return u, nil
		}
		u.screen = isResults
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
	case isConfirm:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "enter":
				return u, u.run(0)
			case "esc":
				u.screen = isForm
				return u, textinput.Blink
			}
		}
		return u, nil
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
		return u.spin.View() + " Listing entity names and verifying candidates..."
	case isConfirm:
		r := u.result
		return fmt.Sprintf("%d of %d entity names start with %q.\nReading each candidate is one Vault request.",
			r.Unread, r.Listed, r.Prefix) + "\n\n" +
			dimSt.Render(fmt.Sprintf("Fill in more keys from the start of %s to narrow the search.", u.cfg.NamePattern)) + "\n\n" +
			dimSt.Render(fmt.Sprintf("enter read all %d • esc refine search • ctrl+c quit", r.Unread))
	case isResults:
		return dimSt.Render("↑/↓ scroll • esc new search • q quit") + "\n\n" + u.results.View()
	}
	var b strings.Builder
	if len(u.inputs) > 0 {
		b.WriteString(dimSt.Render("Find identities named like "+u.cfg.NamePattern+".\nFill in any keys; the metadata must match all of them.") + "\n\n")
		for _, in := range u.inputs {
			b.WriteString(in.View() + "\n")
		}
	}
	if u.err != nil {
		b.WriteString("\n" + renderErr(u.err, u.size.Width) + "\n")
	}
	help := "esc back • ctrl+c quit"
	if len(u.inputs) > 0 {
		help = "tab switch field • enter search • " + help
	}
	b.WriteString("\n" + dimSt.Render(help))
	return b.String()
}
