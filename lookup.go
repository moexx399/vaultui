package main

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/hashicorp/vault/api"
)

// Entity is a Vault identity entity and the groups it belongs to.
type Entity struct {
	ID       string
	Name     string
	Policies []string // attached directly to the entity
	Aliases  []Alias
	Groups   []Group
	Tokens   []Token // live tokens, when they were scanned
}

type Alias struct{ Name, MountPath string }

type Group struct {
	ID, Name   string
	Policies   []string
	Membership string // direct, inherited, or unspecified
	// External groups get their members from an auth method's groups (Okta,
	// LDAP, ...) at login, through Alias: the upstream group on a mount.
	External bool
	Alias    *Alias
}

// Label describes the group's membership and, for an external group, the
// upstream group it follows.
func (g Group) Label() string {
	if !g.External {
		return g.Membership
	}
	if g.Alias == nil {
		return "external, no group alias"
	}
	return fmt.Sprintf("external: %s [%s]", g.Alias.Name, g.Alias.MountPath)
}

// Report is everything known about the identities matching a search.
type Report struct {
	Context, Address string
	Email, Username  string
	Entities         []Entity
	Policies         map[string]string // ACL policy text by name, for group policies
	PolicyErrors     map[string]string // group policies that could not be read

	// TokensScanned is set once live tokens were looked up (TokenScan), or
	// TokenErr says why they could not be.
	TokensScanned bool
	TokenScan     tokenScan
	TokenErr      string
}

// lookup finds the entities matching email or username and reads the text
// of every policy attached to their groups. Unreadable policies are recorded
// in PolicyErrors rather than failing the lookup.
func lookup(ctx context.Context, client *api.Client, email, username string) (*Report, error) {
	entities, err := findEntities(ctx, client, []string{email, username})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entities {
		for _, g := range e.Groups {
			names = append(names, g.Policies...)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)

	texts, errs := readPolicies(ctx, client, names)
	return &Report{
		Address: client.Address(), Email: email, Username: username, Entities: entities,
		Policies: texts, PolicyErrors: errs,
	}, nil
}

// findEntities returns entities whose name or any alias name equals one of
// queries (case-insensitively), with their aliases and group memberships.
func findEntities(ctx context.Context, client *api.Client, queries []string) ([]Entity, error) {
	list, err := client.Logical().ListWithContext(ctx, "identity/entity/id")
	if err != nil {
		return nil, fmt.Errorf("list entities: %w", err)
	}
	var ids []string
	if list != nil {
		ids = matchEntities(list.Data["key_info"], queries)
	}
	return readEntities(ctx, client, ids)
}

// parallel runs f for each index below n, limiting the Vault reads in flight
// when there are many entities to read.
func parallel(n int, f func(i int)) {
	slots := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			f(i)
		})
	}
	wg.Wait()
}

// readEntities reads the given entities with their aliases and group
// memberships, sorted by name.
func readEntities(ctx context.Context, client *api.Client, ids []string) ([]Entity, error) {
	entities := make([]Entity, len(ids))
	groups := newGroupCache()
	errs := make([]error, len(ids))
	parallel(len(ids), func(i int) { entities[i], errs[i] = readEntity(ctx, client, ids[i], groups) })
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].Name < entities[j].Name })
	return entities, nil
}

// matchEntities filters the key_info of a detailed entity listing.
func matchEntities(keyInfo any, queries []string) []string {
	var want []string
	for _, q := range queries {
		if q = strings.ToLower(strings.TrimSpace(q)); q != "" {
			want = append(want, q)
		}
	}
	info, _ := keyInfo.(map[string]any)
	var ids []string
	for id, v := range info {
		e, _ := v.(map[string]any)
		names := []string{str(e["name"])}
		aliases, _ := e["aliases"].([]any)
		for _, a := range aliases {
			am, _ := a.(map[string]any)
			names = append(names, str(am["name"]))
		}
		if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(want, strings.ToLower(n)) }) {
			ids = append(ids, id)
		}
	}
	return ids
}

func readEntity(ctx context.Context, client *api.Client, id string, groups *groupCache) (Entity, error) {
	s, err := client.Logical().ReadWithContext(ctx, "identity/entity/id/"+id)
	if err != nil {
		return Entity{}, fmt.Errorf("read entity %s: %w", id, err)
	}
	if s == nil {
		return Entity{}, fmt.Errorf("entity %s not found", id)
	}
	e := Entity{ID: id, Name: str(s.Data["name"]), Policies: strs(s.Data["policies"])}
	aliases, _ := s.Data["aliases"].([]any)
	for _, a := range aliases {
		am, _ := a.(map[string]any)
		e.Aliases = append(e.Aliases, Alias{Name: str(am["name"]), MountPath: str(am["mount_path"])})
	}

	direct, inherited := strs(s.Data["direct_group_ids"]), strs(s.Data["inherited_group_ids"])
	all := slices.Concat(strs(s.Data["group_ids"]), direct, inherited)
	slices.Sort(all)
	all = slices.Compact(all)
	for _, gid := range all {
		g, err := groups.get(gid, func() (Group, error) {
			s, err := client.Logical().ReadWithContext(ctx, "identity/group/id/"+gid)
			if err != nil {
				return Group{}, fmt.Errorf("read group %s: %w", gid, err)
			}
			if s == nil {
				return Group{ID: gid, Name: gid}, nil // deleted since the entity was read
			}
			g := Group{ID: gid, Name: str(s.Data["name"]), Policies: strs(s.Data["policies"]), External: str(s.Data["type"]) == "external"}
			if a, ok := s.Data["alias"].(map[string]any); ok && str(a["name"]) != "" {
				g.Alias = &Alias{Name: str(a["name"]), MountPath: str(a["mount_path"])}
			}
			return g, nil
		})
		if err != nil {
			return Entity{}, err
		}
		g.Membership = "unspecified"
		switch {
		case slices.Contains(direct, gid):
			g.Membership = "direct"
		case slices.Contains(inherited, gid):
			g.Membership = "inherited"
		}
		e.Groups = append(e.Groups, g)
	}
	sort.Slice(e.Groups, func(i, j int) bool { return e.Groups[i].Name < e.Groups[j].Name })
	return e, nil
}

// groupCache reads each group once across concurrent entity reads.
type groupCache struct {
	mu     sync.Mutex
	groups map[string]func() (Group, error)
}

func newGroupCache() *groupCache { return &groupCache{groups: map[string]func() (Group, error){}} }

func (c *groupCache) get(id string, load func() (Group, error)) (Group, error) {
	c.mu.Lock()
	f, ok := c.groups[id]
	if !ok {
		f = sync.OnceValues(load)
		c.groups[id] = f
	}
	c.mu.Unlock()
	return f()
}

func str(v any) string { s, _ := v.(string); return s }

func strs(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s := str(it); s != "" {
			out = append(out, s)
		}
	}
	return out
}
