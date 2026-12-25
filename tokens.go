package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/vault/api"
)

// Token is a live token of an entity, as Vault reports it by accessor. Its
// policies are the ones Vault attached at login, including those an auth
// method maps from Okta or LDAP groups and those of the role used.
type Token struct {
	Accessor, DisplayName, Type string
	Path                        string // the login path, e.g. auth/ldap/login/jane
	Mount                       string // the auth mount of Path, when known
	EntityID                    string
	Policies                    []string // token policies, from the auth method
	IdentityPolicies            []string // entity and group policies, evaluated now
	Created, Expires            time.Time
}

// Source names the token as a policy source.
func (t Token) Source() string {
	return fmt.Sprintf("token %s (%s)", t.DisplayName, orDefault(t.Mount, t.Path))
}

// tokenScan is the outcome of looking up every token accessor.
type tokenScan struct {
	Scanned int    // accessors looked up
	Gone    int    // tokens that expired or were revoked during the scan
	Failed  int    // lookups that failed for another reason
	FailErr string // the first such failure
}

// scanProgress counts accessors looked up, for the UI.
type scanProgress struct{ done, total atomic.Int64 }

// errTokenScanDenied explains the sudo requirement of the accessor listing.
var errTokenScanDenied = errors.New(`listing token accessors was denied; it needs "list" and "sudo" on auth/token/accessors, and "update" on auth/token/lookup-accessor`)

// scanTokens lists every token accessor in the client's namespace and looks
// each one up, keeping the tokens of the given entities. Batch tokens have
// no accessor and are not found.
func scanTokens(ctx context.Context, client *api.Client, entityIDs []string, progress *scanProgress) ([]Token, tokenScan, error) {
	var scan tokenScan
	list, err := client.Logical().ListWithContext(ctx, "auth/token/accessors")
	if err != nil {
		var re *api.ResponseError
		if errors.As(err, &re) && re.StatusCode == 403 {
			return nil, scan, errTokenScanDenied
		}
		return nil, scan, fmt.Errorf("list token accessors: %w", err)
	}
	var accessors []string
	if list != nil {
		accessors = strs(list.Data["keys"])
	}
	if progress != nil {
		progress.total.Store(int64(len(accessors)))
	}

	found := make([]*Token, len(accessors))
	errs := make([]error, len(accessors))
	parallel(len(accessors), func(i int) {
		if ctx.Err() != nil {
			errs[i] = ctx.Err()
			return
		}
		s, err := client.Auth().Token().LookupAccessorWithContext(ctx, accessors[i])
		if progress != nil {
			progress.done.Add(1)
		}
		if err != nil {
			errs[i] = err
			return
		}
		if s == nil || !slices.Contains(entityIDs, str(s.Data["entity_id"])) {
			return
		}
		t := tokenFromLookup(s.Data)
		found[i] = &t
	})
	if err := ctx.Err(); err != nil {
		return nil, scan, err
	}

	var tokens []Token
	for i, err := range errs {
		switch {
		case err == nil:
			scan.Scanned++
			if found[i] != nil {
				tokens = append(tokens, *found[i])
			}
		case strings.Contains(err.Error(), "invalid accessor"):
			scan.Gone++ // expired or revoked since the listing
		default:
			scan.Failed++
			if scan.FailErr == "" {
				scan.FailErr = err.Error()
			}
		}
	}
	slices.SortFunc(tokens, func(a, b Token) int {
		if c := b.Created.Compare(a.Created); c != 0 {
			return c // newest first
		}
		return strings.Compare(a.Accessor, b.Accessor)
	})
	return tokens, scan, nil
}

func tokenFromLookup(d map[string]any) Token {
	t := Token{
		Accessor: str(d["accessor"]), DisplayName: str(d["display_name"]), Type: str(d["type"]),
		Path: str(d["path"]), EntityID: str(d["entity_id"]),
		Policies: strs(d["policies"]), IdentityPolicies: strs(d["identity_policies"]),
	}
	if n, ok := d["creation_time"].(json.Number); ok {
		if sec, err := n.Int64(); err == nil {
			t.Created = time.Unix(sec, 0)
		}
	}
	if s := str(d["expire_time"]); s != "" {
		t.Expires, _ = time.Parse(time.RFC3339Nano, s)
	}
	return t
}

// readPolicies reads the text of each named ACL policy. Policies that cannot
// be read are returned in errs rather than failing.
func readPolicies(ctx context.Context, client *api.Client, names []string) (texts, errs map[string]string) {
	texts, errs = map[string]string{}, map[string]string{}
	var mu sync.Mutex
	parallel(len(names), func(i int) {
		text, err := client.Sys().GetPolicyWithContext(ctx, names[i])
		if err == nil && text == "" {
			err = fmt.Errorf("no policy named %q", names[i])
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs[names[i]] = err.Error()
		} else {
			texts[names[i]] = text
		}
	})
	return texts, errs
}

// liveTokens scans the tokens of the entities and reads their token
// policies that are not already known.
func liveTokens(ctx context.Context, client *api.Client, entityIDs, known []string, progress *scanProgress) (tokensMsg, error) {
	tokens, scan, err := scanTokens(ctx, client, entityIDs, progress)
	if err != nil {
		return tokensMsg{}, err
	}
	var names []string
	for _, t := range tokens {
		for _, p := range t.Policies {
			if !slices.Contains(known, p) && !slices.Contains(names, p) {
				names = append(names, p)
			}
		}
	}
	texts, errs := readPolicies(ctx, client, names)
	return tokensMsg{tokens: tokens, scan: scan, policies: texts, policyErrors: errs}, nil
}

type tokensMsg struct {
	seq          int
	tokens       []Token
	scan         tokenScan
	policies     map[string]string
	policyErrors map[string]string
	err          error
}

// scanInput is what a live token scan needs from r: its entity IDs and the
// policies already read or found unreadable. It is copied so that the scan
// does not read r while the UI changes it.
func (r *Report) scanInput() (entityIDs, known []string) {
	for _, e := range r.Entities {
		entityIDs = append(entityIDs, e.ID)
	}
	for name := range r.Policies {
		known = append(known, name)
	}
	for name := range r.PolicyErrors {
		known = append(known, name)
	}
	return entityIDs, known
}

// tokenScanFailed records why tokens could not be scanned, dropping any
// earlier scan's tokens so that they are not taken as current.
func (r *Report) tokenScanFailed(err error) {
	r.TokensScanned, r.TokenScan, r.TokenErr = false, tokenScan{}, err.Error()
	for i := range r.Entities {
		r.Entities[i].Tokens = nil
	}
}

// applyTokens attaches a scan's tokens to their entities, naming each
// token's auth mount after the entity alias whose mount its login path is
// under.
func (r *Report) applyTokens(m tokensMsg) {
	r.TokensScanned, r.TokenScan, r.TokenErr = true, m.scan, ""
	for i := range r.Entities {
		e := &r.Entities[i]
		e.Tokens = nil
		for _, t := range m.tokens {
			if t.EntityID != e.ID {
				continue
			}
			for _, a := range e.Aliases {
				if a.MountPath != "" && strings.HasPrefix(t.Path, a.MountPath) && len(a.MountPath) > len(t.Mount) {
					t.Mount = a.MountPath
				}
			}
			e.Tokens = append(e.Tokens, t)
		}
	}
	for name, text := range m.policies {
		r.Policies[name] = text
	}
	for name, err := range m.policyErrors {
		r.PolicyErrors[name] = err
	}
}
