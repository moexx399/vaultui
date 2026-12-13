# vaultui

A terminal UI for HashiCorp Vault, built on the contexts you manage with
[vaultctx](https://github.com/moexx399/vaultctx). It opens a menu of functions:

| Function             | What it does |
|----------------------|--------------|
| `user-policies`      | Find a user's identities and groups, and browse the paths their group policies declare |
| `identity-search`    | Find identities by the name pattern and metadata keys in your config file, verifying each candidate's metadata |
| `replication-status` | DR and performance replication topology, WAL lag, node health and TLS for every vaultctx context |

Functions that act as you (user-policies, identity-search) ask for a context and log in if
needed, reusing vaultctx's cached tokens. replication-status uses only
unauthenticated endpoints, so it needs no login.

## user-policies

Answers "what can this person do in Vault?". Enter an email or username and
browse every path the user's group policies declare, with the rules for each
path and the policies and groups they come from.

```text
 Vault: prd-cloud (https://vault.example.com)
 Email: (not supplied) | Username: moexx399
 Entity: jane (ebfbb456-534b-f307-8aab-872380c9bc94)
 Aliases: moexx399 [auth/userpass/]
 Groups (2): devs (direct), eng (inherited)

 Path > trans                                                          1/4
 ▌ transit/encrypt/app  jane
 ╭─────────────────────────────────────────────────────────────────────────╮
 │ Path: transit/encrypt/app                                               │
 │ RULE 1                                                                  │
 │ capabilities = ["update"]                                               │
 │ allowed_parameters = { "plaintext" = [] }                               │
 │ Sources:                                                                │
 │   eng: eng                                                              │
 ╰─────────────────────────────────────────────────────────────────────────╯
```

Entities match when their name or any alias name equals the email or username
(case-insensitive). For each entity it reads the ACL policies attached to its
groups (direct and inherited) and:

- **Path browser** — every declared path, fuzzy-filtered as you type, with a
  preview of each distinct rule for that path and its source policies and groups.
- **Full report** (`ctrl+r`) — the groups and memberships, then the policies'
  path declarations with identical permission bodies merged into permission
  sets (`P1`, `P2`, … identify the source policies).

This shows **declarations, not effective access**: login/token and
entity-attached policies, Sentinel and namespace controls are not included,
and Vault's path priority, deny rules and templates still apply. HCL and JSON
policies are parsed; any policy with other syntax is shown in full as
"unconsolidated", and policies that cannot be read are flagged as incomplete.

## identity-search

Answers "which identity belongs to this component?". Set the form of the entity
names in `vaultui/config.json` in your user configuration directory
(`~/.config/vaultui/config.json` on Linux,
`~/Library/Application Support/vaultui/config.json` on macOS):

```json
{
  "name_pattern": "component-{backstage_system}-{backstage_component}",
  "metadata_keys": ["owner"]
}
```

The function asks for a value for each `{key}` in the pattern and each of the
optional `metadata_keys`; leave any blank to skip it. Then it:

1. **Lists entity names** with `GET /v1/identity/entity/name?list=true`.
2. **Picks candidates** whose name starts with the pattern filled in with your
   values, up to the first blank key. With `backstage_system=pay` alone that
   prefix is `component-pay-`; with only `backstage_component=api` it is
   `component-`, so every component is a candidate. With more than 100
   candidates it shows how many and asks before reading them.
3. **Reads each candidate** with `GET /v1/identity/entity/name/NAME` and verifies
   its metadata. Every value you entered must match, either in the entity's
   `metadata` or in an alias's `metadata` or `custom_metadata` on any mount.

Names and metadata are compared case-insensitively. The results show how many
names were listed, read and rejected, and for each verified identity where each
value matched, its metadata, its aliases with their mounts and accessors, its
policies and its group IDs. Only the context's current namespace is searched.

## replication-status

Checks every vaultctx context's address without logging in, using
`sys/health`, `sys/replication/status` and the TLS handshake. It then follows
replication: every DR and performance peer a reachable cluster reports
(a primary's secondaries, a secondary's primary) is checked the same way, and
so on until no new addresses turn up, so the clusters behind your contexts
are covered even without a context of their own. A discovered cluster is
reached with the TLS settings of the context it was found through and shown
as "discovered via" that context; contexts reaching the same cluster are
merged.

- **Clusters**: the node each address reaches. A standby or performance
  standby node is a warning (the active node of a DR secondary is fine);
  sealed or uninitialized is critical.
- **DR and performance replication**: each primary with its secondaries as a
  tree, with state, connection, WAL position and lag (warn at 100 entries,
  critical at 1000), and the primary's link record (heartbeat, clock skew,
  canary age). Secondaries are linked to primaries by replication cluster ID,
  so contexts may point at load-balancer aliases. Peers that cannot be
  reached are listed under Unreachable.
- **Unreachable** contexts and **TLS certificates** (expiry warns at 30 days,
  critical at 7; a certificate that differs from the rest of the topology is
  critical).

Clusters linked by replication form a topology; each is a tab with a health
dot, named after its primary.

| Keys | |
|------|-|
| `←`/`→`, `n`/`p`, `tab` | previous/next topology |
| `1`-`9` | jump to a topology |
| `↑`/`↓`/`PgUp`/`PgDn` | scroll |
| `r` | refresh |
| `a` | show every topology on one page |
| `esc` / `q` | back to the menu / quit |

```text
vaultui replication-status [--page CONTEXT] [--watch 30s] [--timeout 10s] [--no-tls]
```

`--page` opens the topology containing a context; `--watch` refreshes on an
interval.

## Install

```bash
brew tap moexx399/tap
brew trust --cask moexx399/tap/vaultui   # Homebrew 6+ requires trusting non-official taps
brew install --cask vaultui
```

This also installs [vaultctx](https://github.com/moexx399/vaultctx), which
provides the Vault contexts and logins. Add your contexts with `vaultctx add`
first.

On Windows, with [Scoop](https://scoop.sh):

```powershell
scoop bucket add moexx399 https://github.com/moexx399/scoop-bucket
scoop install moexx399/vaultui
```

This also installs vaultctx from the same bucket.

Or with Go: `go install github.com/moexx399/vaultui@latest` (and install
vaultctx separately).

## Usage

```text
vaultui [--context NAME]                  open the menu
vaultui [--context NAME] FUNCTION [flags] go straight to a function
vaultui user-policies [--email EMAIL] [--username USER]
vaultui identity-search
vaultui replication-status [--page CONTEXT] [--watch 30s]
```

For user-policies and identity-search, picking a context reuses its cached vaultctx token, or
runs `vaultctx login` in the terminal when there is none; it never changes
your active vaultctx context. `--context` skips the picker, and `--email` or
`--username` searches straight away.

`esc` goes back a level (for example results → search → menu); `c` in the
menu changes context; `ctrl+c` quits.

| Screen        | Keys |
|---------------|------|
| Menu, context | `↑`/`↓` move, `/` filter, `enter` choose, `c` change context (menu), `esc` back |
| Search        | `tab` switch field, `enter` search |
| Paths         | type to filter, `↑`/`↓`/`PgUp`/`PgDn` select, `ctrl+d`/`ctrl+u` scroll preview, `ctrl+r` full report |
| Report        | `↑`/`↓`/`PgUp`/`PgDn` scroll, `esc`/`ctrl+r` back to paths |

The token needs `list` on `identity/entity/id` and `read` on
`identity/entity/id/*`, `identity/group/id/*` and `sys/policies/acl/*` for
user-policies. identity-search needs `list` on `identity/entity/name` and
`read` on `identity/entity/name/*`.

### tmux popup

```tmux
# prefix + u: browse a Vault user's group policies
bind-key u display-popup -E -w 95% -h 95% 'vaultui user-policies'
# prefix + v: replication status of every vaultctx context
bind-key v display-popup -E -w 95% -h 95% 'vaultui replication-status'
```
