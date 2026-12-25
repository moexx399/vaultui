package main

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var replicationStatusDef = functionDef{
	name:        "replication-status",
	description: "DR and performance replication topology, WAL lag, node health and TLS for every vaultctx context (no login needed)",
	flags: func(fs *flag.FlagSet) func(session) function {
		opts := statusOptions{}
		fs.DurationVar(&opts.Timeout, "timeout", 10*time.Second, "per-request timeout")
		fs.BoolVar(&opts.NoTLS, "no-tls", false, "skip fetching TLS certificate details")
		watch := fs.Duration("watch", 0, "refresh continuously at this interval, e.g. 30s")
		page := fs.String("page", "", "open the topology containing this vaultctx context")
		return func(session) function {
			return &replicationStatus{opts: opts, watch: *watch, page: *page, view: viewport.New(0, 0),
				spin: spinner.New(spinner.WithSpinner(spinner.Dot), spinner.WithStyle(headSt)), id: statusInstances.Add(1)}
		}
	},
}

var (
	okSt      = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#40A02B", Dark: "#A6E3A1"})
	primarySt = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.AdaptiveColor{Light: "#8839EF", Dark: "#CBA6F7"})
	nodeSt    = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#1E66F5", Dark: "#89B4FA"})
	sectionSt = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.AdaptiveColor{Light: "#179299", Dark: "#94E2D5"})
	tabSt     = lipgloss.NewStyle().Padding(0, 1)
	activeTab = tabSt.Bold(true).Reverse(true)
)

// statusInstances numbers replicationStatus instances so that a load or
// refresh timer started by one that has since been closed is not taken up
// by a later one.
var statusInstances atomic.Int64

type statusMsg struct {
	id      int64
	tops    []topology
	skipped []string // discovered addresses not queried
	at      time.Time
	err     error
}

// refreshMsg is a --watch timer firing. Only the instance's latest timer
// (gen) refreshes, so a manual refresh does not start a second polling loop.
type refreshMsg struct {
	id  int64
	gen int
}

// replicationStatus pages through replication topologies, one per tab.
type replicationStatus struct {
	opts    statusOptions
	watch   time.Duration
	page    string // context whose topology to open first
	spin    spinner.Model
	view    viewport.Model
	tops    []topology
	at      time.Time
	err     error
	loading bool
	tab     int
	all     bool // every topology on one page
	width   int
	id      int64 // tags this instance's messages
	gen     int   // the pending --watch timer's generation

	skipped  []string // discovered addresses not queried
	asking   bool     // showing the prompt to query them
	declined bool     // the user said no, so don't ask again
}

func (r *replicationStatus) Init() tea.Cmd { return r.load() }

func (r *replicationStatus) load() tea.Cmd {
	r.loading = true
	opts, id := r.opts, r.id
	return tea.Batch(r.spin.Tick, func() tea.Msg {
		tops, skipped, err := collectStatus(context.Background(), opts)
		return statusMsg{id, tops, skipped, time.Now(), err}
	})
}

// schedule starts the --watch timer, superseding any still pending.
func (r *replicationStatus) schedule() tea.Cmd {
	if r.watch <= 0 {
		return nil
	}
	r.gen++
	id, gen := r.id, r.gen
	return tea.Tick(r.watch, func(time.Time) tea.Msg { return refreshMsg{id, gen} })
}

// answer handles a key while the prompt for discovered addresses is shown.
// Nothing refreshes meanwhile, so the list cannot change under the user.
func (r *replicationStatus) answer(msg tea.KeyMsg) (function, tea.Cmd) {
	switch msg.String() {
	case "esc":
		return r, back
	case "q":
		return r, tea.Quit
	case "y":
		// A new map: a load in progress may be reading the old one.
		allowed := maps.Clone(r.opts.Allowed)
		if allowed == nil {
			allowed = map[string]bool{}
		}
		for _, addr := range r.skipped {
			allowed[addr] = true
		}
		r.opts.Allowed, r.asking = allowed, false
		r.render()
		r.view.GotoTop()
		return r, r.load()
	case "n":
		r.asking, r.declined = false, true
		r.render()
		r.view.GotoTop()
		return r, r.schedule()
	}
	var cmd tea.Cmd
	r.view, cmd = r.view.Update(msg)
	return r, cmd
}

func (r *replicationStatus) Update(msg tea.Msg) (function, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		r.width = msg.Width
		r.view.Width, r.view.Height = msg.Width, max(1, msg.Height-4) // status, tabs, help
		r.render()
		return r, nil
	case spinner.TickMsg:
		if !r.loading {
			return r, nil
		}
		var cmd tea.Cmd
		r.spin, cmd = r.spin.Update(msg)
		return r, cmd
	case refreshMsg:
		if msg.id != r.id || msg.gen != r.gen || r.loading || r.asking {
			return r, nil
		}
		return r, r.load()
	case statusMsg:
		if msg.id != r.id {
			return r, nil
		}
		r.loading, r.err, r.at = false, msg.err, msg.at
		if msg.err == nil {
			current := r.page
			if current == "" && r.tab < len(r.tops) {
				current = r.tops[r.tab].Name
			}
			r.tops, r.page, r.skipped = msg.tops, "", msg.skipped
			r.asking = len(r.skipped) > 0 && !r.declined
			r.tab = max(0, slices.IndexFunc(r.tops, func(t topology) bool {
				return t.Name == current || slices.ContainsFunc(t.Clusters, func(c *cluster) bool { return slices.Contains(c.Contexts, current) })
			}))
			r.render()
			if r.asking {
				r.view.GotoTop()
				return r, nil // refreshing resumes once answered
			}
		}
		return r, r.schedule()
	case tea.KeyMsg:
		if r.asking {
			return r.answer(msg)
		}
		n := len(r.tops)
		switch key := msg.String(); key {
		case "esc":
			return r, back
		case "q":
			return r, tea.Quit
		case "r":
			if !r.loading {
				return r, r.load()
			}
			return r, nil
		case "a":
			r.all = !r.all
		case "right", "l", "n", "tab", " ":
			if n > 0 {
				r.tab = (r.tab + 1) % n
			}
		case "left", "h", "p", "shift+tab":
			if n > 0 {
				r.tab = (r.tab + n - 1) % n
			}
		default:
			if i, err := strconv.Atoi(key); err == nil && i >= 1 && i <= n {
				r.tab = i - 1
			} else {
				var cmd tea.Cmd
				r.view, cmd = r.view.Update(msg)
				return r, cmd
			}
		}
		r.render()
		r.view.GotoTop()
		return r, nil
	}
	return r, nil
}

func (r *replicationStatus) render() {
	wrap := lipgloss.NewStyle().Width(r.width)
	if r.asking {
		r.view.SetContent(wrap.Render(fmt.Sprintf("Query %d discovered %s?\n\n", len(r.skipped), plural(len(r.skipped), "address", "addresses")) +
			"Replication peers that no vaultctx context points at. Querying them sends no token or client certificate.\n\n  " +
			strings.Join(r.skipped, "\n  ")))
		return
	}
	if len(r.tops) == 0 {
		r.view.SetContent(dimSt.Render("No vaultctx contexts to query."))
		return
	}
	pages := []topology{r.tops[min(r.tab, len(r.tops)-1)]}
	if r.all {
		pages = r.tops
	}
	var parts []string
	for _, t := range pages {
		if r.all {
			parts = append(parts, lipgloss.NewStyle().Bold(true).Render("TOPOLOGY: "+strings.ToUpper(t.Name)))
		}
		parts = append(parts, renderTopology(t, r.width))
	}
	if len(r.skipped) > 0 {
		parts = append(parts, wrap.Render(dimSt.Render("Discovered but not queried: "+strings.Join(r.skipped, ", "))))
	}
	r.view.SetContent(strings.Join(parts, "\n\n"))
}

func (r *replicationStatus) View() string {
	status := lipgloss.NewStyle().Bold(true).Render("Vault Replication Status")
	switch {
	case r.loading && r.tops == nil:
		return status + "\n\n" + r.spin.View() + " Querying every vaultctx context..."
	case r.loading:
		status += " " + r.spin.View() + dimSt.Render(" refreshing")
	default:
		status += dimSt.Render(" (" + r.at.UTC().Format("2006-01-02 15:04:05Z") + ")")
		if r.watch > 0 {
			status += dimSt.Render(" every " + r.watch.String())
		}
	}
	if r.err != nil {
		status += "\n" + renderErr(r.err, r.width)
	}
	help := dimSt.Render("←/→ topology • 1-9 jump • ↑/↓ scroll • r refresh • a show all • esc back • q quit")
	if r.asking {
		help = dimSt.Render("y query them • n show the rest without them • ↑/↓ scroll • esc back • q quit")
	}
	return status + "\n" + r.tabBar() + "\n" + r.view.View() + "\n" + help
}

func (r *replicationStatus) tabBar() string {
	tabs := make([]string, len(r.tops))
	for i, t := range r.tops {
		lvl, ok := t.overall()
		glyph := dimSt.Render("?")
		if ok {
			glyph = levelStyle(lvl).Render("●")
		}
		label := fmt.Sprintf("%d:%s", i+1, t.Name)
		if i == r.tab && !r.all {
			tabs[i] = activeTab.Render(label) + glyph
		} else {
			tabs[i] = tabSt.Render(label) + glyph
		}
	}
	return lipgloss.NewStyle().Width(r.width).Render(strings.Join(tabs, " "))
}

func levelStyle(l level) lipgloss.Style {
	switch l {
	case levelOK:
		return okSt
	case levelWarn:
		return paramSt
	case levelCrit:
		return warnSt
	}
	return dimSt
}

func mark(l level) string {
	return levelStyle(l).Render(map[level]string{levelOK: "OK  ", levelUnknown: "????", levelWarn: "WARN", levelCrit: "CRIT"}[l])
}

func section(label string, width int) string {
	return sectionSt.Render("── " + label + " " + strings.Repeat("─", max(0, min(width, 80)-len(label)-4)))
}

func reasons(indent string, v verdict) []string {
	if len(v.Reasons) == 0 {
		return nil
	}
	return []string{dimSt.Render(indent + "! " + strings.Join(v.Reasons, "; "))}
}

func fmtWAL(v *int64) string {
	if v == nil {
		return "-"
	}
	s := strconv.FormatInt(abs(*v), 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if *v < 0 {
		return "-" + s
	}
	return s
}

func fmtLag(r *replication) string {
	if r.WALLag == nil {
		return dimSt.Render("n/a")
	}
	s := fmtWAL(r.WALLag)
	if *r.WALLag >= 0 {
		s = "+" + s
	}
	switch a := abs(*r.WALLag); {
	case a >= walLagCrit:
		return warnSt.Render(s)
	case a >= walLagWarn:
		return paramSt.Render(s)
	}
	return okSt.Render(s)
}

// via notes how a cluster no context points at was found.
func via(c *cluster) string {
	if c.DiscoveredVia == "" {
		return ""
	}
	return dimSt.Render(" (discovered via " + c.DiscoveredVia + ")")
}

// field renders "label: value" indented under a node, wrapping the value
// with a hanging indent.
func field(label, value string, width int) string {
	const indent = 18 // "         " + "subject: "
	body := lipgloss.NewStyle().Width(max(20, width-indent)).Render(value)
	body = strings.ReplaceAll(body, "\n", "\n"+strings.Repeat(" ", indent))
	return dimSt.Render(fmt.Sprintf("         %-9s", label+":") + body)
}

func orNA(s string) string { return orDefault(s, "n/a") }

func fmtMS(s string) string {
	if s == "" {
		return "n/a"
	}
	return s + "ms"
}

func fmtVersion(c *cluster) string {
	if c == nil || c.Version == "" {
		return dimSt.Render("vault=n/a")
	}
	return "vault=" + c.Version
}

// renderTopology draws one topology: the node each context reaches, the DR
// and performance replication trees, unreachable contexts, TLS certificates,
// and an overall verdict.
func renderTopology(t topology, width int) string {
	var out []string
	add := func(lines ...string) { out = append(out, lines...) }

	reachable := slices.ContainsFunc(t.Clusters, func(c *cluster) bool { return c.Err == "" })
	if reachable {
		add(section("Clusters", width))
	}
	for _, c := range t.Clusters {
		if c.Err != "" {
			continue
		}
		v := nodeHealth(c)
		add(fmt.Sprintf("  %s %s %s state=%s %s cluster=%s%s", mark(v.Level), nodeSt.Render(c.Name()), dimSt.Render(c.Address),
			healthState(c.HealthCode), fmtVersion(c), orNA(c.ClusterName), via(c)))
		add(reasons("         ", v)...)
	}
	if reachable {
		add("")
	}

	for _, mode := range []struct{ key, label string }{{"dr", "DR Replication"}, {"performance", "Performance Replication"}} {
		if !reachable {
			break
		}
		add(section(mode.label, width))
		var primaries, secondaries []*cluster
		for _, c := range t.Clusters {
			if r := c.Modes[mode.key]; r != nil && r.Role == "primary" {
				primaries = append(primaries, c)
			} else if r != nil {
				secondaries = append(secondaries, c)
			}
		}
		if len(primaries)+len(secondaries) == 0 {
			add(dimSt.Render("   (not configured on any queried cluster)"), "")
			continue
		}
		for _, p := range primaries {
			pr := p.Modes[mode.key]
			v := syncHealth(pr)
			add(fmt.Sprintf("  %s %s %s %s state=%s wal=%s merkle=%.12s", mark(v.Level), primarySt.Render(p.Name()),
				dimSt.Render("[PRIMARY]"), fmtVersion(p), pr.State, fmtWAL(pr.LastWAL), pr.MerkleRoot))
			add(reasons("         ", v)...)
			kids := children(p, mode.key, t.Clusters)
			for i, ch := range kids {
				elbow, pad := "├─▶", "   │    "
				if i == len(kids)-1 {
					elbow, pad = "└─▶", "        "
				}
				var sv verdict
				var detail string
				if ch.Repl != nil {
					sv = syncHealth(ch.Repl)
					detail = fmt.Sprintf("state=%s conn=%s remote_wal=%s lag=%s", ch.Repl.State, ch.Repl.ConnectionState, fmtWAL(ch.Repl.LastRemoteWAL), fmtLag(ch.Repl))
				} else {
					sv = verdict{Level: levelUnknown, Reasons: []string{"not queried directly"}}
					conn := "unknown"
					if ch.Link != nil {
						conn = orDefault(ch.Link.ConnectionStatus, "unknown")
					}
					detail = dimSt.Render("conn=" + conn)
				}
				add(fmt.Sprintf("   %s %s %s %s %s %s", elbow, mark(sv.Level), nodeSt.Render(ch.Name), dimSt.Render("[SECONDARY]"), fmtVersion(ch.Cluster), detail))
				if l := ch.Link; l != nil {
					hb := "unknown"
					if l.HeartbeatAge != nil {
						hb = fmt.Sprintf("%.0fs ago", l.HeartbeatAge.Seconds())
					}
					add(dimSt.Render(fmt.Sprintf("%s  link: %s heartbeat=%s skew=%s canary=%s", pad, orDefault(l.ConnectionStatus, "unknown"), hb, fmtMS(l.ClockSkew), fmtMS(l.CanaryAge))))
				} else {
					add(dimSt.Render(pad+"  link: ") + warnSt.Render("no link reported by primary"))
				}
				add(reasons(pad+"  ", sv)...)
			}
			add("")
		}
		for _, s := range secondaries {
			sr := s.Modes[mode.key]
			if sr.Primary != nil {
				continue
			}
			v := syncHealth(sr)
			add(fmt.Sprintf("  %s %s %s %s of %s %s state=%s remote_wal=%s", mark(v.Level), nodeSt.Render(s.Name()), dimSt.Render("[SECONDARY]"),
				fmtVersion(s), primarySt.Render(sr.PrimaryName), dimSt.Render("(primary not queried)"), sr.State, fmtWAL(sr.LastRemoteWAL)))
			add(reasons("         ", v)...)
			add("")
		}
	}

	var unreachable []string
	for _, c := range t.Clusters {
		if c.Err != "" {
			unreachable = append(unreachable, fmt.Sprintf("  %s %s: %s%s", warnSt.Render("CRIT"), c.Name(), c.Err, via(c)))
		}
	}
	if len(unreachable) > 0 {
		add(warnSt.Bold(true).Render("── Unreachable " + strings.Repeat("─", max(0, min(width, 80)-15))))
		add(unreachable...)
		add("")
	}

	var certs []*cluster
	for _, c := range t.Clusters {
		if c.TLS != nil {
			certs = append(certs, c)
		}
	}
	if len(certs) > 0 {
		add(section("TLS Certificates", width))
		if v := certConsistency(certs); len(v.Reasons) > 0 {
			add(fmt.Sprintf("  %s cluster cert consistency: mismatch detected", mark(v.Level)))
			for _, r := range v.Reasons {
				add(dimSt.Render("         ! " + r))
			}
			add("")
		}
		for _, c := range certs {
			info, v := c.TLS, tlsHealth(c.TLS)
			if info.Err != "" {
				add(fmt.Sprintf("  %s %s %s %s", mark(v.Level), nodeSt.Render(c.Name()), info.Host, warnSt.Render(info.Err)), "")
				continue
			}
			add(fmt.Sprintf("  %s %s %s expires=%s (%dd)", mark(v.Level), nodeSt.Render(c.Name()), info.Host, info.NotAfter.UTC().Format("Jan _2 15:04:05 2006 MST"), info.DaysRemaining))
			for _, f := range [][2]string{
				{"subject", info.Subject}, {"issuer", info.Issuer}, {"sans", strings.Join(info.SANs, ", ")},
				{"serial", info.Serial}, {"sha256", info.Fingerprint},
			} {
				add(field(f[0], orNA(f[1]), width))
			}
			add(reasons("         ", v)...)
			add("")
		}
	}

	switch lvl, ok := t.overall(); {
	case !ok:
		add(dimSt.Render("Overall: nothing to check"))
	case lvl == levelCrit:
		add(warnSt.Bold(true).Render("Overall: DEGRADED"))
	case lvl == levelWarn:
		add(paramSt.Bold(true).Render("Overall: WARNING"))
	default:
		add(okSt.Bold(true).Render("Overall: HEALTHY"))
	}
	return lipgloss.NewStyle().Width(width).Render(strings.Join(out, "\n"))
}
