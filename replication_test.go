package main

import (
	"errors"
	"flag"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func newWatchingStatus(t *testing.T) *replicationStatus {
	t.Helper()
	fs := flag.NewFlagSet("replication-status", flag.ContinueOnError)
	newFn := replicationStatusDef.flags(fs)
	if err := fs.Parse([]string{"-watch", "1ms"}); err != nil {
		t.Fatal(err)
	}
	r := newFn(session{}).(*replicationStatus)
	r.Init() // starts the first load; its command is not run
	return r
}

// refreshFrom runs a --watch timer command and returns what it fires.
func refreshFrom(t *testing.T, cmd tea.Cmd) refreshMsg {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected a refresh timer")
	}
	msg, ok := cmd().(refreshMsg)
	if !ok {
		t.Fatalf("timer fired %T, want refreshMsg", msg)
	}
	return msg
}

func TestWatchKeepsOneRefreshTimer(t *testing.T) {
	r := newWatchingStatus(t)
	_, cmd := r.Update(statusMsg{id: r.id, at: time.Now()})
	first := refreshFrom(t, cmd)

	// A manual refresh before the timer fires schedules a timer of its own.
	if _, cmd := r.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")}); cmd == nil || !r.loading {
		t.Fatal("r should refresh")
	}
	_, cmd = r.Update(statusMsg{id: r.id, at: time.Now()})
	second := refreshFrom(t, cmd)

	if _, cmd := r.Update(first); cmd != nil || r.loading {
		t.Fatal("the superseded timer started another load: one polling loop per manual refresh")
	}
	if _, cmd := r.Update(second); cmd == nil || !r.loading {
		t.Fatal("the latest timer should refresh")
	}
}

func TestStatusIgnoresClosedInstances(t *testing.T) {
	closed, r := newWatchingStatus(t), newWatchingStatus(t)
	_, cmd := closed.Update(statusMsg{id: closed.id, at: time.Now()})
	stale := refreshFrom(t, cmd)
	_, cmd = r.Update(statusMsg{id: r.id, at: time.Now()})
	refreshFrom(t, cmd)

	if _, cmd := r.Update(stale); cmd != nil || r.loading {
		t.Fatal("a closed instance's timer refreshed the new one")
	}
	if _, cmd := r.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")}); cmd == nil {
		t.Fatal("r should refresh")
	}
	if _, cmd := r.Update(statusMsg{id: closed.id, err: errors.New("stale")}); cmd != nil || !r.loading || r.err != nil {
		t.Fatal("a closed instance's load was taken as this one's")
	}
}
