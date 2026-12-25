package main

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// drPrimary is a mock cluster whose DR secondaries are at the given addresses.
func drPrimary(t *testing.T, id string, addrs ...string) *httptest.Server {
	t.Helper()
	return fakeVault(t, false, 200, id, func() map[string]any {
		var peers []map[string]any
		for _, a := range addrs {
			peers = append(peers, map[string]any{"node_id": a, "api_address": a, "connection_status": "connected"})
		}
		return map[string]any{"dr": map[string]any{"mode": "primary", "state": "running", "cluster_id": id, "secondaries": peers}}
	})
}

// peerServer is a TLS mock that asks for a client certificate and counts
// connections and the certificates offered.
func peerServer(t *testing.T) (srv *httptest.Server, conns, certs *atomic.Int64) {
	t.Helper()
	conns, certs = new(atomic.Int64), new(atomic.Int64)
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		certs.Add(int64(len(r.TLS.PeerCertificates)))
		io.WriteString(w, `{"cluster_id": "peer", "version": "1.17.2", "data": {}}`)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		conns.Add(1)
		return nil, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, conns, certs
}

func TestDiscoveredAddressesNeedPermission(t *testing.T) {
	peer, conns, certs := peerServer(t)
	_, certFile, keyFile := newCert(t)
	primary := drPrimary(t, "p", peer.URL)
	env := map[string]string{"VAULT_ADDR": primary.URL, "VAULT_SKIP_VERIFY": "true", "VAULT_CLIENT_CERT": certFile, "VAULT_CLIENT_KEY": keyFile}
	opts := statusOptions{Timeout: 2 * time.Second}

	clusters, skipped := crawl(context.Background(), []*target{{contexts: []string{"prd"}, env: env}}, opts)
	if len(clusters) != 1 || !slices.Equal(skipped, []string{peer.URL}) || conns.Load() != 0 {
		t.Fatalf("clusters %d, skipped %v, connections %d", len(clusters), skipped, conns.Load())
	}

	opts.Allowed = map[string]bool{peer.URL: true}
	clusters, skipped = crawl(context.Background(), []*target{{contexts: []string{"prd"}, env: env}}, opts)
	if len(clusters) != 2 || clusters[1].Err != "" || len(skipped) != 0 || conns.Load() == 0 {
		t.Fatalf("allowed: clusters %+v, skipped %v", clusters, skipped)
	}
	if certs.Load() != 0 {
		t.Error("the context's client certificate was offered to a discovered address")
	}

	// A context pointing at the peer needs no permission, and uses its own
	// client certificate.
	peerEnv := map[string]string{"VAULT_ADDR": peer.URL + "/", "VAULT_SKIP_VERIFY": "true", "VAULT_CLIENT_CERT": certFile, "VAULT_CLIENT_KEY": keyFile}
	clusters, skipped = crawl(context.Background(), []*target{{contexts: []string{"prd"}, env: env}, {contexts: []string{"dr"}, env: peerEnv}},
		statusOptions{Timeout: 2 * time.Second})
	if len(clusters) != 2 || len(skipped) != 0 || certs.Load() == 0 {
		t.Fatalf("configured: %d clusters, skipped %v, %d certificates", len(clusters), skipped, certs.Load())
	}
}

func TestPeerAddr(t *testing.T) {
	for in, want := range map[string]string{
		"https://Vault.example.com:8200/":        "https://vault.example.com:8200",
		"https://vault.example.com:443":          "https://vault.example.com",
		"http://10.0.0.1:80/v1/x?y#z":            "http://10.0.0.1",
		"https://good.example.com@evil.example/": "https://evil.example",
		"https://[::1]:8200":                     "https://[::1]:8200",
		"":                                       "",
		"vault.example.com:8200":                 "",
		"unix:///run/vault.sock":                 "",
		"file:///etc/passwd":                     "",
		"https://":                               "",
		"https://v\u202eault.example.com":        "",
		"https://a\ufffdb.example.com":           "",
	} {
		if got := peerAddr(in); got != want {
			t.Errorf("peerAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func press(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }

func TestDiscoveredAddressPrompt(t *testing.T) {
	addrs := []string{"https://one.example.com:8200", "https://two.example.com:8200"}
	tops := buildTopologies([]*cluster{{Contexts: []string{"prd"}, Address: "https://prd.example.com", HealthCode: 200}})
	open := func() *replicationStatus {
		r := newWatchingStatus(t)
		r.Update(tea.WindowSizeMsg{Width: 76, Height: 20})
		_, cmd := r.Update(statusMsg{id: r.id, tops: tops, skipped: addrs})
		if cmd != nil || !r.asking {
			t.Fatal("should ask, and not refresh meanwhile")
		}
		for _, s := range append([]string{"Query 2 discovered addresses?", "y query them"}, addrs...) {
			if !strings.Contains(r.View(), s) {
				t.Errorf("prompt is missing %q:\n%s", s, r.View())
			}
		}
		for _, k := range []tea.KeyMsg{press("r"), press(" "), {Type: tea.KeyEnter}} {
			if r.Update(k); !r.asking || r.loading || len(r.opts.Allowed) != 0 {
				t.Fatalf("%q answered the prompt", k)
			}
		}
		return r
	}

	r := open()
	if _, cmd := r.Update(press("n")); cmd == nil || r.loading || len(r.opts.Allowed) != 0 {
		t.Fatal("n should resume watching and allow nothing")
	}
	for _, s := range []string{"Clusters", "prd", "Discovered but not queried", addrs[0]} {
		if !strings.Contains(r.View(), s) {
			t.Errorf("after declining, missing %q:\n%s", s, r.View())
		}
	}
	r.Update(statusMsg{id: r.id, tops: tops, skipped: append(addrs, "https://three.example.com")})
	if r.asking {
		t.Error("asked again after declining")
	}

	r = open()
	if _, cmd := r.Update(press("y")); cmd == nil || !r.loading || !r.opts.Allowed[addrs[0]] || !r.opts.Allowed[addrs[1]] {
		t.Fatalf("y should allow the addresses and reload: %+v", r.opts)
	}
	r.Update(statusMsg{id: r.id, tops: tops})
	if r.asking || strings.Contains(r.View(), "not queried:") {
		t.Errorf("nothing left to ask about:\n%s", r.View())
	}
	// Peers of an allowed peer were not on the list the user agreed to.
	r.Update(statusMsg{id: r.id, tops: tops, skipped: []string{"https://three.example.com"}})
	if !r.asking || r.opts.Allowed["https://three.example.com"] {
		t.Error("a further address should be asked about")
	}
}

func TestStatusResponseSizeIsCapped(t *testing.T) {
	var size int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const frame = `{"version":""}`
		io.WriteString(w, `{"version":"`+strings.Repeat("x", size-len(frame))+`"}`)
	}))
	t.Cleanup(srv.Close)
	size = maxResponse
	if _, body, err := getJSON(context.Background(), srv.Client(), srv.URL); err != nil || body["version"] == "" {
		t.Errorf("a response at the limit: %v", err)
	}
	size++
	if _, _, err := getJSON(context.Background(), srv.Client(), srv.URL); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a response over the limit: %v", err)
	}
}
