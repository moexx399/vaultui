package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const dummyToken = "dummy-token"

// fakeVaultctx puts a vaultctx on PATH that knows the given contexts and
// prints their environment the way the real one does.
func fakeVaultctx(t *testing.T, contexts map[string]map[string]string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake vaultctx is a shell script")
	}
	dir := t.TempDir()
	for name, env := range contexts {
		var b strings.Builder
		for _, k := range []string{"VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE", "VAULT_CACERT", "VAULT_CAPATH",
			"VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY", "VAULT_SKIP_VERIFY", "VAULT_TLS_SERVER_NAME"} {
			if v := env[k]; v != "" {
				b.WriteString("export " + k + "='" + v + "';\n")
			} else {
				b.WriteString("unset " + k + ";\n")
			}
		}
		writeFile(t, filepath.Join(dir, name+".env"), b.String(), 0o600)
	}
	names := strings.Join(slices.Sorted(maps.Keys(contexts)), "\n")
	writeFile(t, filepath.Join(dir, "names"), names+"\n", 0o600)
	writeFile(t, filepath.Join(dir, "vaultctx"), `#!/bin/sh
dir=$(dirname "$0")
case "$1" in
"") cat "$dir/names" ;;
env) cat "$dir/$4.env" ;;
*) exit 1 ;;
esac
`, 0o700)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// recorder is a mock server that answers any request like a token lookup and
// keeps the headers it was sent.
type recorder struct {
	*httptest.Server
	mu      sync.Mutex
	headers []http.Header
}

func newRecorder(t *testing.T, cert *tls.Certificate, useTLS bool) *recorder {
	t.Helper()
	r := &recorder{}
	r.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.headers = append(r.headers, req.Header.Clone())
		r.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "x"}})
	}))
	r.Config.ErrorLog = log.New(io.Discard, "", 0) // rejected handshakes are expected
	if cert != nil {
		r.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	if useTLS {
		r.StartTLS()
	} else {
		r.Start()
	}
	t.Cleanup(r.Close)
	return r
}

func (r *recorder) requests() []http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.headers)
}

// newCert makes a self-signed certificate for the given names and returns it
// with the paths of its PEM certificate and key.
func newCert(t *testing.T, dnsNames ...string) (tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "vaultui test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dnsNames,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if len(dnsNames) == 0 {
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certFile, keyFile := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	writeFile(t, certFile, string(certPEM), 0o600)
	writeFile(t, keyFile, string(keyPEM), 0o600)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certFile, keyFile
}

// exportOtherContext sets every variable the Vault client reads, as if the
// shell vaultui runs in had been set up for something else.
func exportOtherContext(t *testing.T, otherAddr string) {
	t.Helper()
	for k, v := range map[string]string{
		"VAULT_ADDR": otherAddr, "VAULT_AGENT_ADDR": otherAddr,
		"VAULT_PROXY_ADDR": otherAddr, "VAULT_HTTP_PROXY": otherAddr,
		"VAULT_SKIP_VERIFY": "true", "VAULT_TLS_SERVER_NAME": "other.example.com",
		"VAULT_CACERT": "/nonexistent/ca.pem", "VAULT_CACERT_BYTES": "not a certificate", "VAULT_CAPATH": "/nonexistent",
		"VAULT_CLIENT_CERT": "/nonexistent/cert.pem", "VAULT_CLIENT_KEY": "/nonexistent/key.pem",
		"VAULT_TOKEN": "other-token", "VAULT_NAMESPACE": "other-ns", "VAULT_HEADERS": `{"X-Other": "1"}`,
		"VAULT_SRV_LOOKUP": "true", "VAULT_WRAP_TTL": "5m", "VAULT_DISABLE_REDIRECTS": "true",
		"VAULT_MAX_RETRIES": "bad", "VAULT_CLIENT_TIMEOUT": "bad", "VAULT_RATE_LIMIT": "bad",
	} {
		t.Setenv(k, v)
	}
}

// Each variable on its own, because an invalid one can hide another's effect.
func TestConnectUsesOnlyTheContextsSettings(t *testing.T) {
	other := newRecorder(t, nil, false)
	untrusted := newRecorder(t, nil, true)
	plain := newRecorder(t, nil, false)
	fakeVaultctx(t, map[string]map[string]string{
		"tls":   {"VAULT_ADDR": untrusted.URL, "VAULT_TOKEN": dummyToken},
		"plain": {"VAULT_ADDR": plain.URL, "VAULT_TOKEN": dummyToken},
	})
	check := func(t *testing.T) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := connect(ctx, "tls")
		var unknownCA x509.UnknownAuthorityError
		if !errors.As(err, &unknownCA) {
			t.Errorf("untrusted certificate: got error %v, want unknown authority", err)
		}
		if n := len(untrusted.requests()); n != 0 {
			t.Errorf("the untrusted server got %d requests", n)
		}
		before := len(plain.requests())
		if _, err := connect(ctx, "plain"); err != nil {
			t.Errorf("connect: %v", err)
		}
		got := plain.requests()[before:]
		if len(got) != 1 {
			t.Fatalf("the context's server got %d requests, want 1", len(got))
		}
		for header, want := range map[string]string{"X-Vault-Token": dummyToken, "X-Vault-Namespace": "", "X-Vault-Wrap-Ttl": "", "X-Other": ""} {
			if v := got[0].Get(header); v != want {
				t.Errorf("%s = %q, want %q", header, v, want)
			}
		}
		if n := len(other.requests()); n != 0 {
			t.Errorf("another server got %d requests", n)
		}
	}
	for _, kv := range [][2]string{
		{"VAULT_SKIP_VERIFY", "true"}, {"VAULT_AGENT_ADDR", other.URL}, {"VAULT_PROXY_ADDR", other.URL}, {"VAULT_HTTP_PROXY", other.URL},
		{"VAULT_NAMESPACE", "other-ns"}, {"VAULT_HEADERS", `{"X-Other": "1"}`}, {"VAULT_WRAP_TTL", "5m"}, {"VAULT_CACERT", "/nonexistent"},
	} {
		t.Run(kv[0], func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			check(t)
		})
	}
	t.Run("all", func(t *testing.T) {
		exportOtherContext(t, other.URL)
		check(t)
		if os.Getenv("VAULT_TOKEN") != "other-token" {
			t.Error("connecting changed vaultui's own environment")
		}
	})
}

func TestReplicationStatusUsesOnlyTheContextsSettings(t *testing.T) {
	other := newRecorder(t, nil, false)
	untrusted := newRecorder(t, nil, true)
	fakeVaultctx(t, map[string]map[string]string{"prod": {"VAULT_ADDR": untrusted.URL, "VAULT_TOKEN": dummyToken}})
	exportOtherContext(t, other.URL)
	tops, _, err := collectStatus(context.Background(), statusOptions{Timeout: 2 * time.Second, NoTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	if c := tops[0].Clusters[0]; !strings.Contains(c.Err, "unknown authority") {
		t.Errorf("untrusted certificate: %+v", c)
	}
	if a, b := len(other.requests()), len(untrusted.requests()); a+b != 0 {
		t.Errorf("requests: other %d, untrusted %d", a, b)
	}
}

func TestConnectTLSSettings(t *testing.T) {
	cert, certFile, _ := newCert(t, "vault.internal")
	srv := newRecorder(t, &cert, true)
	caDir := filepath.Dir(certFile)
	ctxEnv := func(kv ...string) map[string]string {
		env := map[string]string{"VAULT_ADDR": srv.URL, "VAULT_TOKEN": dummyToken}
		for i := 0; i < len(kv); i += 2 {
			env[kv[i]] = kv[i+1]
		}
		return env
	}
	fakeVaultctx(t, map[string]map[string]string{
		"skip":       ctxEnv("VAULT_SKIP_VERIFY", "true"),
		"cacert":     ctxEnv("VAULT_CACERT", certFile, "VAULT_TLS_SERVER_NAME", "vault.internal"),
		"capath":     ctxEnv("VAULT_CAPATH", caDir, "VAULT_TLS_SERVER_NAME", "vault.internal"),
		"no-name":    ctxEnv("VAULT_CACERT", certFile),
		"wrong-name": ctxEnv("VAULT_CACERT", certFile, "VAULT_TLS_SERVER_NAME", "wrong.internal"),
	})
	for name, ok := range map[string]bool{"skip": true, "cacert": true, "capath": true, "no-name": false, "wrong-name": false} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		before := len(srv.requests())
		_, err := connect(ctx, name)
		cancel()
		if (err == nil) != ok {
			t.Errorf("%s: error %v, want success %v", name, err, ok)
		}
		if got := len(srv.requests()) - before; (got > 0) != ok {
			t.Errorf("%s: %d requests", name, got)
		}
	}
}

func TestConnectConcurrently(t *testing.T) {
	plain, skipped := newRecorder(t, nil, false), newRecorder(t, nil, true)
	fakeVaultctx(t, map[string]map[string]string{
		"plain": {"VAULT_ADDR": plain.URL, "VAULT_TOKEN": dummyToken},
		"skip":  {"VAULT_ADDR": skipped.URL, "VAULT_TOKEN": dummyToken, "VAULT_SKIP_VERIFY": "true"},
		"tls":   {"VAULT_ADDR": skipped.URL, "VAULT_TOKEN": "must-not-be-sent"},
	})
	exportOtherContext(t, "http://127.0.0.1:1")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range 5 {
		for name, ok := range map[string]bool{"plain": true, "skip": true, "tls": false} {
			wg.Go(func() {
				if _, err := connect(ctx, name); (err == nil) != ok {
					t.Errorf("%s: %v", name, err)
				}
			})
		}
	}
	wg.Wait()
	for _, h := range slices.Concat(plain.requests(), skipped.requests()) {
		if h.Get("X-Vault-Token") != dummyToken {
			t.Error("a context's token was sent over another's connection")
		}
	}
	if os.Getenv("VAULT_NAMESPACE") != "other-ns" {
		t.Error("connecting changed vaultui's own environment")
	}
}

func TestParseEnvUnset(t *testing.T) {
	env, err := parseEnv("export VAULT_SKIP_VERIFY='true';\nunset VAULT_SKIP_VERIFY;\nunset VAULT_CACERT;\n")
	if err != nil || len(env) != 0 {
		t.Fatalf("got %v, %v", env, err)
	}
}

func TestParseEnvErrorsNameOnlyTheVariable(t *testing.T) {
	const secret = "s3cretvalue"
	for line, name := range map[string]string{
		"export VAULT_TOKEN=" + secret:           "VAULT_TOKEN",
		"export VAULT_TOKEN='" + secret:          "VAULT_TOKEN",
		"export VAULT_TOKEN='a\n" + secret + "'": "VAULT_TOKEN",
		"set -gx VAULT_TOKEN '" + secret + "'":   "",
		"export " + secret:                       "",
		"export " + secret + "='x":               "",
		secret + "=":                             "",
	} {
		_, err := parseEnv("export VAULT_ADDR='https://v';\n" + line)
		if err == nil {
			t.Errorf("%q: expected an error", line)
			continue
		}
		if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), name) {
			t.Errorf("%q: error %q", line, err)
		}
	}
}
