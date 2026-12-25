package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"

	"github.com/hashicorp/vault/api"
)

// vaultctxBin is the vaultctx executable (https://github.com/moexx399/vaultctx),
// which owns Vault contexts, logins and cached tokens.
const vaultctxBin = "vaultctx"

// vaultctxCmd runs vaultctx without the shell-integration and fzf behaviour
// meant for interactive shells.
func vaultctxCmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, vaultctxBin, args...)
	envMu.Lock() // not while withoutVaultEnv has variables removed
	defer envMu.Unlock()
	cmd.Env = append(os.Environ(), "VAULTCTX_IGNORE_FZF=1", "NO_COLOR=1", "VAULTCTX_ENV_FILE=")
	return cmd
}

// listContexts returns the configured context names and the active one ("" if none).
func listContexts(ctx context.Context) ([]string, string, error) {
	out, err := output(vaultctxCmd(ctx))
	if err != nil {
		return nil, "", err
	}
	names := strings.Fields(out)
	if len(names) == 0 {
		return nil, "", errors.New("no vaultctx contexts; add one with 'vaultctx add NAME --address URL'")
	}
	current, _ := output(vaultctxCmd(ctx, "-c")) // fails when there is no current context
	return names, strings.TrimSpace(current), nil
}

// loginCmd logs in to a context interactively; it needs the terminal.
func loginCmd(name string) *exec.Cmd {
	return vaultctxCmd(context.Background(), "login", name)
}

// errNeedsLogin means the context has no valid cached token.
var errNeedsLogin = errors.New("needs login")

// contextEnv returns the context's environment as reported by
// `vaultctx env`, without switching the user's active context.
func contextEnv(ctx context.Context, name string) (map[string]string, error) {
	out, err := output(vaultctxCmd(ctx, "env", "--shell", "bash", name))
	if err != nil {
		return nil, err
	}
	return parseEnv(out)
}

// envMu guards this process's environment while withoutVaultEnv changes it.
var envMu sync.Mutex

// withoutVaultEnv runs f with every VAULT_* variable removed from this
// process's environment. The Vault API package reads them whenever it makes a
// config or a client, and they describe whatever the shell was last set up
// for, not the context being connected to. All of them are removed, rather
// than a list, so that one added by a later version of the package is too.
func withoutVaultEnv(f func() error) error {
	envMu.Lock()
	defer envMu.Unlock()
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(strings.ToUpper(k), "VAULT_") { // Windows ignores case
			os.Unsetenv(k)
			defer os.Setenv(k, v)
		}
	}
	return f()
}

// vaultConfig is a Vault client config for the address and TLS settings in
// a context's environment, and nothing else.
func vaultConfig(env map[string]string) (*api.Config, error) {
	if env["VAULT_ADDR"] == "" {
		return nil, errors.New("the context has no address")
	}
	var cfg *api.Config
	if err := withoutVaultEnv(func() error {
		cfg = api.DefaultConfig()
		return cfg.Error
	}); err != nil {
		return nil, err
	}
	cfg.Address = env["VAULT_ADDR"]
	if err := cfg.ConfigureTLS(&api.TLSConfig{
		CACert:        env["VAULT_CACERT"],
		CAPath:        env["VAULT_CAPATH"],
		ClientCert:    env["VAULT_CLIENT_CERT"],
		ClientKey:     env["VAULT_CLIENT_KEY"],
		TLSServerName: env["VAULT_TLS_SERVER_NAME"],
		Insecure:      env["VAULT_SKIP_VERIFY"] == "true",
	}); err != nil {
		return nil, err
	}
	return cfg, nil
}

// connect builds an authenticated Vault client for a context.
func connect(ctx context.Context, name string) (*api.Client, error) {
	env, err := contextEnv(ctx, name)
	if err != nil {
		return nil, err
	}
	if env["VAULT_TOKEN"] == "" {
		return nil, errNeedsLogin
	}
	cfg, err := vaultConfig(env)
	if err != nil {
		return nil, err
	}
	var client *api.Client
	if err := withoutVaultEnv(func() error {
		client, err = api.NewClient(cfg)
		return err
	}); err != nil {
		return nil, err
	}
	// The default reads VAULT_WRAP_TTL on every request.
	client.SetWrappingLookupFunc(func(string, string) string { return "" })
	client.SetToken(env["VAULT_TOKEN"])
	client.SetNamespace(env["VAULT_NAMESPACE"])

	_, err = client.Auth().Token().LookupSelfWithContext(ctx)
	var respErr *api.ResponseError
	if errors.As(err, &respErr) && respErr.StatusCode == 403 {
		return nil, errNeedsLogin
	}
	if err != nil {
		return nil, fmt.Errorf("verify token for %q: %w", name, err)
	}
	return client, nil
}

// envName matches the variables vaultctx prints.
var envName = regexp.MustCompile(`^VAULT(CTX)?_[A-Z_]+$`)

// parseEnv reads vaultctx's POSIX env output: lines of `export K='v';` and
// `unset K;`, where a single quote inside a value is escaped shell-style.
// The values include the token, so errors give at most the variable's name.
func parseEnv(s string) (map[string]string, error) {
	env := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := strings.TrimSuffix(strings.TrimSpace(sc.Text()), ";")
		if line == "" {
			continue
		}
		if k, ok := strings.CutPrefix(line, "unset "); ok {
			delete(env, strings.TrimSpace(k))
			continue
		}
		kv, ok := strings.CutPrefix(line, "export ")
		k, v, ok2 := strings.Cut(kv, "=")
		if !ok || !ok2 || len(v) < 2 || v[0] != '\'' || v[len(v)-1] != '\'' {
			if ok && envName.MatchString(k) {
				return nil, fmt.Errorf("unexpected vaultctx env output for %s", k)
			}
			return nil, errors.New("unexpected vaultctx env output")
		}
		env[k] = strings.ReplaceAll(v[1:len(v)-1], `'\''`, `'`)
	}
	return env, sc.Err()
}

// output runs cmd and returns stdout, folding stderr into any error.
func output(cmd *exec.Cmd) (string, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		return "", errors.New("vaultctx not found; install it with 'brew install --cask moexx399/tap/vaultctx'")
	}
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("%s: %s", strings.Join(cmd.Args, " "), msg)
		}
		return "", fmt.Errorf("%s: %w", strings.Join(cmd.Args, " "), err)
	}
	return string(out), nil
}
