package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// config is the user's vaultui configuration file.
type config struct {
	// MetadataKeys are the alias metadata keys identity-search asks values for.
	MetadataKeys []string `json:"metadata_keys"`
}

// configPath is vaultui/config.json in the user's configuration directory.
func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "vaultui", "config.json"), nil
}

// loadConfig reads the file at path. Unknown fields are errors, so that a
// misspelled setting is reported rather than ignored.
func loadConfig(path string) (config, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return config{}, fmt.Errorf(`no config at %s; create it with {"metadata_keys": ["email"]}`, path)
	}
	if err != nil {
		return config{}, err
	}
	defer f.Close()

	var c config
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return config{}, fmt.Errorf("read %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return config{}, fmt.Errorf("read %s: unexpected content after the configuration", path)
	}
	keys := make([]string, 0, len(c.MetadataKeys))
	for _, k := range c.MetadataKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			return config{}, fmt.Errorf("%s: metadata_keys contains an empty key", path)
		}
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return config{}, fmt.Errorf("%s: metadata_keys is empty", path)
	}
	c.MetadataKeys = keys
	return c, nil
}
