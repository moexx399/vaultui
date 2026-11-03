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
	// NamePattern is the form of the entity names identity-search looks at,
	// with a {key} for each part that comes from a metadata value.
	NamePattern string `json:"name_pattern"`
	// MetadataKeys are the keys identity-search asks values for. After loading
	// they also include the keys in NamePattern, which come first.
	MetadataKeys []string `json:"metadata_keys"`

	pattern []patternPart
}

// patternPart is literal text, or a {key} when Key is set.
type patternPart struct{ Literal, Key string }

// parseNamePattern splits a pattern such as component-{system}-{name}.
func parseNamePattern(s string) ([]patternPart, error) {
	var parts []patternPart
	for s != "" {
		open := strings.IndexAny(s, "{}")
		if open < 0 {
			return append(parts, patternPart{Literal: s}), nil
		}
		if s[open] == '}' {
			return nil, errors.New("} without a matching {")
		}
		if open > 0 {
			parts = append(parts, patternPart{Literal: s[:open]})
		}
		key, rest, ok := strings.Cut(s[open+1:], "}")
		if !ok {
			return nil, errors.New("{ without a matching }")
		}
		key = strings.TrimSpace(key)
		if key == "" || strings.Contains(key, "{") {
			return nil, fmt.Errorf("invalid key {%s}", key)
		}
		parts = append(parts, patternPart{Key: key})
		s = rest
	}
	return parts, nil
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
		return config{}, fmt.Errorf(`no config at %s; create it with {"name_pattern": "component-{backstage_system}-{backstage_component}"}`, path)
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
	if c.NamePattern = strings.TrimSpace(c.NamePattern); c.NamePattern == "" {
		return config{}, fmt.Errorf("%s: name_pattern is required", path)
	}
	if c.pattern, err = parseNamePattern(c.NamePattern); err != nil {
		return config{}, fmt.Errorf("%s: name_pattern: %w", path, err)
	}
	keys := []string{}
	add := func(k string) {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	for _, p := range c.pattern {
		if p.Key != "" {
			add(p.Key)
		}
	}
	for _, k := range c.MetadataKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			return config{}, fmt.Errorf("%s: metadata_keys contains an empty key", path)
		}
		add(k)
	}
	if len(keys) == 0 {
		return config{}, fmt.Errorf("%s: name_pattern has no {key} and metadata_keys is empty", path)
	}
	c.MetadataKeys = keys
	return c, nil
}
