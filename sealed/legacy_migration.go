package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"seal-verify/internal/framework"
	"seal-verify/internal/framework/harness/legacy"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
)

// LEGACY(framework-migration): an agent minted on a retired framework
// (openclaw, hermes, prime-agent) runs on 0g-harness, and its first boot there
// converts its roles (internal/framework/harness/legacy). This file goes with
// that package.

// convertRetiredFramework reads the framework an agent was minted on from its
// framework role and, when that is a retired one, converts the agent's roles
// and returns the roles it converted. Without a framework role, a retired
// framework's own roles name it (legacy.FrameworkOf). A role naming 0g-harness
// or its old name dsh, or no framework at all, needs nothing. Whatever the
// role named, the agent's next commit writes it naming 0g-harness (harness
// binding.go). A role
// naming any other framework stops the boot, as 0g-harness cannot read that
// agent's data. An error stops the boot before anything is committed, so the
// chain keeps the old roles.
func convertRetiredFramework(ctx context.Context, adapter framework.Framework, entries []decryptedEntry) (map[string]bool, error) {
	from, err := bindingFrameworkName(entries)
	if err != nil {
		return nil, err
	}
	if from == "" {
		names := make([]string, 0, len(entries))
		for i := range entries {
			names = append(names, entries[i].Role)
		}
		if from, err = legacy.FrameworkOf(names); err != nil {
			return nil, err
		}
	}
	switch {
	case from == "" || from == legacy.To || from == "dsh":
		return nil, nil
	case !legacy.Retired(from):
		return nil, fmt.Errorf("the agent was minted on framework %q, which %s cannot run", from, legacy.To)
	}
	to, ok := adapter.(legacy.Target)
	if !ok {
		return nil, fmt.Errorf("convert %s: adapter %s cannot take converted roles", from, adapter.Name())
	}
	roles := make([]legacy.Role, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		roles = append(roles, legacy.Role{
			Name:      e.Role,
			Plaintext: e.Plaintext,
			Entry: func(ctx context.Context, me manifest.Entry) ([]byte, error) {
				return loadManifestEntry(ctx, me, e.DataKey, e.Indexer)
			},
		})
	}
	logger.Logf("converting the agent from %s to %s (%d roles on chain)", from, legacy.To, len(entries))
	converted, err := legacy.Convert(ctx, from, roles, to)
	if err != nil {
		return nil, err
	}
	logger.Logf("OK   converted from %s: %d roles; the first commit replaces them and writes the framework role naming %s", from, len(converted), legacy.To)
	return converted, nil
}

// bindingFrameworkName is the name in the agent's framework role, "" when it
// has none.
func bindingFrameworkName(entries []decryptedEntry) (string, error) {
	e := findEntry(entries, "framework")
	if e == nil {
		return "", nil
	}
	var b struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(e.Plaintext, &b); err != nil {
		return "", fmt.Errorf("framework role: %w", err)
	}
	return strings.TrimSpace(b.Name), nil
}
