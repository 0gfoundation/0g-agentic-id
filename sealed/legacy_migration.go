package main

import (
	"context"
	"fmt"

	"seal-verify/internal/framework"
	"seal-verify/internal/framework/harness/legacy"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
)

// LEGACY(framework-migration): an agent bound to a retired framework
// (openclaw, hermes, prime-agent) runs on 0g-harness, and its first boot there
// converts its roles (internal/framework/harness/legacy). This file goes with
// that package.

// retiredFrameworkRunsOn names the framework that runs an agent bound to
// name: 0g-harness for a retired framework this build does not carry, name
// otherwise.
func retiredFrameworkRunsOn(name, source string) (string, string) {
	if !legacy.Retired(name) {
		return name, source
	}
	if _, err := framework.Get(name); err == nil {
		return name, source
	}
	logger.Logf("framework %q (from %s) is retired: the agent runs on %s, and this boot converts its data", name, source, legacy.To)
	return legacy.To, source + ", retired framework converted"
}

// convertRetiredFramework converts the roles of an agent bound to a retired
// framework when this boot runs it on 0g-harness, and returns the roles it
// converted. envName is AGENT_FRAMEWORK, which names the framework of a chain
// without a binding (as in resolveAdapter). An error stops the boot before
// anything is committed, so the chain keeps the old roles.
func convertRetiredFramework(ctx context.Context, adapter framework.Framework, entries []decryptedEntry, envName string) (map[string]bool, error) {
	from, _ := pickFrameworkName(bindingFrameworkName(entries), envName)
	if !legacy.Retired(from) || adapter.Name() != legacy.To {
		return nil, nil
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
	logger.Logf("OK   converted from %s: %d roles; the first commit records the agent as %s", from, len(converted), legacy.To)
	return converted, nil
}
