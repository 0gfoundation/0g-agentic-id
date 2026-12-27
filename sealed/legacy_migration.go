package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/framework/harness/legacy"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
)

func takeInLegacyRoles(ctx context.Context, adapter, idata framework.Framework, agent *state.Agent, entries []decryptedEntry, declared map[string]bool, own, haveModel bool, sealID, owner string) (made map[string]uploader.MadeFrom, err error) {
	if own {
		seeder, ok := any(adapter).(framework.LegacySettingsSeeder)
		if haveModel || !ok {
			return nil, nil
		}
		for i := range entries {
			e := &entries[i]
			if declared[e.Role] || e.Role == uploader.UpstreamRole {
				continue
			}
			err := seeder.SeedFromLegacy(e.Role, func() ([]byte, error) {
				err := e.read(ctx)
				return e.Plaintext, err
			})
			if dataplane.NotThere(err) {
				logger.Logf("the owner settings in role %q cannot be read any more: %v", e.Role, err)
			} else if err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	converted, err := convertRetiredFramework(ctx, adapter, entries, sealID, owner)
	if err != nil {
		return nil, err
	}
	older := map[string]string{}
	for i := range entries {
		e := &entries[i]
		if declared[e.Role] || e.Role == uploader.UpstreamRole {
			continue
		}
		older[e.Role] = fmt.Sprintf("0x%x", e.DataHash)
		if converted[e.Role] {
			continue
		}
		if err := e.read(ctx); err != nil {
			return nil, err
		}
		if err := adapter.HandleLegacy(ctx, e.Role, e.Plaintext); err != nil {
			return nil, fmt.Errorf("HandleLegacy %s: %w", e.Role, err)
		}
	}
	made = map[string]uploader.MadeFrom{}
	for _, r := range adapter.Roles() {
		if findEntry(entries, r.Name) != nil {
			continue
		}
		if _, hash, err := diskContent(ctx, idata, r.Name); err == nil && hash != agent.ChainEntry(r.Name).ContentHash {
			agent.SeedChainSnapshot(r.Name, notOnChain, "")
			if len(older) > 0 {
				made[r.Name] = uploader.MadeFrom{Content: hash, Entries: uploader.EntriesNamed(older)}
			}
		}
	}
	return made, nil
}

// LEGACY(framework-migration): an agent minted on a retired framework
// (openclaw, hermes, prime-agent) runs on 0g-harness, and its first boot there
// converts its roles (internal/framework/harness/legacy). This file goes with
// that package.

// convertRetiredFramework reads the framework an agent was minted on from its
// framework role and, when that is a retired one, converts the agent's roles
// and returns the roles it converted. Without a framework role, a retired
// framework's own roles name it (legacy.FrameworkOf). A role naming 0g-harness
// or its old name dsh, or no framework at all, needs nothing: 0g-harness
// declares no framework role, so the agent's next commit leaves it out. A role
// naming any other framework stops the boot, as 0g-harness cannot read that
// agent's data. An error stops the boot before anything is committed, so the
// chain keeps the old roles.
func convertRetiredFramework(ctx context.Context, adapter framework.Framework, entries []decryptedEntry, sealID, owner string) (map[string]bool, error) {
	from, err := bindingFrameworkName(ctx, entries)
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
	return convertOnce(sealID, owner, from, chainDigest(entries), func() (map[string]bool, error) {
		logger.Logf("converting the agent from %s to %s (%d roles on chain)", from, legacy.To, len(entries))
		roles := make([]legacy.Role, 0, len(entries))
		for i := range entries {
			e := &entries[i]
			if err := e.read(ctx); err != nil {
				return nil, err
			}
			roles = append(roles, legacy.Role{
				Name:      e.Role,
				Plaintext: e.Plaintext,
				Entry: func(ctx context.Context, me manifest.Entry) ([]byte, error) {
					return loadManifestEntry(ctx, me, e.DataKey, e.At)
				},
			})
		}
		converted, err := legacy.Convert(ctx, from, roles, to)
		if err != nil {
			return nil, err
		}
		logger.Logf("OK   converted from %s: %d roles; the first commit leaves the framework role out", from, len(converted))
		return converted, nil
	})
}

// conversionStateFile records, on this container's own disk
// (framework.StateDir), the conversion its earlier boot made. Until the
// first commit lands the chain keeps the old roles, and a restart of the
// container would convert them again over what the agent has changed since
// (the uncommitted-edits keeper protects only roles the chain has). The
// record lets that boot keep the disk instead. A reset starts a new container
// without it.
const conversionStateFile = "converted.json"

// conversionRecord says whose conversion it was (seal id and owner), from
// which framework and chain entries (Chain, chainDigest), and which roles it
// converted.
type conversionRecord struct {
	SealID string   `json:"seal_id"`
	Owner  string   `json:"owner"`
	From   string   `json:"from"`
	Chain  string   `json:"chain"`
	Roles  []string `json:"roles"`
}

// convertOnce runs convert, unless this container already converted the
// agent from the same chain entries under the same owner: then the disk holds
// that conversion and what the agent changed after it, and is kept. It
// returns the converted roles either way.
func convertOnce(sealID, owner, from, chain string, convert func() (map[string]bool, error)) (map[string]bool, error) {
	if b, err := framework.ReadState(conversionStateFile); err == nil {
		var rec conversionRecord
		if json.Unmarshal(b, &rec) == nil && owner != "" &&
			strings.EqualFold(rec.SealID, sealID) && strings.EqualFold(rec.Owner, owner) &&
			rec.From == from && rec.Chain == chain {
			logger.Logf("the agent was converted from %s at an earlier boot of this container and has not committed since: its disk is kept", from)
			roles := make(map[string]bool, len(rec.Roles))
			for _, r := range rec.Roles {
				roles[r] = true
			}
			return roles, nil
		}
	}
	converted, err := convert()
	if err != nil {
		return nil, err
	}
	rec := conversionRecord{SealID: sealID, Owner: owner, From: from, Chain: chain}
	for r := range converted {
		rec.Roles = append(rec.Roles, r)
	}
	sort.Strings(rec.Roles)
	b, err := json.Marshal(&rec)
	if err == nil {
		err = framework.WriteState(conversionStateFile, b)
	}
	if err != nil {
		// The next boot of this container converts again.
		logger.Logf("conversion: write the record: %v", err)
	}
	return converted, nil
}

// chainDigest identifies the chain entries a conversion read: their roles
// and data hashes.
func chainDigest(entries []decryptedEntry) string {
	lines := make([]string, 0, len(entries))
	for i := range entries {
		lines = append(lines, entries[i].Role+"\x00"+hex.EncodeToString(entries[i].DataHash[:]))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// bindingFrameworkName is the name in the agent's framework role, "" when it
// has none.
func bindingFrameworkName(ctx context.Context, entries []decryptedEntry) (string, error) {
	e := findEntry(entries, "framework")
	if e == nil {
		return "", nil
	}
	if err := e.read(ctx); err != nil {
		return "", err
	}
	var b struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(e.Plaintext, &b); err != nil {
		return "", fmt.Errorf("framework role: %w", err)
	}
	return strings.TrimSpace(b.Name), nil
}
