package harness

import (
	"encoding/json"
	"fmt"
	"slices"

	"seal-verify/internal/logger"
)

// The `framework` role: a binding naming 0g-harness that every agent keeps on
// chain. This sealed runs 0g-harness alone and does not select by it; a
// sealed before 0.6.0 does: it picks the adapter from the binding's name and
// takes an agent without one for openclaw, which its 0g-harness image does
// not carry. So an agent without the binding cannot go back to one, whether
// an owner picks it in the settings or the newer one is delisted.
//
// What the role holds:
//   - on chain naming 0g-harness: those bytes, unchanged, so nothing is
//     rewritten (the SDK mints `{"name":"0g-harness","schema_version":1}`);
//   - naming dsh (0g-harness's old name) or a retired framework (openclaw,
//     hermes, prime-agent: Phase C converts the agent, legacy_migration.go),
//     or absent: the canonical binding, which the agent's next commit
//     writes. A name sealed cannot run stops the boot in Phase C.
//
// The uploader keeps the role even at its default value
// (uploader.keptAtDefault).
const frameworkRole = "framework"

// frameworkBinding is the role's plaintext. Field order is the marshal order.
type frameworkBinding struct {
	Name           string `json:"name"`
	PackageVersion string `json:"package_version,omitempty"`
	SchemaVersion  int    `json:"schema_version"`
}

// defaultBinding is the canonical binding: 0g-harness at the version this
// sealed targets.
func defaultBinding() []byte {
	b, err := json.Marshal(&frameworkBinding{Name: frameworkName, PackageVersion: whitelistMax(), SchemaVersion: 1})
	if err != nil {
		return nil
	}
	return b
}

// restoreFramework sets the binding the agent commits from what the chain
// holds (see the role's comment above).
func (a *Adapter) restoreFramework(plaintext []byte) error {
	next := defaultBinding()
	if len(plaintext) > 0 {
		var got frameworkBinding
		if err := json.Unmarshal(plaintext, &got); err != nil {
			return fmt.Errorf("harness.Restore[framework]: parse: %w", err)
		}
		switch {
		case got.Name == frameworkName && (got.PackageVersion == "" || slices.Contains(supportedVersions, got.PackageVersion)):
			next = append([]byte(nil), plaintext...)
		default:
			logger.Logf("harness.Restore[framework]: binding names %q (version %q); the next commit writes %s", got.Name, got.PackageVersion, next)
		}
	}
	a.mu.Lock()
	a.binding = next
	a.mu.Unlock()
	return nil
}

// evoFramework is the binding the agent commits.
func (a *Adapter) evoFramework() []byte {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.binding == nil {
		return defaultBinding()
	}
	return append([]byte(nil), a.binding...)
}
