package harness

import (
	"context"
	"fmt"
	"path/filepath"

	"seal-verify/internal/framework/harness/legacy"
	"seal-verify/internal/privsep"
)

// LEGACY(framework-migration): what the converter of a retired framework's
// agent needs from this adapter beyond the framework.Framework methods. It
// goes with internal/framework/harness/legacy.

var _ legacy.Target = (*Adapter)(nil)

// RemoveEntry takes a restored directory entry out of skills/: a hermes
// category folder, once its skills are skills of their own. An entry not on
// disk is no error, so a conversion that runs again writes the same content.
func (a *Adapter) RemoveEntry(_ context.Context, role, path string) error {
	if role != "skills/" {
		return fmt.Errorf("harness.RemoveEntry: role %q: only skills/ entries are taken out", role)
	}
	slug, err := skillDirSlug(path)
	if err != nil {
		return fmt.Errorf("harness.RemoveEntry[skills/]: %w", err)
	}
	if err := privsep.RemoveAll(filepath.Join(skillsDir(), slug)); err != nil {
		return fmt.Errorf("harness.RemoveEntry[skills/]: %s: %w", slug, err)
	}
	return nil
}
