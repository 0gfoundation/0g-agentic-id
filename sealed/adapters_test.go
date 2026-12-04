//go:build !harnessonly

package main

import (
	"testing"

	"seal-verify/internal/framework"
)

// The default build, which the openclaw, hermes and prime-agent images ship,
// registers every adapter.
func TestRegisterAdapters_Default(t *testing.T) {
	registerAdapters()
	for _, name := range []string{"openclaw", "hermes", "prime-agent", "0g-harness", "dsh"} {
		if _, err := framework.Get(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// LEGACY(framework-migration): a build that carries a retired framework's
// adapter runs its agents on it, unconverted.
func TestRetiredFrameworkRunsOnItsAdapterWhereBuilt(t *testing.T) {
	registerAdapters()
	for _, name := range []string{"openclaw", "hermes", "prime-agent"} {
		if got, _ := retiredFrameworkRunsOn(name, "test"); got != name {
			t.Errorf("%s runs on %s in the default build", name, got)
		}
	}
}
