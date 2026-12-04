//go:build harnessonly

package main

import (
	"strings"
	"testing"

	"seal-verify/internal/framework"
)

// The 0g-harness image's build registers the 0g-harness adapter alone (and
// its legacy name). An agent bound to a retired framework runs on it; one
// bound to any other framework does not boot on it.
func TestRegisterAdapters_HarnessOnly(t *testing.T) {
	registerAdapters()
	for _, name := range []string{"0g-harness", "dsh"} {
		if _, err := framework.Get(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"openclaw", "hermes", "prime-agent"} {
		if _, err := framework.Get(name); err == nil {
			t.Errorf("%s is registered in the harnessonly build", name)
		}
	}
	// LEGACY(framework-migration): an agent bound to a retired framework runs
	// on 0g-harness, which converts its roles at the boot.
	for _, name := range []string{"openclaw", "hermes", "prime-agent"} {
		entries := []decryptedEntry{{Role: "framework", Plaintext: []byte(`{"name":"` + name + `","schema_version":1}`)}}
		a, err := resolveAdapter(entries, "")
		if err != nil || a.Name() != "0g-harness" {
			t.Fatalf("a %s binding on the 0g-harness image: %v, %v", name, a, err)
		}
	}
	// So does a chain with no binding (an agent from before the binding,
	// which was openclaw's).
	if a, err := resolveAdapter(nil, ""); err != nil || a.Name() != "0g-harness" {
		t.Fatalf("no binding on the 0g-harness image: %v, %v", a, err)
	}
	// Any other framework still does not boot here.
	entries := []decryptedEntry{{Role: "framework", Plaintext: []byte(`{"name":"claude-code","schema_version":1}`)}}
	if _, err := resolveAdapter(entries, ""); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("a claude-code binding on the 0g-harness image: %v", err)
	}
}
