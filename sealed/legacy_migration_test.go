package main

import (
	"context"
	"testing"

	"seal-verify/internal/framework/harness"
)

// LEGACY(framework-migration): the framework role an agent was minted with
// decides whether its first boot on 0g-harness converts it. No role (and no
// retired framework's own roles), or one naming 0g-harness or its old name
// dsh, converts nothing; a role naming a framework 0g-harness cannot run, or
// one that does not parse, stops the boot.
// The conversion of a retired framework's agent is tested in package harness
// (legacy_convert_test.go).
func TestConvertRetiredFramework_Binding(t *testing.T) {
	ctx := context.Background()
	persona := decryptedEntry{Role: "persona", Plaintext: []byte(`{"system_prompt":"x"}`)}
	bound := func(plaintext string) decryptedEntry {
		return decryptedEntry{Role: "framework", Plaintext: []byte(plaintext)}
	}
	for _, entries := range [][]decryptedEntry{
		{persona},
		{bound(`{"name":"0g-harness","package_version":"0.2.2","schema_version":1}`), persona},
		{bound(`{"name":"dsh","schema_version":1}`), persona},
	} {
		got, err := convertRetiredFramework(ctx, harness.New(), entries)
		if err != nil || got != nil {
			t.Errorf("%d entries: converted %v, %v; want nothing", len(entries), got, err)
		}
	}
	for _, plaintext := range []string{`{"name":"claude-code","schema_version":1}`, `not-json`} {
		if _, err := convertRetiredFramework(ctx, harness.New(), []decryptedEntry{bound(plaintext), persona}); err == nil {
			t.Errorf("binding %s: the boot went on", plaintext)
		}
	}
	// Without a framework role, roles of two retired frameworks stop the boot.
	mixed := []decryptedEntry{{Role: "workspace/"}, {Role: "SOUL.md"}, persona}
	if _, err := convertRetiredFramework(ctx, harness.New(), mixed); err == nil {
		t.Error("roles of openclaw and hermes without a framework role: the boot went on")
	}
}
