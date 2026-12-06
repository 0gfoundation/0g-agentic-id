package main

import (
	"context"
	"errors"
	"testing"

	"seal-verify/internal/framework"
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
		got, err := convertRetiredFramework(ctx, harness.New(), entries, "0xseal", "0xowner")
		if err != nil || got != nil {
			t.Errorf("%d entries: converted %v, %v; want nothing", len(entries), got, err)
		}
	}
	for _, plaintext := range []string{`{"name":"claude-code","schema_version":1}`, `not-json`} {
		if _, err := convertRetiredFramework(ctx, harness.New(), []decryptedEntry{bound(plaintext), persona}, "0xseal", "0xowner"); err == nil {
			t.Errorf("binding %s: the boot went on", plaintext)
		}
	}
	// Without a framework role, roles of two retired frameworks stop the boot.
	mixed := []decryptedEntry{{Role: "workspace/"}, {Role: "SOUL.md"}, persona}
	if _, err := convertRetiredFramework(ctx, harness.New(), mixed, "0xseal", "0xowner"); err == nil {
		t.Error("roles of openclaw and hermes without a framework role: the boot went on")
	}
}

// A restart of the container before the conversion's first commit lands
// keeps the disk (the conversion plus the agent's edits after it) instead of
// converting again; another owner, or other chain entries, convert again.
func TestConvertOnce_KeepsTheDiskOfAnEarlierBoot(t *testing.T) {
	prev := framework.StateDir
	framework.StateDir = t.TempDir()
	t.Cleanup(func() { framework.StateDir = prev })
	runs := 0
	convert := func() (map[string]bool, error) {
		runs++
		return map[string]bool{"workspace/": true, "workspace/skills/": true}, nil
	}
	entries := []decryptedEntry{{Role: "framework", DataHash: [32]byte{1}}, {Role: "workspace/", DataHash: [32]byte{2}}}
	chain := chainDigest(entries)
	for boot := 1; boot <= 2; boot++ {
		got, err := convertOnce("0xSeal", "0xOwner", "openclaw", chain, convert)
		if err != nil || !got["workspace/"] || !got["workspace/skills/"] || len(got) != 2 {
			t.Fatalf("boot %d: %v, %v", boot, got, err)
		}
	}
	if runs != 1 {
		t.Fatalf("converted %d times, want once", runs)
	}
	// The same record is read whatever the address case.
	if _, err := convertOnce("0xseal", "0xowner", "openclaw", chain, convert); err != nil || runs != 1 {
		t.Fatalf("case: runs %d, %v", runs, err)
	}
	moved := chainDigest([]decryptedEntry{{Role: "framework", DataHash: [32]byte{1}}, {Role: "workspace/", DataHash: [32]byte{3}}})
	for _, c := range []struct{ seal, owner, from, chain string }{
		{"0xseal", "0xother", "openclaw", chain},
		{"0xother", "0xowner", "openclaw", chain},
		{"0xseal", "0xowner", "openclaw", moved},
		{"0xseal", "", "openclaw", chain},
	} {
		before := runs
		if _, err := convertOnce(c.seal, c.owner, c.from, c.chain, convert); err != nil || runs != before+1 {
			t.Fatalf("%+v: kept the disk (runs %d)", c, runs)
		}
	}
	// A failed conversion writes no record.
	framework.StateDir = t.TempDir()
	fail := func() (map[string]bool, error) { return nil, errors.New("blob missing") }
	if _, err := convertOnce("0xseal", "0xowner", "openclaw", chain, fail); err == nil {
		t.Fatal("a failed conversion went on")
	}
	if _, err := framework.ReadState(conversionStateFile); err == nil {
		t.Fatal("a failed conversion left a record")
	}
}
