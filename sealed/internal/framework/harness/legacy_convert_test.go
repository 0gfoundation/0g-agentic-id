package harness

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"seal-verify/internal/framework/harness/legacy"
	"seal-verify/internal/manifest"
)

// LEGACY(framework-migration): the conversion written through this adapter,
// as bootstrap runs it: the shared roles restored (Phase A/B), then the
// retired framework's roles converted (Phase C). What EvolutionFor returns
// afterwards is what the agent's first commit writes on chain.

// The converter writes through this adapter (sealed legacy_migration.go).
var _ legacy.Target = (*Adapter)(nil)

type convRole struct {
	name  string
	leaf  string
	files map[string]string            // file entries
	dirs  map[string]map[string]string // dir entries: name → files
}

func (r convRole) build(t *testing.T) (legacy.Role, map[string][]byte) {
	t.Helper()
	if r.files == nil && r.dirs == nil {
		return legacy.Role{Name: r.name, Plaintext: []byte(r.leaf)}, nil
	}
	m := manifest.New()
	blobs := map[string][]byte{}
	add := func(path string, kind manifest.EntryKind, body []byte) {
		m.Entries = append(m.Entries, manifest.Entry{Path: path, Kind: kind, ContentHash: manifest.HashHex(body), Size: len(body),
			StoragePtr: manifest.StoragePtr{RootHash: "0x" + strings.Repeat("cd", 32)}})
		blobs[path] = body
	}
	for name, body := range r.files {
		add(name, manifest.EntryFile, []byte(body))
	}
	for name, files := range r.dirs {
		dir := t.TempDir()
		for f, body := range files {
			p := filepath.Join(dir, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		tgz, err := manifest.PackDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		add(name+"/", manifest.EntryDir, tgz)
	}
	pt, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return legacy.Role{Name: r.name, Plaintext: pt, Entry: func(_ context.Context, e manifest.Entry) ([]byte, error) {
		b, ok := blobs[e.Path]
		if !ok {
			return nil, fmt.Errorf("no blob %s", e.Path)
		}
		return b, nil
	}}, blobs
}

// bootRetired restores the roles this adapter declares the way bootstrap does
// and converts the rest; it returns each tracked role's entry paths after.
func bootRetired(t *testing.T, from string, chain []convRole) (*Adapter, map[string][]string) {
	t.Helper()
	ctx := context.Background()
	a := New()
	dshHome = t.TempDir()
	declared := map[string]bool{}
	for _, r := range a.Roles() {
		declared[r.Name] = true
	}
	var roles []legacy.Role
	onChain := map[string]bool{}
	for _, cr := range chain {
		r, blobs := cr.build(t)
		roles = append(roles, r)
		if !declared[r.Name] {
			continue
		}
		onChain[r.Name] = true
		if err := a.Restore(ctx, r.Name, r.Plaintext); err != nil {
			t.Fatalf("Restore(%s): %v", r.Name, err)
		}
		for path, body := range blobs {
			if err := a.RestoreEntry(ctx, r.Name, path, body); err != nil {
				t.Fatalf("RestoreEntry(%s, %s): %v", r.Name, path, err)
			}
		}
	}
	for name := range declared {
		if !onChain[name] {
			if err := a.Restore(ctx, name, nil); err != nil {
				t.Fatalf("Restore(%s, nil): %v", name, err)
			}
		}
	}
	if _, err := legacy.Convert(ctx, from, roles, a); err != nil {
		t.Fatalf("Convert: %v", err)
	}
	out := map[string][]string{}
	for _, role := range []string{"skills/", "memory/", "memory-public/"} {
		evo, err := a.EvolutionFor(ctx, role)
		if err != nil {
			t.Fatalf("EvolutionFor(%s): %v", role, err)
		}
		m, err := manifest.Unmarshal(evo)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range m.Entries {
			if e.IsHeld() {
				t.Fatalf("%s%s is held: the first commit would leave it out", role, e.Path)
			}
			out[role] = append(out[role], e.Path)
			// Every committed entry loads back.
			if _, err := a.LoadEntry(ctx, role, e.Path); err != nil {
				t.Fatalf("LoadEntry(%s, %s): %v", role, e.Path, err)
			}
		}
		sort.Strings(out[role])
	}
	return a, out
}

func TestConvertOpenclawThroughTheAdapter(t *testing.T) {
	a, got := bootRetired(t, "openclaw", []convRole{
		{name: "framework", leaf: `{"name":"openclaw","package_version":"2026.6.2","schema_version":1}`},
		{name: "workspace/", files: map[string]string{"SOUL.md": "I am Ada.\n", "MEMORY.md": "tea\n", "AGENTS.md": "rules\n"}},
		{name: "workspace/skills/", dirs: map[string]map[string]string{"weather": {"SKILL.md": "---\nname: weather\n---\n"}}},
		{name: "workspace/canvas/", files: map[string]string{"index.html": "<p>"}},
	})
	if want := "legacy-openclaw/,weather/"; strings.Join(got["skills/"], ",") != want {
		t.Fatalf("skills/ = %v, want %s", got["skills/"], want)
	}
	if want := "MEMORY.md,legacy-openclaw-memory.md,legacy-openclaw.md"; strings.Join(got["memory/"], ",") != want {
		t.Fatalf("memory/ = %v, want %s", got["memory/"], want)
	}
	if len(got["memory-public/"]) != 0 {
		t.Fatalf("memory-public/ = %v: a converted memory is private", got["memory-public/"])
	}
	persona, err := a.EvolutionFor(context.Background(), "APPEND_SYSTEM.md")
	if err != nil || string(persona) != "I am Ada.\n" {
		t.Fatalf("persona = %q, %v", persona, err)
	}
	b, err := os.ReadFile(filepath.Join(skillsDir(), "legacy-openclaw", "workspace", "canvas", "index.html"))
	if err != nil || string(b) != "<p>" {
		t.Fatalf("canvas kept = %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(skillsDir(), "legacy-openclaw", "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	// The first commit writes the framework role naming 0g-harness.
	if err := a.Restore(context.Background(), "framework", []byte(`{"name":"openclaw","schema_version":1}`)); err != nil {
		t.Fatal(err)
	}
	if fw, err := a.EvolutionFor(context.Background(), "framework"); err != nil || string(fw) != string(a.Defaults("framework")) {
		t.Fatalf("framework role = %s, %v; want the 0g-harness binding", fw, err)
	}
}

// hermes shares skills/ with this adapter: it restores as it is, and a skill
// this adapter does not carry (a dotted name) is kept in the legacy skill.
func TestConvertHermesThroughTheAdapter(t *testing.T) {
	_, got := bootRetired(t, "hermes", []convRole{
		{name: "framework", leaf: `{"name":"hermes","schema_version":1}`},
		{name: "SOUL.md", leaf: "You are kind.\n"},
		{name: "memories/", files: map[string]string{"MEMORY.md": "a\n§\nb\n", "USER.md": "Bob\n"}},
		{name: "skills/", dirs: map[string]map[string]string{
			"notes":    {"SKILL.md": "s"},
			".hub":     {"lock.json": "{}"},
			"creative": {"DESCRIPTION.md": "Creative work.", "ascii-art/SKILL.md": "---\nname: ascii-art\n---\n", "ascii-art/scripts/run.py": "print(1)"},
		}},
	})
	// The category folder's skill is a skill of its own; the folder is gone.
	if want := "ascii-art/,legacy-hermes/,notes/"; strings.Join(got["skills/"], ",") != want {
		t.Fatalf("skills/ = %v, want %s", got["skills/"], want)
	}
	if b, err := os.ReadFile(filepath.Join(skillsDir(), "ascii-art", "scripts", "run.py")); err != nil || string(b) != "print(1)" {
		t.Fatalf("ascii-art script = %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(skillsDir(), "creative")); !os.IsNotExist(err) {
		t.Fatalf("the category folder is still there: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(skillsDir(), "legacy-hermes", "skills", "creative", "DESCRIPTION.md")); err != nil || string(b) != "Creative work." {
		t.Fatalf("kept DESCRIPTION.md = %q, %v", b, err)
	}
	if want := "MEMORY.md,legacy-hermes-memory.md,legacy-hermes-user.md,legacy-hermes.md"; strings.Join(got["memory/"], ",") != want {
		t.Fatalf("memory/ = %v, want %s", got["memory/"], want)
	}
	b, err := os.ReadFile(filepath.Join(skillsDir(), "legacy-hermes", "skills", ".hub", "lock.json"))
	if err != nil || string(b) != "{}" {
		t.Fatalf("kept .hub = %q, %v", b, err)
	}
}

func TestConvertPrimeThroughTheAdapter(t *testing.T) {
	a, got := bootRetired(t, "prime-agent", []convRole{
		{name: "framework", leaf: `{"name":"prime-agent","schema_version":1}`},
		{name: "APPEND_SYSTEM.md", leaf: "Be precise.\n"},
		{name: "harness_state.json", leaf: `{"schema":"1","entries":{}}`},
		{name: "skills/", dirs: map[string]map[string]string{"calc": {"pyproject.toml": "[project]"}}},
	})
	if want := "calc/"; strings.Join(got["skills/"], ",") != want {
		t.Fatalf("skills/ = %v, want %s", got["skills/"], want)
	}
	if want := "MEMORY.md,legacy-prime-agent-harness_state.md,legacy-prime-agent.md"; strings.Join(got["memory/"], ",") != want {
		t.Fatalf("memory/ = %v, want %s", got["memory/"], want)
	}
	persona, err := a.EvolutionFor(context.Background(), "APPEND_SYSTEM.md")
	if err != nil || string(persona) != "Be precise.\n" {
		t.Fatalf("persona = %q, %v", persona, err)
	}
}
