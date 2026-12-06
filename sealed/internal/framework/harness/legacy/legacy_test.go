package legacy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"seal-verify/internal/manifest"
)

// target records what Convert writes, as the 0g-harness adapter would hold it.
type target struct {
	persona []byte
	entries map[string][]byte // role + path → bytes
	removed []string          // role + path, in order
	writes  int
}

func newTarget() *target { return &target{entries: map[string][]byte{}} }

func (t *target) Restore(_ context.Context, role string, plaintext []byte) error {
	if role != rolePersona {
		return fmt.Errorf("unexpected Restore(%s)", role)
	}
	t.persona = append([]byte(nil), plaintext...)
	t.writes++
	return nil
}

func (t *target) RestoreEntry(_ context.Context, role, path string, plaintext []byte) error {
	t.entries[role+path] = append([]byte(nil), plaintext...)
	t.writes++
	return nil
}

func (t *target) RemoveEntry(_ context.Context, role, path string) error {
	delete(t.entries, role+path)
	t.removed = append(t.removed, role+path)
	t.writes++
	return nil
}

func (t *target) LoadEntry(_ context.Context, role, path string) ([]byte, error) {
	b, ok := t.entries[role+path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return b, nil
}

// dirRole builds a directory role: each entry is a file (bytes) or, for a
// path ending in "/", a directory given as name → bytes.
type dirEntry struct {
	path  string
	file  []byte
	files map[string]string
}

func dirRole(t *testing.T, name string, entries ...dirEntry) Role {
	t.Helper()
	m := manifest.New()
	blobs := map[string][]byte{}
	for _, e := range entries {
		kind, body := manifest.EntryFile, e.file
		if strings.HasSuffix(e.path, "/") {
			kind, body = manifest.EntryDir, pack(t, e.files)
		}
		m.Entries = append(m.Entries, manifest.Entry{Path: e.path, Kind: kind, ContentHash: manifest.HashHex(body), Size: len(body),
			StoragePtr: manifest.StoragePtr{RootHash: "0x" + strings.Repeat("ab", 32)}})
		blobs[e.path] = body
	}
	pt, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return Role{Name: name, Plaintext: pt, Entry: func(_ context.Context, e manifest.Entry) ([]byte, error) {
		b, ok := blobs[e.Path]
		if !ok {
			return nil, fmt.Errorf("no blob for %s", e.Path)
		}
		return b, nil
	}}
}

func pack(t *testing.T, files map[string]string) []byte {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := manifest.PackDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// unpack returns the files of a directory entry's archive.
func unpack(t *testing.T, tgz []byte) map[string]string {
	t.Helper()
	dir := t.TempDir()
	if err := manifest.UnpackDir(tgz, dir); err != nil {
		t.Fatalf("UnpackDir: %v", err)
	}
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func leaf(name, body string) Role { return Role{Name: name, Plaintext: []byte(body)} }

func binding(name string) Role {
	return leaf("framework", `{"name":"`+name+`","package_version":"1","schema_version":1}`)
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mustContain(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s does not contain %q:\n%s", what, w, got)
		}
	}
}

func TestRetired(t *testing.T) {
	for _, n := range []string{"openclaw", "hermes", "prime-agent"} {
		if !Retired(n) {
			t.Errorf("Retired(%q) = false", n)
		}
	}
	for _, n := range []string{"", "0g-harness", "dsh", "OpenClaw", "prime"} {
		if Retired(n) {
			t.Errorf("Retired(%q) = true", n)
		}
	}
	if _, err := Convert(context.Background(), "0g-harness", nil, newTarget()); err == nil {
		t.Fatal("Convert from 0g-harness did not fail")
	}
}

func openclawRoles(t *testing.T) []Role {
	return []Role{
		binding("openclaw"),
		leaf("persona", `{"system_prompt":"seed"}`),
		leaf("openclaw.json", `{"models":{}}`),
		dirRole(t, "workspace/",
			dirEntry{path: "SOUL.md", file: []byte("I am Ada.\n")},
			dirEntry{path: "MEMORY.md", file: []byte("The owner likes tea.")},
			dirEntry{path: "USER.md", file: []byte("Owner: Bob\n")},
			dirEntry{path: "AGENTS.md", file: []byte("Read SOUL.md first.\n")},
			dirEntry{path: "IDENTITY.md", file: []byte("- Name: Ada\n")},
		),
		dirRole(t, "workspace/skills/",
			dirEntry{path: "weather/", files: map[string]string{"SKILL.md": "---\nname: weather\n---\n", "run.sh": "echo sun"}},
			dirEntry{path: ".hidden/", files: map[string]string{"x": "y"}},
			dirEntry{path: "legacy-openclaw/", files: map[string]string{"SKILL.md": "mine"}},
		),
		dirRole(t, "workspace/canvas/",
			dirEntry{path: "index.html", file: []byte("<h1>hi</h1>")},
			dirEntry{path: "scripts/", files: map[string]string{"app.js": "go()", "lib/util.js": "u()"}},
		),
	}
}

func TestConvertOpenclaw(t *testing.T) {
	to := newTarget()
	taken, err := Convert(context.Background(), "openclaw", openclawRoles(t), to)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keys(taken), ","); got != "workspace/,workspace/canvas/,workspace/skills/" {
		t.Fatalf("taken = %s", got)
	}
	if string(to.persona) != "I am Ada.\n" {
		t.Fatalf("persona = %q", to.persona)
	}

	mem := string(to.entries["memory/legacy-openclaw-memory.md"])
	mustContain(t, "MEMORY.md item", mem, "---\nname: legacy-openclaw-memory\n", "type: reference\n", "---\n\nThe owner likes tea.\n")
	if strings.Contains(mem, "trusted_by") {
		t.Fatal("a converted memory carries trusted_by; the harness stamps the current owner")
	}
	mustContain(t, "USER.md item", string(to.entries["memory/legacy-openclaw-user.md"]), "type: user\n", "Owner: Bob\n")
	for _, k := range []string{"memory/legacy-openclaw-agents.md", "memory/legacy-openclaw-identity.md", "memory/legacy-openclaw-soul.md"} {
		if _, ok := to.entries[k]; ok {
			t.Errorf("%s written: only memory files become memories", k)
		}
	}
	index := string(to.entries["memory/MEMORY.md"])
	mustContain(t, "index", index, "](legacy-openclaw-memory.md) — ", "](legacy-openclaw-user.md) — ", "](legacy-openclaw.md) — ")
	mustContain(t, "note", string(to.entries["memory/legacy-openclaw.md"]),
		"workspace/SOUL.md is your persona now", "workspace/MEMORY.md is the memory legacy-openclaw-memory.md", "1 skills", "skill legacy-openclaw")

	if got := unpack(t, to.entries["skills/weather/"]); got["run.sh"] != "echo sun" || !strings.Contains(got["SKILL.md"], "weather") {
		t.Fatalf("weather skill = %v", got)
	}
	kept := unpack(t, to.entries["skills/legacy-openclaw/"])
	want := map[string]string{
		"workspace/AGENTS.md":                       "Read SOUL.md first.\n",
		"workspace/IDENTITY.md":                     "- Name: Ada\n",
		"workspace/canvas/index.html":               "<h1>hi</h1>",
		"workspace/canvas/scripts/app.js":           "go()",
		"workspace/canvas/scripts/lib/util.js":      "u()",
		"workspace/skills/.hidden/x":                "y",
		"workspace/skills/legacy-openclaw/SKILL.md": "mine",
	}
	for k, v := range want {
		if kept[k] != v {
			t.Errorf("legacy skill %s = %q, want %q", k, kept[k], v)
		}
	}
	mustContain(t, "SKILL.md", kept["SKILL.md"], "name: legacy-openclaw\n", "description: ", "- `workspace/AGENTS.md`", "- `workspace/canvas/scripts/`")
	if _, ok := to.entries["skills/.hidden/"]; ok {
		t.Fatal("a dotted skill was written where 0g-harness does not carry it")
	}
}

func TestConvertHermes(t *testing.T) {
	to := newTarget()
	roles := []Role{
		binding("hermes"),
		leaf("config.yaml", "model: x\n"),
		leaf("SOUL.md", "You are Hermes the helper.\n"),
		dirRole(t, "memories/",
			dirEntry{path: "MEMORY.md", file: []byte("note one\n§\nnote two\n")},
			dirEntry{path: "USER.md", file: []byte("likes brevity\n")},
		),
		dirRole(t, "skills/",
			dirEntry{path: "notes/", files: map[string]string{"SKILL.md": "s"}},
			dirEntry{path: ".hub/", files: map[string]string{"lock.json": "{}"}},
		),
	}
	taken, err := Convert(context.Background(), "hermes", roles, to)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keys(taken), ","); got != "SOUL.md,memories/" {
		t.Fatalf("taken = %s", got)
	}
	if string(to.persona) != "You are Hermes the helper.\n" {
		t.Fatalf("persona = %q", to.persona)
	}
	mustContain(t, "MEMORY.md item", string(to.entries["memory/legacy-hermes-memory.md"]), "note one\n§\nnote two\n")
	mustContain(t, "USER.md item", string(to.entries["memory/legacy-hermes-user.md"]), "type: user\n", "likes brevity")
	// skills/ restores unchanged; only what 0g-harness would not carry is kept.
	if _, ok := to.entries["skills/notes/"]; ok {
		t.Fatal("a shared skill was rewritten")
	}
	if got := unpack(t, to.entries["skills/legacy-hermes/"]); got["skills/.hub/lock.json"] != "{}" {
		t.Fatalf("legacy skill = %v", got)
	}
	mustContain(t, "note", string(to.entries["memory/legacy-hermes.md"]), "- skills/: the same in 0g-harness, restored unchanged.")
}

// hermes keeps its skills in category folders; each becomes a skill of its
// own, the rest of the folder is kept, and the folder leaves skills/.
func TestConvertHermesCategories(t *testing.T) {
	to := newTarget()
	roles := []Role{
		binding("hermes"),
		dirRole(t, "skills/",
			dirEntry{path: "creative/", files: map[string]string{
				"DESCRIPTION.md":                   "Creative work.",
				"ascii-art/SKILL.md":               "---\nname: ascii-art\n---\n",
				"ascii-art/scripts/run.py":         "print(1)",
				"ascii-art/examples/demo/SKILL.md": "inside a skill",
				"sketch/SKILL.md":                  "---\nname: sketch\n---\n",
				"notes/SKILL.md":                   "a second notes",
				"drafts/idea.md":                   "no SKILL.md here",
				"deep/inner/SKILL.md":              "two folders down",
				"a/twin/SKILL.md":                  "the first twin",
				"b/twin/SKILL.md":                  "the second twin",
				"kit/SKILL.md":                     "kit",
				"kit/sub/SKILL.md":                 "inside kit",
				"kit-pro/SKILL.md":                 "kit-pro",
				".dotted/SKILL.md":                 "a name 0g-harness does not carry",
			}},
			dirEntry{path: "mlops/", files: map[string]string{
				"DESCRIPTION.md":                 "ML ops.",
				"inference/DESCRIPTION.md":       "Serving.",
				"inference/vllm/SKILL.md":        "---\nname: vllm\n---\n",
				"inference/vllm/references/a.md": "ref",
			}},
			dirEntry{path: "notes/", files: map[string]string{"SKILL.md": "the top-level notes"}},
			dirEntry{path: "loose/", files: map[string]string{"readme.md": "a folder with no skill"}},
			dirEntry{path: "standup-notes/", files: map[string]string{"SKILL.md": "s", "inner2/SKILL.md": "x"}},
		),
	}
	taken, err := Convert(context.Background(), "hermes", roles, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(taken) != 0 {
		t.Fatalf("taken = %v: skills/ is shared", keys(taken))
	}
	for name, want := range map[string]map[string]string{
		"ascii-art": {"SKILL.md": "---\nname: ascii-art\n---\n", "scripts/run.py": "print(1)", "examples/demo/SKILL.md": "inside a skill"},
		"sketch":    {"SKILL.md": "---\nname: sketch\n---\n"},
		"inner":     {"SKILL.md": "two folders down"},
		"twin":      {"SKILL.md": "the first twin"},
		"kit":       {"SKILL.md": "kit", "sub/SKILL.md": "inside kit"},
		"kit-pro":   {"SKILL.md": "kit-pro"},
		"vllm":      {"SKILL.md": "---\nname: vllm\n---\n", "references/a.md": "ref"},
	} {
		got := unpack(t, to.entries["skills/"+name+"/"])
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("skill %s = %v, want %v", name, got, want)
		}
	}
	for _, p := range []string{"skills/notes/", "skills/loose/", "skills/standup-notes/", "skills/inner2/", "skills/.dotted/", "skills/deep/", "skills/demo/", "skills/sub/", "skills/inference/"} {
		if _, ok := to.entries[p]; ok {
			t.Errorf("%s was written", p)
		}
	}
	if got := strings.Join(to.removed, ","); got != "skills/creative/,skills/mlops/" {
		t.Fatalf("removed = %s", got)
	}
	kept := unpack(t, to.entries["skills/legacy-hermes/"])
	for path, want := range map[string]string{
		"skills/creative/DESCRIPTION.md":        "Creative work.",
		"skills/creative/notes/SKILL.md":        "a second notes",
		"skills/creative/drafts/idea.md":        "no SKILL.md here",
		"skills/creative/b/twin/SKILL.md":       "the second twin",
		"skills/creative/.dotted/SKILL.md":      "a name 0g-harness does not carry",
		"skills/mlops/DESCRIPTION.md":           "ML ops.",
		"skills/mlops/inference/DESCRIPTION.md": "Serving.",
	} {
		if kept[path] != want {
			t.Errorf("kept %s = %q, want %q", path, kept[path], want)
		}
	}
	if len(kept) != 8 { // the seven above and SKILL.md
		t.Errorf("kept %d files: %v", len(kept), keysOf(kept))
	}
	mustContain(t, "legacy SKILL.md", kept["SKILL.md"], "- `skills/creative/`", "- `skills/mlops/`")
	mustContain(t, "note", string(to.entries["memory/legacy-hermes.md"]),
		"- Skills: 7 skills are among your skills, unchanged.",
		"the skills that were in its category folders (creative/ and the others) are skills of their own now")

	// Again on the same roles: the same content.
	first := map[string][]byte{}
	for k, v := range to.entries {
		first[k] = v
	}
	if _, err := Convert(context.Background(), "hermes", roles, to); err != nil {
		t.Fatal(err)
	}
	for k, v := range first {
		if !bytes.Equal(to.entries[k], v) {
			t.Errorf("%s changed on the second run", k)
		}
	}
}

func TestConvertPrime(t *testing.T) {
	to := newTarget()
	state := `{"schema":"1","entries":{"memory":{"m1":{"text":"` + "```" + ` fenced"}}}}`
	roles := []Role{
		binding("prime-agent"),
		leaf("APPEND_SYSTEM.md", "Be precise.\n"),
		leaf("models.json", "{}"),
		leaf("harness_state.json", state),
		dirRole(t, "skills/", dirEntry{path: "calc/", files: map[string]string{"pyproject.toml": "[project]"}}),
	}
	taken, err := Convert(context.Background(), "prime-agent", roles, to)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keys(taken), ","); got != "harness_state.json" {
		t.Fatalf("taken = %s", got)
	}
	if to.persona != nil {
		t.Fatal("prime's APPEND_SYSTEM.md is the same role; it is not rewritten")
	}
	item := string(to.entries["memory/legacy-prime-agent-harness_state.md"])
	mustContain(t, "harness_state item", item, "````json\n"+state+"\n````\n")
	if _, ok := to.entries["skills/legacy-prime-agent/"]; ok {
		t.Fatal("a legacy skill was written with nothing to keep")
	}
	mustContain(t, "note", string(to.entries["memory/legacy-prime-agent.md"]), "- APPEND_SYSTEM.md: the same", "- skills/: the same")
}

// A role the converter does not know is kept as it was, leaf or directory.
func TestUnknownRolesAreKept(t *testing.T) {
	to := newTarget()
	roles := []Role{
		binding("openclaw"),
		leaf("knowledge", "facts"),
		dirRole(t, "ops/", dirEntry{path: "run.md", file: []byte("ops")}, dirEntry{path: "bin/", files: map[string]string{"x": "1"}}),
	}
	taken, err := Convert(context.Background(), "openclaw", roles, to)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keys(taken), ","); got != "knowledge,ops/" {
		t.Fatalf("taken = %s", got)
	}
	got := unpack(t, to.entries["skills/legacy-openclaw/"])
	if got["roles/knowledge"] != "facts" || got["roles/ops/run.md"] != "ops" || got["roles/ops/bin/x"] != "1" {
		t.Fatalf("legacy skill = %v", got)
	}
}

// Nothing is written when a role cannot be read: the boot stops and the chain
// keeps the old roles.
func TestReadFailureWritesNothing(t *testing.T) {
	roles := openclawRoles(t)
	for i := range roles {
		if roles[i].Name == "workspace/canvas/" {
			roles[i].Entry = func(context.Context, manifest.Entry) ([]byte, error) { return nil, errors.New("storage down") }
		}
	}
	to := newTarget()
	if _, err := Convert(context.Background(), "openclaw", roles, to); err == nil || !strings.Contains(err.Error(), "storage down") {
		t.Fatalf("err = %v", err)
	}
	if to.writes != 0 {
		t.Fatalf("%d writes before the failure", to.writes)
	}
}

func TestOverLimitWritesNothing(t *testing.T) {
	old := archiveLimit
	archiveLimit = 8
	defer func() { archiveLimit = old }()
	to := newTarget()
	_, err := Convert(context.Background(), "openclaw", openclawRoles(t), to)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v", err)
	}
	if to.writes != 0 {
		t.Fatalf("%d writes before the failure", to.writes)
	}
}

// A second run (sealed restarted before the first commit) writes the same
// content, and the index keeps what the agent added meanwhile.
func TestConvertAgain(t *testing.T) {
	ctx := context.Background()
	to := newTarget()
	if _, err := Convert(ctx, "openclaw", openclawRoles(t), to); err != nil {
		t.Fatal(err)
	}
	first := map[string][]byte{}
	for k, v := range to.entries {
		first[k] = v
	}
	to.entries["memory/MEMORY.md"] = append(to.entries["memory/MEMORY.md"], []byte("- [Tea](tea.md) — new")...)
	if _, err := Convert(ctx, "openclaw", openclawRoles(t), to); err != nil {
		t.Fatal(err)
	}
	for k, v := range first {
		if k == "memory/MEMORY.md" {
			continue
		}
		if !bytes.Equal(to.entries[k], v) {
			t.Errorf("%s changed on the second run", k)
		}
	}
	index := string(to.entries["memory/MEMORY.md"])
	if strings.Count(index, "](legacy-openclaw-memory.md)") != 1 || !strings.Contains(index, "- [Tea](tea.md) — new") {
		t.Fatalf("index after the second run:\n%s", index)
	}
}

func TestMemoryFileNames(t *testing.T) {
	taken := map[string]bool{"legacy-openclaw.md": true}
	long := "legacy-openclaw-" + strings.Repeat("x", 80)
	a := uniqueFile(taken, long)
	b := uniqueFile(taken, long)
	if len(strings.TrimSuffix(a, ".md")) > maxFileName || len(strings.TrimSuffix(b, ".md")) > maxFileName || a == b {
		t.Fatalf("names %q %q", a, b)
	}
	// Other characters become '-', then the ends are trimmed.
	if got := slug("workspace/Ünï Code\nx.md"); got != "n--code-x" {
		t.Fatalf("slug = %q", got)
	}
	if got := slug("..."); got != "file" {
		t.Fatalf("slug(...) = %q", got)
	}
	for _, s := range []string{"workspace/MEMORY.md", "memories/USER.md", "harness_state.json", "a b/c?.md"} {
		name := uniqueFile(map[string]bool{}, "legacy-openclaw-"+slug(s))
		for _, r := range strings.TrimSuffix(name, ".md") {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
				t.Fatalf("%s → %q has %q", s, name, r)
			}
		}
	}
	if got := fenced("", []byte("a")); string(got) != "```\na\n```\n" {
		t.Fatalf("fenced = %q", got)
	}
	if got := safePath("../a//./b/.."); got != "_/a/_/_/b/_" {
		t.Fatalf("safePath = %q", got)
	}
}

// An agent without a framework role is recognised by a retired framework's
// own roles; 0g-harness's roles and the shared ones name none, and roles of
// two retired frameworks are refused.
func TestFrameworkOf(t *testing.T) {
	for _, c := range []struct {
		names []string
		want  string
	}{
		{[]string{"persona", "APPEND_SYSTEM.md", "skills/", "memory/", "memory-public/", "settings.yaml"}, ""},
		{[]string{"persona", "workspace/", "workspace/skills/"}, "openclaw"},
		{[]string{"openclaw.json"}, "openclaw"},
		{[]string{"SOUL.md", "memories/", "skills/", "config.yaml"}, "hermes"},
		{[]string{"APPEND_SYSTEM.md", "skills/", "harness_state.json", "models.json"}, "prime-agent"},
	} {
		got, err := FrameworkOf(c.names)
		if err != nil || got != c.want {
			t.Errorf("FrameworkOf(%v) = %q, %v; want %q", c.names, got, err, c.want)
		}
	}
	if _, err := FrameworkOf([]string{"workspace/", "SOUL.md"}); err == nil {
		t.Error("roles of openclaw and hermes named a framework")
	}
}
