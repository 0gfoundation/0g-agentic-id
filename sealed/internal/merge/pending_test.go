package merge

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"seal-verify/internal/privsep"
)

// checkReadOnly walks a pending area: directories 0755, files 0644, and
// root-owned when the test runs as root.
func checkReadOnly(t *testing.T, root string) {
	t.Helper()
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		want := os.FileMode(0o644)
		if fi.IsDir() {
			want = 0o755
		} else if !fi.Mode().IsRegular() {
			t.Errorf("%s is %s", p, fi.Mode().Type())
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode %o, want %o", p, fi.Mode().Perm(), want)
		}
		if os.Geteuid() == 0 {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				t.Errorf("%s owned by uid %d, want root", p, st.Uid)
			}
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
}

// The pending area is root's and read-only to the agent: with the uid split
// (root, and an agent account) the agent reads a copy and can neither
// change it nor add to the directory.
func TestPendingAreaIsReadOnlyToTheAgent(t *testing.T) {
	// Not t.TempDir(): it is 0700, which the agent could not traverse.
	base, err := os.MkdirTemp("", "seal-merge-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	prev := PendingRoot
	PendingRoot = filepath.Join(base, "seal-merge")
	t.Cleanup(func() { PendingRoot = prev })

	l := newLayout("0123456789abcdef", t.TempDir())
	file := l.side(sideTheirs, "memory/", "m.md")
	if err := writeUnit(file, "m.md", []byte("upstream memory")); err != nil {
		t.Fatal(err)
	}
	dir := l.side(sideOurs, "skills/", "s/")
	if err := writeUnit(dir, "s/", skillDir(t, map[string]string{"SKILL.md": "# s\n"})); err != nil {
		t.Fatal(err)
	}
	if err := sealTree(l.pending); err != nil {
		t.Fatal(err)
	}
	checkReadOnly(t, l.pending)
	if b, err := os.ReadFile(filepath.Join(dir, "SKILL.md")); err != nil || string(b) != "# s\n" {
		t.Fatalf("unpacked skill: %q, %v", b, err)
	}

	if os.Geteuid() != 0 || !privsep.Active() {
		t.Skip("needs root and the agent account (SEALED_PRIVSEP_TESTS run with the account) for the agent's side")
	}
	for _, d := range []string{PendingRoot, l.pending} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd, err := privsep.AgentCommand(context.Background(), "sh", "-c",
		`cat "$0" >/dev/null || exit 1
if touch "$1/new" 2>/dev/null; then exit 2; fi
if (echo x >> "$0") 2>/dev/null; then exit 3; fi
if rm -f "$0" 2>/dev/null && [ ! -e "$0" ]; then exit 4; fi
exit 0`, file, dir)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("as the agent: %v (%s); exit 1 = cannot read, 2-4 = could write", err, out)
	}
}

// readUnit reads back what the agent left: a skill directory packed as
// the manifest packs it, a file's bytes, an empty persona as absent, and a
// link refused.
func TestReadUnit(t *testing.T) {
	root := t.TempDir()
	tgz := skillDir(t, map[string]string{"SKILL.md": "# s\n"})
	dir := filepath.Join(root, "skills", "s")
	if err := writeUnit(dir, "s/", tgz); err != nil {
		t.Fatal(err)
	}
	got, ok, err := readUnit(dir, "skills/", "s/")
	if err != nil || !ok || string(got) != string(tgz) {
		t.Fatalf("dir unit: %v %v (same archive: %v)", ok, err, string(got) == string(tgz))
	}
	persona := filepath.Join(root, leafRole)
	if err := os.WriteFile(persona, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readUnit(persona, leafRole, ""); ok || err != nil {
		t.Fatalf("empty persona: %v, %v", ok, err)
	}
	if _, ok, err := readUnit(filepath.Join(root, "gone.md"), "memory/", "gone.md"); ok || err != nil {
		t.Fatalf("absent: %v, %v", ok, err)
	}
	link := filepath.Join(root, "link.md")
	if err := os.Symlink("/etc/hostname", link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readUnit(link, "memory/", "link.md"); err == nil {
		t.Fatal("a link was read")
	}
	if _, _, err := readUnit(persona, "skills/", "x/"); err == nil {
		t.Fatal("a file read as a skill directory")
	}
}

func TestIsMergeWorkspace(t *testing.T) {
	for ws, want := range map[string]bool{
		"/home/agent/tasks/merge-abc":       true,
		"/home/agent/tasks/other":           false,
		"/home/agent/merge-abc":             false,
		"/home/agent/tasks/merge-abc/../..": false,
		"/etc/tasks/merge-abc":              false,
	} {
		if got := isMergeWorkspace(ws, "/home/agent"); got != want {
			t.Errorf("%s: %v", ws, got)
		}
	}
	if isMergeWorkspace("/x/tasks/merge-a", "") {
		t.Error("no home")
	}
}
