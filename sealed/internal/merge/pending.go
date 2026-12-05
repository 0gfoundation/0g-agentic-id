package merge

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"seal-verify/internal/manifest"
	"seal-verify/internal/privsep"
)

// PendingRoot holds each merge's pending area, PendingRoot/<merge_id>/
// {base,theirs,ours}/<unit>: the three versions of every unit in the plan,
// root-owned (directories 0755, files 0644), so the agent reads them and
// cannot change them. It lies outside the agent's trees and outside
// sealed's root-only state directory. A var so tests can redirect it.
var PendingRoot = "/opt/seal-merge"

// The three sides of the pending area.
const (
	sideBase   = "base"
	sideTheirs = "theirs"
	sideOurs   = "ours"
)

// layout is where one merge's files are.
type layout struct {
	// pending is PendingRoot/<merge_id>.
	pending string
	// workspace is the merge task's workspace, <task home>/tasks/merge-<id>,
	// agent-owned; result/ in it is what the agent edits, CHANGES.md the
	// list of units.
	workspace string
}

func newLayout(id, taskHome string) layout {
	return layout{
		pending:   filepath.Join(PendingRoot, id),
		workspace: filepath.Join(taskHome, "tasks", "merge-"+id),
	}
}

func (l layout) side(side, role, path string) string {
	return filepath.Join(l.pending, side, filepath.FromSlash(unitRel(role, path)))
}

func (l layout) result(role, path string) string {
	return filepath.Join(l.workspace, "result", filepath.FromSlash(unitRel(role, path)))
}

func (l layout) resultRoot() string { return filepath.Join(l.workspace, "result") }

func (l layout) changes() string { return filepath.Join(l.workspace, "CHANGES.md") }

// deferred is DEFERRED: the units the agent leaves for the owner, one per
// line (service.go, deferredUnits).
func (l layout) deferred() string { return filepath.Join(l.workspace, "DEFERRED") }

// writeUnit writes one unit's content at dst: a skill directory's archive
// unpacked into the directory dst, anything else as the file dst. New files
// and directories take the owner of the directory they are made in
// (privsep): root's in the pending area, the agent's in the workspace.
func writeUnit(dst, path string, content []byte) error {
	if err := privsep.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if isDirUnit(path) {
		if err := privsep.RemoveAll(dst); err != nil {
			return err
		}
		return manifest.UnpackDir(content, dst)
	}
	return privsep.WriteFile(dst, content, 0o644)
}

// readUnit reads one unit back from the agent-writable result tree, through
// internal/privsep (no link followed): a skill directory packed as the
// manifest packs it, anything else as the file's bytes. present=false when
// nothing is there; an empty persona is absent too (its default).
func readUnit(src, role, path string) (content []byte, present bool, err error) {
	fi, err := privsep.Lstat(src)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if isDirUnit(path) {
		if !fi.IsDir() {
			return nil, false, fmt.Errorf("%s is not a directory", src)
		}
		b, err := manifest.PackDir(src)
		return b, err == nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", src)
	}
	b, err := privsep.ReadFile(src, privsep.LimitTracked)
	if err != nil {
		return nil, false, err
	}
	if path == "" && len(b) == 0 && role == leafRole {
		return nil, false, nil
	}
	return b, true, nil
}

// sealTree makes every directory below root 0755 and every file 0644 (the
// umask may have narrowed what privsep.MkdirAll made), so the agent reads
// the pending area and, owning none of it, cannot change it.
func sealTree(root string) error {
	if err := privsep.Chmod(root, 0o755); err != nil {
		return err
	}
	entries, err := privsep.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := filepath.Join(root, e.Name())
		switch {
		case e.IsDir():
			if err := sealTree(p); err != nil {
				return err
			}
		case e.IsRegular():
			if err := privsep.Chmod(p, 0o644); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is not a regular file or directory", p)
		}
	}
	return nil
}

// removeMergeFiles removes a merge's pending area and its workspace. A
// workspace path is used only when it is a merge workspace below home.
func removeMergeFiles(l layout, home string) []error {
	var errs []error
	if strings.HasPrefix(l.pending, PendingRoot+"/") {
		if err := privsep.RemoveAll(l.pending); err != nil {
			errs = append(errs, err)
		}
	}
	if isMergeWorkspace(l.workspace, home) {
		if err := privsep.RemoveAll(l.workspace); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func isMergeWorkspace(ws, home string) bool {
	return home != "" && filepath.Clean(ws) == ws && filepath.Dir(ws) == filepath.Join(home, "tasks") &&
		strings.HasPrefix(filepath.Base(ws), "merge-")
}
