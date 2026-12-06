package legacy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"seal-verify/internal/manifest"
)

// The legacy skill: skills/legacy-<framework>/, the old framework's files
// that have no 0g-harness counterpart, unchanged, under the paths they had
// (workspace/AGENTS.md, workspace/canvas/index.html, ...), and a SKILL.md
// that says what they are. It is one directory entry of the skills/ role, so
// it goes on chain with the agent's skills and stays when this package goes.

// archiveLimit bounds the legacy skill's uncompressed size: what the skills/
// role packs into one entry (manifest.ArchiveLimit). A var so tests can lower
// it.
var archiveLimit = manifest.ArchiveLimit()

type archive struct {
	members []member
	// tops are the kept entries as the old roles named them, for SKILL.md.
	tops []string
	size int64
	err  error
}

type member struct {
	path string
	dir  bool
	body []byte
}

func (a *archive) empty() bool { return len(a.tops) == 0 }

// add keeps one old entry at path: a file's bytes, or a directory entry's
// archive unpacked under path.
func (a *archive) add(path string, kind manifest.EntryKind, body []byte) {
	if a.err != nil {
		return
	}
	path = safePath(path)
	if kind != manifest.EntryDir {
		a.tops = append(a.tops, path)
		a.file(path, body)
		return
	}
	a.tops = append(a.tops, path+"/")
	a.members = append(a.members, member{path: path, dir: true})
	if err := a.unpack(path, body); err != nil {
		a.err = fmt.Errorf("%s: %w", path, err)
	}
}

func (a *archive) file(path string, body []byte) {
	a.size += int64(len(body))
	a.members = append(a.members, member{path: path, body: body})
}

// addTree keeps members already read from an old entry's archive (paths
// relative to the old skills/ role), under "skills/"; top names them in
// SKILL.md.
func (a *archive) addTree(top string, members []member) {
	a.tops = append(a.tops, top)
	for _, m := range members {
		if m.dir {
			a.members = append(a.members, member{path: "skills/" + m.path, dir: true})
			continue
		}
		a.file("skills/"+m.path, m.body)
	}
}

// unpack adds the members of a directory entry's archive under prefix.
func (a *archive) unpack(prefix string, tgz []byte) error {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := strings.Trim(hdr.Name, "/")
		if name == "" || name == "." {
			continue
		}
		path := prefix + "/" + safePath(name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			a.members = append(a.members, member{path: path, dir: true})
		case tar.TypeReg:
			if a.size+hdr.Size > archiveLimit {
				return a.tooLarge()
			}
			body, err := io.ReadAll(io.LimitReader(tr, hdr.Size))
			if err != nil {
				return err
			}
			a.file(path, body)
		}
		// Anything else was never packed (manifest.PackDir).
	}
}

func (a *archive) tooLarge() error {
	return fmt.Errorf("the files kept unchanged are over %d bytes, the limit of one skill", archiveLimit)
}

// check reports a member that could not be read, or a total over the limit.
func (a *archive) check() error {
	if a.err != nil {
		return a.err
	}
	if a.size > archiveLimit {
		return a.tooLarge()
	}
	return nil
}

func (a *archive) listing() []string {
	out := append([]string(nil), a.tops...)
	sort.Strings(out)
	return out
}

// tarball is the legacy skill's directory entry: SKILL.md and every member,
// in path order, as manifest.UnpackDir restores it.
func (a *archive) tarball(skillMD []byte) ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	return packMembers(append([]member{{path: "SKILL.md", body: skillMD}}, a.members...))
}

// packMembers is a directory entry's archive of members, in path order, as
// manifest.UnpackDir restores it; a path given twice keeps its first member.
func packMembers(members []member) ([]byte, error) {
	members = append([]member(nil), members...)
	sort.SliceStable(members, func(i, j int) bool { return members[i].path < members[j].path })
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	seen := map[string]bool{}
	for _, m := range members {
		if seen[m.path] {
			continue
		}
		seen[m.path] = true
		hdr := &tar.Header{Name: m.path, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(m.body)), Format: tar.FormatPAX}
		if m.dir {
			hdr = &tar.Header{Name: m.path + "/", Mode: 0o755, Typeflag: tar.TypeDir, Format: tar.FormatPAX}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if !m.dir {
			if _, err := tw.Write(m.body); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// safePath makes every segment of p an ordinary name: an empty, "." or ".."
// segment becomes "_", so nothing is written outside the skill.
func safePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		if s == "" || s == "." || s == ".." {
			segs[i] = "_"
		}
	}
	return strings.Join(segs, "/")
}

// skillDoc is the legacy skill's SKILL.md.
func skillDoc(from string, files []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "---\nname: %s\ndescription: Files this agent had on %s that have no place in 0g-harness, kept unchanged. Read them when the owner asks about the agent's earlier work or files.\n---\n\n", legacySkill(from), from)
	fmt.Fprintf(&b, "This agent ran on %s before it moved to 0g-harness. These files came from it unchanged, under the paths they had there:\n\n", from)
	for _, f := range files {
		fmt.Fprintf(&b, "- `%s`\n", oneLine(f))
	}
	fmt.Fprintf(&b, "\nThey may describe ways of working that applied on %s (its file names, tools and conventions), not here. Your persona, memory and skills from %s are already in place; the memory legacy-%s says where.\n", from, from, from)
	return []byte(b.String())
}

// oneLine replaces line breaks and other control characters with spaces.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
