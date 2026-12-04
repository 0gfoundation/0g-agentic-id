// Package legacy converts an agent of a retired framework (openclaw, hermes,
// prime-agent) to 0g-harness at its first boot on 0g-harness.
//
// The agent's iData still holds the old framework's roles; its framework role
// names the framework (sealed's legacy_migration.go reads it). Bootstrap
// restores the roles 0g-harness shares by name (APPEND_SYSTEM.md, skills/) as
// usual and hands every other role to Convert, which writes their content
// into 0g-harness's roles through the adapter:
//
//	persona   openclaw workspace/SOUL.md, hermes SOUL.md  →  APPEND_SYSTEM.md
//	memory    openclaw workspace/{MEMORY,USER,DREAMS}.md,
//	          hermes memories/*.md, prime harness_state.json
//	                                             →  memory/, one item per file
//	skills    openclaw workspace/skills/<name>/  →  skills/<name>/ (as it was)
//	          hermes skills/<category>/<name>/   →  skills/<name>/ (as it was)
//	the rest  every other file of those roles, and any other role
//	                                             →  skills/legacy-<framework>/,
//	                                                unchanged, with a SKILL.md
//
// Nothing is dropped: a file with no 0g-harness counterpart is kept as it was
// in the legacy skill. The framework role, the framework's own config roles
// (openclaw.json, config.yaml, models.json, settings.yaml) and the mint seed
// (persona) are not the agent's data; 0g-harness's HandleLegacy takes the seed
// and recovers its settings, as it does for any agent, and the first commit
// leaves them all out.
//
// Convert reads everything it needs before it writes anything: a role that
// cannot be read, or a result over a size limit, fails the boot, so the first
// commit never happens and the chain keeps the old roles as they are. Once
// the converted content is on disk, the drift watcher commits it at its first
// tick, and that commit replaces the old roles on chain with 0g-harness's.
// Running Convert again on the same roles writes the same content.
//
// LEGACY(framework-migration): this package and its call site (sealed's
// legacy_migration.go) go once no agent on any chain is bound to a retired
// framework.
package legacy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"seal-verify/internal/manifest"
)

// To is the framework retired frameworks are converted to.
const To = "0g-harness"

// Retired reports whether name, from an agent's framework role, is a retired
// framework.
func Retired(name string) bool {
	switch name {
	case "openclaw", "hermes", "prime-agent":
		return true
	}
	return false
}

// ownRoles are the roles only one retired framework has.
var ownRoles = map[string]string{
	"workspace/":         "openclaw",
	"workspace/skills/":  "openclaw",
	"workspace/canvas/":  "openclaw",
	"openclaw.json":      "openclaw",
	"SOUL.md":            "hermes",
	"memories/":          "hermes",
	"config.yaml":        "hermes",
	"harness_state.json": "prime-agent",
	"models.json":        "prime-agent",
}

// FrameworkOf names the retired framework whose own roles are among names,
// "" when there are none. It recognises an agent whose framework role is not
// on chain: a sealed that left a binding equal to its default out of a commit
// left an openclaw agent without one. Roles of two retired frameworks are an
// error: the agent's data cannot be read as either.
func FrameworkOf(names []string) (string, error) {
	found := ""
	for _, n := range names {
		fw, ok := ownRoles[n]
		if !ok || fw == found {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("the agent has roles of both %s and %s and no framework role", found, fw)
		}
		found = fw
	}
	return found, nil
}

// Role is one iData role of the agent, decrypted.
type Role struct {
	Name      string
	Plaintext []byte
	// Entry returns the plaintext of one entry of a directory role: its blob
	// downloaded and decrypted with the role's key.
	Entry func(ctx context.Context, e manifest.Entry) ([]byte, error)
}

// Target is where converted content goes: the 0g-harness adapter.
type Target interface {
	Restore(ctx context.Context, role string, plaintext []byte) error
	RestoreEntry(ctx context.Context, role, path string, plaintext []byte) error
	LoadEntry(ctx context.Context, role, path string) ([]byte, error)
	// RemoveEntry takes a restored directory entry out of a role: a hermes
	// category folder of skills/, once its skills are skills of their own.
	RemoveEntry(ctx context.Context, role, path string) error
}

// Roles of 0g-harness. Those an old framework shares by name restore as they
// are; the rest of an old agent's roles are converted here.
const (
	rolePersona = "APPEND_SYSTEM.md"
	roleSkills  = "skills/"
	roleMemory  = "memory/"
)

var harnessRoles = map[string]bool{
	rolePersona:      true,
	roleSkills:       true,
	roleMemory:       true,
	"memory-public/": true,
}

// notData are roles that are not the agent's data: the framework role, the
// mint seed and the framework config roles, which carry settings (and, in an
// old commit, a credential), not anything the agent wrote. 0g-harness's
// HandleLegacy takes the seed and its own retired config role.
var notData = map[string]bool{
	"framework":     true,
	"persona":       true,
	"settings.yaml": true,
	"openclaw.json": true,
	"config.yaml":   true,
	"models.json":   true,
}

// Convert writes the roles of an agent bound to the retired framework from
// into 0g-harness's roles on to, and returns the roles it converted (the ones
// bootstrap no longer hands to HandleLegacy). An error leaves the agent
// unconverted and must stop the boot.
func Convert(ctx context.Context, from string, roles []Role, to Target) (map[string]bool, error) {
	if !Retired(from) {
		return nil, fmt.Errorf("legacy: %q is not a retired framework", from)
	}
	p, err := planFor(ctx, from, roles)
	if err != nil {
		return nil, fmt.Errorf("legacy: convert %s: %w", from, err)
	}
	if err := p.apply(ctx, to); err != nil {
		return nil, fmt.Errorf("legacy: convert %s: %w", from, err)
	}
	return p.taken, nil
}

// plan is everything Convert writes, read before any of it is.
type plan struct {
	from string
	// taken are the roles converted here.
	taken map[string]bool
	// persona replaces APPEND_SYSTEM.md; nil leaves it as restored.
	persona     []byte
	personaFrom string
	memories    []memoryItem
	// skills are old skills taken over unchanged: name → archive.
	skills map[string][]byte
	// categories are the hermes category folders of skills/ whose skills are
	// in skills now; each folder leaves skills/.
	categories []string
	// kept holds the files with no 0g-harness counterpart (the legacy skill).
	kept archive
	// shared names the roles restored unchanged because 0g-harness has them too.
	shared []string
}

func (p *plan) apply(ctx context.Context, to Target) error {
	if p.persona != nil {
		if err := to.Restore(ctx, rolePersona, p.persona); err != nil {
			return fmt.Errorf("write persona: %w", err)
		}
	}
	names := make([]string, 0, len(p.skills))
	for name := range p.skills {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := to.RestoreEntry(ctx, roleSkills, name+"/", p.skills[name]); err != nil {
			return fmt.Errorf("write skill %s: %w", name, err)
		}
	}
	if !p.kept.empty() {
		tgz, err := p.kept.tarball(skillDoc(p.from, p.kept.listing()))
		if err != nil {
			return fmt.Errorf("pack %s: %w", legacySkill(p.from), err)
		}
		if err := to.RestoreEntry(ctx, roleSkills, legacySkill(p.from)+"/", tgz); err != nil {
			return fmt.Errorf("write %s: %w", legacySkill(p.from), err)
		}
	}
	for _, cat := range p.categories {
		if err := to.RemoveEntry(ctx, roleSkills, cat+"/"); err != nil {
			return fmt.Errorf("take the category folder %s out of skills: %w", cat, err)
		}
	}
	items := append(append([]memoryItem(nil), p.memories...), p.note())
	for _, it := range items {
		if err := to.RestoreEntry(ctx, roleMemory, it.file, it.content()); err != nil {
			return fmt.Errorf("write memory %s: %w", it.file, err)
		}
	}
	index, err := to.LoadEntry(ctx, roleMemory, indexFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read the memory index: %w", err)
	}
	if err := to.RestoreEntry(ctx, roleMemory, indexFile, mergeIndex(index, items)); err != nil {
		return fmt.Errorf("write the memory index: %w", err)
	}
	return nil
}

// planFor reads the agent's roles and decides where each file goes.
func planFor(ctx context.Context, from string, roles []Role) (*plan, error) {
	p := &plan{from: from, taken: map[string]bool{}, skills: map[string][]byte{}}
	// The memory files written here; the note's name is taken up front.
	names := map[string]bool{p.note().file: true}
	sorted := append([]Role(nil), roles...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, r := range sorted {
		if notData[r.Name] {
			continue
		}
		var err error
		switch {
		case r.Name == roleSkills:
			// Restored unchanged; a skill 0g-harness would not carry is kept,
			// and a hermes category folder's skills become skills of their own.
			err = p.untrackedSkills(ctx, r)
			if err == nil && from == "hermes" {
				err = p.hermesCategories(ctx, r)
			}
			p.shared = append(p.shared, r.Name)
		case harnessRoles[r.Name]:
			p.shared = append(p.shared, r.Name)
		default:
			p.taken[r.Name] = true
			err = p.convert(ctx, r, names)
		}
		if err != nil {
			return nil, fmt.Errorf("role %s: %w", r.Name, err)
		}
	}
	if err := p.kept.check(); err != nil {
		return nil, err
	}
	return p, nil
}

// convert places one role of the old framework.
func (p *plan) convert(ctx context.Context, r Role, names map[string]bool) error {
	switch p.from + " " + r.Name {
	case "openclaw workspace/":
		return p.eachEntry(ctx, r, func(e manifest.Entry, body []byte) error {
			switch e.Path {
			case "SOUL.md":
				p.setPersona(body, "workspace/SOUL.md")
			case "MEMORY.md", "DREAMS.md":
				return p.addMemory(names, "workspace/"+e.Path, "reference", body)
			case "USER.md":
				return p.addMemory(names, "workspace/"+e.Path, "user", body)
			default:
				p.kept.add("workspace/"+e.Path, e.Kind, body)
			}
			return nil
		})
	case "openclaw workspace/skills/":
		return p.eachEntry(ctx, r, func(e manifest.Entry, body []byte) error {
			name := trimDir(e.Path)
			if e.Kind == manifest.EntryDir && carriedSkill(name) && name != legacySkill(p.from) {
				p.skills[name] = body
				return nil
			}
			p.kept.add("workspace/skills/"+e.Path, e.Kind, body)
			return nil
		})
	case "openclaw workspace/canvas/":
		return p.eachEntry(ctx, r, func(e manifest.Entry, body []byte) error {
			p.kept.add("workspace/canvas/"+e.Path, e.Kind, body)
			return nil
		})
	case "hermes SOUL.md":
		p.setPersona(r.Plaintext, "SOUL.md")
		return nil
	case "hermes memories/":
		return p.eachEntry(ctx, r, func(e manifest.Entry, body []byte) error {
			if e.Kind != manifest.EntryFile {
				p.kept.add("memories/"+e.Path, e.Kind, body)
				return nil
			}
			kind := "reference"
			if e.Path == "USER.md" {
				kind = "user"
			}
			return p.addMemory(names, "memories/"+e.Path, kind, body)
		})
	case "prime-agent harness_state.json":
		if len(r.Plaintext) == 0 {
			return nil
		}
		return p.addMemory(names, "harness_state.json", "reference", fenced("json", r.Plaintext))
	}
	// A role this converter does not know: kept as it was.
	if m, ok := asManifest(r.Plaintext); ok {
		return p.eachEntryOf(ctx, r, m, func(e manifest.Entry, body []byte) error {
			p.kept.add("roles/"+r.Name+e.Path, e.Kind, body)
			return nil
		})
	}
	if len(r.Plaintext) > 0 {
		p.kept.add("roles/"+r.Name, manifest.EntryFile, r.Plaintext)
	}
	return nil
}

// untrackedSkills keeps, in the legacy skill, every entry of an old skills/
// role that 0g-harness restores but does not carry (a dotted name, a file that
// is not Markdown): it would be dropped at the first commit otherwise. The
// restored copy stays where it is.
func (p *plan) untrackedSkills(ctx context.Context, r Role) error {
	m, ok := asManifest(r.Plaintext)
	if !ok {
		return nil
	}
	var odd []manifest.Entry
	for _, e := range m.Entries {
		if !carriedSkillEntry(e) {
			odd = append(odd, e)
		}
	}
	if len(odd) == 0 {
		return nil
	}
	return p.eachEntryOf(ctx, r, &manifest.Manifest{Entries: odd}, func(e manifest.Entry, body []byte) error {
		p.kept.add("skills/"+e.Path, e.Kind, body)
		return nil
	})
}

// hermesCategories: hermes keeps its skills in category folders,
// skills/<category>/<name>/SKILL.md next to the category's DESCRIPTION.md (a
// category may hold subcategories: mlops/inference/vllm/SKILL.md), and
// 0g-harness takes a skill only at skills/<name>/. Each skill of a category
// becomes a skill of its own, unchanged; the rest of the folder, and a skill
// whose name skills/ has already, is kept in the legacy skill; and the folder
// leaves skills/. A folder with a SKILL.md of its own is a skill and stays as
// restored.
func (p *plan) hermesCategories(ctx context.Context, r Role) error {
	m, ok := asManifest(r.Plaintext)
	if !ok {
		return nil
	}
	taken := map[string]bool{legacySkill(p.from): true}
	var dirs []manifest.Entry
	for _, e := range m.Entries {
		taken[trimDir(e.Path)] = true
		if e.Kind == manifest.EntryDir && carriedSkillEntry(e) {
			dirs = append(dirs, e)
		}
	}
	return p.eachEntryOf(ctx, r, &manifest.Manifest{Entries: dirs}, func(e manifest.Entry, body []byte) error {
		cat := trimDir(e.Path)
		var tree archive
		if err := tree.unpack(cat, body); err != nil {
			return err
		}
		skills, rest := splitCategory(cat, tree.members)
		if len(skills) == 0 {
			return nil
		}
		for _, s := range skills {
			name := s.dir[strings.LastIndex(s.dir, "/")+1:]
			if !carriedSkill(name) || taken[name] {
				rest = append(rest, s.members...)
				continue
			}
			taken[name] = true
			tgz, err := packMembers(reroot(s.members, s.dir+"/"))
			if err != nil {
				return fmt.Errorf("skill %s: %w", s.dir, err)
			}
			p.skills[name] = tgz
		}
		if len(rest) > 0 {
			p.kept.addTree("skills/"+cat+"/", rest)
		}
		p.categories = append(p.categories, cat)
		return nil
	})
}

// categorySkill is one skill found in a category folder: the folder with its
// SKILL.md (a path under the category, as the members name it).
type categorySkill struct {
	dir     string
	members []member
}

// splitCategory sorts the members of the folder cat (paths under cat/) into
// its skills, in path order, and the rest. A skill is a folder with a SKILL.md
// at any depth below cat that is not inside another skill. It returns no
// skills for a folder that is a skill itself.
func splitCategory(cat string, members []member) ([]categorySkill, []member) {
	var dirs []string
	for _, m := range members {
		if m.dir {
			continue
		}
		if m.path == cat+"/SKILL.md" {
			return nil, nil
		}
		if dir, ok := strings.CutSuffix(m.path, "/SKILL.md"); ok {
			dirs = append(dirs, dir)
		}
	}
	// The outermost ones: in path order a folder comes before what is in it.
	sort.Strings(dirs)
	var skills []categorySkill
	for _, d := range dirs {
		if skillOf(skills, d) >= 0 {
			continue
		}
		skills = append(skills, categorySkill{dir: d})
	}
	if len(skills) == 0 {
		return nil, nil
	}
	var rest []member
	for _, m := range members {
		if i := skillOf(skills, m.path); i >= 0 {
			skills[i].members = append(skills[i].members, m)
			continue
		}
		rest = append(rest, m)
	}
	return skills, rest
}

// skillOf is the index of the skill whose folder holds path, or is path.
func skillOf(skills []categorySkill, path string) int {
	for i, s := range skills {
		if path == s.dir || strings.HasPrefix(path, s.dir+"/") {
			return i
		}
	}
	return -1
}

// reroot is members with prefix taken off their paths; the folder prefix
// names is the archive's root and is not a member of it.
func reroot(members []member, prefix string) []member {
	var out []member
	for _, m := range members {
		if m.path+"/" == prefix {
			continue
		}
		out = append(out, member{path: strings.TrimPrefix(m.path, prefix), dir: m.dir, body: m.body})
	}
	return out
}

func (p *plan) setPersona(body []byte, from string) {
	if len(trimSpace(body)) == 0 {
		return
	}
	p.persona = body
	p.personaFrom = from
}

func (p *plan) eachEntry(ctx context.Context, r Role, f func(manifest.Entry, []byte) error) error {
	m, err := manifest.Unmarshal(r.Plaintext)
	if err != nil {
		return err
	}
	return p.eachEntryOf(ctx, r, m, f)
}

// eachEntryOf reads every entry of a directory role, in path order.
func (p *plan) eachEntryOf(ctx context.Context, r Role, m *manifest.Manifest, f func(manifest.Entry, []byte) error) error {
	entries := append([]manifest.Entry(nil), m.Entries...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	for _, e := range entries {
		if r.Entry == nil {
			return fmt.Errorf("entry %q: no reader", e.Path)
		}
		body, err := r.Entry(ctx, e)
		if err != nil {
			return fmt.Errorf("entry %q: %w", e.Path, err)
		}
		if err := f(e, body); err != nil {
			return fmt.Errorf("entry %q: %w", e.Path, err)
		}
	}
	return nil
}

// asManifest parses a directory role's plaintext; ok is false for a leaf role.
func asManifest(plaintext []byte) (*manifest.Manifest, bool) {
	if len(plaintext) == 0 {
		return nil, false
	}
	m, err := manifest.Unmarshal(plaintext)
	if err != nil {
		return nil, false
	}
	return m, true
}

func trimDir(p string) string {
	if len(p) > 0 && p[len(p)-1] == '/' {
		return p[:len(p)-1]
	}
	return p
}

func trimSpace(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

// carriedSkill reports whether 0g-harness's skills/ role carries a directory
// of this name (harness evoSkills: no dotted name).
func carriedSkill(name string) bool {
	return name != "" && name[0] != '.' && manifest.ValidEntryPath(name+"/") == nil
}

// carriedSkillEntry: a directory with a carried name, or a Markdown file.
func carriedSkillEntry(e manifest.Entry) bool {
	name := trimDir(e.Path)
	if e.Kind == manifest.EntryDir {
		return carriedSkill(name)
	}
	return carriedSkill(name) && len(name) > 3 && name[len(name)-3:] == ".md"
}

// legacySkill is the skill that keeps the old framework's other files.
func legacySkill(from string) string { return "legacy-" + from }
