package legacy

import (
	"bytes"
	"fmt"
	"strings"

	"seal-verify/internal/privsep"
)

// 0g-harness memory: one Markdown file per memory in memory/, with front
// matter (name, description, type, trusted_by), and the MEMORY.md index, one
// line per memory (0g-harness src/memory.mjs). A converted item carries no
// trusted_by: the harness counts it as the current owner's and stamps it.

const indexFile = "MEMORY.md"

// maxFileName is the longest memory file name 0g-harness takes, ".md" aside
// (FILE_NAME in src/memory.mjs).
const maxFileName = 64

type memoryItem struct {
	file        string // <name>.md in memory/
	source      string // the old file, e.g. "workspace/MEMORY.md"
	kind        string // user | feedback | project | reference
	description string
	body        []byte
}

func (it memoryItem) name() string { return strings.TrimSuffix(it.file, ".md") }

// content is the memory file: front matter, then the old file as it was.
func (it memoryItem) content() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "---\nname: %s\ndescription: %s\ntype: %s\n---\n\n", it.name(), it.description, it.kind)
	b.Write(it.body)
	if len(it.body) > 0 && it.body[len(it.body)-1] != '\n' {
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func (it memoryItem) indexLine() string {
	return fmt.Sprintf("- [%s](%s) — %s", it.title(), it.file, it.description)
}

func (it memoryItem) title() string {
	if it.source == "" {
		return it.name()
	}
	return oneLine(it.source)
}

// addMemory makes the old file source one memory item.
func (p *plan) addMemory(names map[string]bool, source, kind string, body []byte) error {
	if len(trimSpace(body)) == 0 {
		return nil
	}
	it := memoryItem{
		file:        uniqueFile(names, "legacy-"+p.from+"-"+slug(source)),
		source:      source,
		kind:        kind,
		description: fmt.Sprintf("%s from this agent's time on %s, as it was; it may describe ways of working that applied there", oneLine(source), p.from),
		body:        body,
	}
	if n := int64(len(it.content())); n > privsep.LimitTracked {
		return fmt.Errorf("%s as a memory is %d bytes, over the %d-byte limit of a tracked file", source, n, privsep.LimitTracked)
	}
	p.memories = append(p.memories, it)
	return nil
}

// note is the memory that tells the agent where its earlier data is now.
func (p *plan) note() memoryItem {
	var b strings.Builder
	fmt.Fprintf(&b, "This agent ran on %s before it moved to 0g-harness. Its data came over:\n", p.from)
	if p.persona != nil {
		fmt.Fprintf(&b, "- Persona: %s is your persona now.\n", p.personaFrom)
	}
	for _, it := range p.memories {
		fmt.Fprintf(&b, "- Memory: %s is the memory %s.\n", oneLine(it.source), it.file)
	}
	if len(p.skills) > 0 {
		fmt.Fprintf(&b, "- Skills: %d skills are among your skills, unchanged.\n", len(p.skills))
	}
	for _, role := range p.shared {
		if role == roleSkills && len(p.categories) > 0 {
			fmt.Fprintf(&b, "- %s: the same in 0g-harness, restored; the skills that were in its category folders (%s/ and the others) are skills of their own now, under the same names, and the rest of those folders is in the skill %s.\n", role, p.categories[0], legacySkill(p.from))
			continue
		}
		fmt.Fprintf(&b, "- %s: the same in 0g-harness, restored unchanged.\n", role)
	}
	if !p.kept.empty() {
		fmt.Fprintf(&b, "- Other files: unchanged in the skill %s.\n", legacySkill(p.from))
	}
	return memoryItem{
		file:        "legacy-" + p.from + ".md",
		kind:        "reference",
		description: fmt.Sprintf("this agent moved from %s to 0g-harness; where its earlier persona, memory, skills and files are now", p.from),
		body:        []byte(b.String()),
	}
}

// mergeIndex adds a line for each item the index does not list yet; the lines
// already there stay as they are.
func mergeIndex(index []byte, items []memoryItem) []byte {
	out := string(index)
	for _, it := range items {
		if strings.Contains(out, "]("+it.file+")") {
			continue
		}
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += it.indexLine() + "\n"
	}
	return []byte(out)
}

// slug is a file name's stem as a memory file name part: lower case, letters,
// digits and . _ - only.
func slug(source string) string {
	base := source
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if i := strings.LastIndex(base, "."); i > 0 {
		base = base[:i]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-._")
	if s == "" {
		s = "file"
	}
	return s
}

// uniqueFile is stem as a memory file name, within maxFileName and not
// already taken.
func uniqueFile(taken map[string]bool, stem string) string {
	for n := 1; ; n++ {
		suffix := ""
		if n > 1 {
			suffix = fmt.Sprintf("-%d", n)
		}
		s := stem
		if len(s)+len(suffix) > maxFileName {
			s = strings.TrimRight(s[:maxFileName-len(suffix)], "-._")
		}
		file := s + suffix + ".md"
		if !taken[file] && file != indexFile {
			taken[file] = true
			return file
		}
	}
}

// fenced puts body in a Markdown code block whose fence no line of it closes.
func fenced(lang string, body []byte) []byte {
	longest, run := 0, 0
	for _, c := range body {
		if c == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	var b bytes.Buffer
	b.WriteString(fence + lang + "\n")
	b.Write(body)
	if len(body) > 0 && body[len(body)-1] != '\n' {
		b.WriteByte('\n')
	}
	b.WriteString(fence + "\n")
	return b.Bytes()
}
