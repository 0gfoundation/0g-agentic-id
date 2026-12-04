package merge

import (
	"sort"
	"strings"
)

// TrackedRoles are the roles a merge takes from the upstream, in plan order:
// the persona, the skills, private and public memory. `framework` and
// legacy roles (`persona`) are never merged. The attestor hands out the
// keys of these roles only (attestor routes/merge.rs MERGED_ROLES), and the
// SDK takes an upstream version as these roles' entries (sdk UpstreamMerge.ts
// MERGED_ROLES): both copies, change all three together.
var TrackedRoles = []string{leafRole, "skills/", "memory/", "memory-public/"}

// leafRole is the one tracked leaf role; its whole file is one unit, path "".
const leafRole = "APPEND_SYSTEM.md"

// Case is what a unit of the plan needs.
type Case string

const (
	// CaseTake: the clone never changed the unit since base, so the
	// upstream's version is taken (its deletion deletes).
	CaseTake Case = "auto-take"
	// CaseConflict: both sides changed the unit (both created it with
	// different content, or one deleted what the other changed).
	CaseConflict Case = "conflict"
	// CaseNoBase: there is no base to compare with, and the clone's unit
	// differs from the upstream's.
	CaseNoBase Case = "no-base"
	// CaseRemovedRole: the upstream no longer has the role at all, so its
	// base could not be opened (no key); nothing of the role is acted on.
	CaseRemovedRole Case = "upstream-removed-role"
)

// ForAgent reports whether the agent decides the unit's result (everything
// but an auto-take, which code decides and the agent reviews).
func (c Case) ForAgent() bool { return c != CaseTake }

// BaseState is what the base of one role is.
type BaseState int

const (
	// BaseKnown: RoleSides.Base lists the role's units at base (empty: the
	// role had nothing then).
	BaseKnown BaseState = iota
	// BaseMissing: there is no base for this role.
	BaseMissing
	// BaseRemovedRole: the upstream dropped the role, so its base had no
	// key to open it with.
	BaseRemovedRole
)

// RoleSides is one role's units on each side, path → content hash
// (0x-prefixed sha256 of the unit's plaintext); a unit not in a map is
// absent on that side. A leaf role's unit has path "".
type RoleSides struct {
	Role      string
	Base      map[string]string
	BaseState BaseState
	Theirs    map[string]string
	Ours      map[string]string
	// Again are the units the last merge left for the owner, each with its
	// own base, which stands for that unit instead of Base and BaseState.
	Again map[string]UnitBase
}

// UnitBase is one unit's own base: Known with Hash ("" absent at base), or
// none.
type UnitBase struct {
	Known bool
	Hash  string
}

// Unit is one unit of the plan: a whole leaf role, or one manifest entry.
// Base, Theirs and Ours are content hashes, "" where absent. Again: the
// last merge left it for the owner.
type Unit struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	Case   Case   `json:"case"`
	Base   string `json:"base,omitempty"`
	Theirs string `json:"theirs,omitempty"`
	Ours   string `json:"ours,omitempty"`
	Again  bool   `json:"again,omitempty"`
}

// Decide is the three-way rule for one unit; "" is absent. need=false: the
// unit stays as the clone has it.
//
//	theirs == base  → keep ours (the upstream did not change it)
//	ours == theirs  → nothing (both already agree)
//	ours == base    → take theirs (absent theirs deletes; absent base and
//	                  absent ours adds it)
//	otherwise       → conflict
//
// Without a base, every unit whose ours differs from theirs is a no-base
// unit for the agent.
func Decide(base, theirs, ours string, haveBase bool) (c Case, need bool) {
	if !haveBase {
		if ours == theirs {
			return "", false
		}
		return CaseNoBase, true
	}
	switch {
	case theirs == base, ours == theirs:
		return "", false
	case ours == base:
		return CaseTake, true
	}
	return CaseConflict, true
}

// PlanRole returns the units of one role that need something, by path.
func PlanRole(s RoleSides) []Unit {
	paths := map[string]bool{}
	for _, m := range []map[string]string{s.Theirs, s.Ours} {
		for p := range m {
			paths[p] = true
		}
	}
	if s.BaseState == BaseKnown {
		for p := range s.Base {
			paths[p] = true
		}
	}
	for p := range s.Again {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)

	var out []Unit
	for _, p := range sorted {
		u := Unit{Role: s.Role, Path: p, Theirs: s.Theirs[p], Ours: s.Ours[p]}
		var need bool
		ub, again := s.Again[p]
		switch {
		case again && ub.Known:
			u.Again, u.Base = true, ub.Hash
			u.Case, need = Decide(u.Base, u.Theirs, u.Ours, true)
		case again:
			u.Again = true
			u.Case, need = Decide("", u.Theirs, u.Ours, false)
		case s.BaseState == BaseKnown:
			u.Base = s.Base[p]
			u.Case, need = Decide(u.Base, u.Theirs, u.Ours, true)
		case s.BaseState == BaseMissing:
			u.Case, need = Decide("", u.Theirs, u.Ours, false)
		case s.BaseState == BaseRemovedRole:
			u.Case, need = CaseRemovedRole, u.Ours != u.Theirs
		}
		if need {
			out = append(out, u)
		}
	}
	return out
}

// unitRel is where a unit sits below a side's root (pending.go): the leaf
// role's file, or the entry inside its role's directory, a skill directory
// without its trailing slash.
func unitRel(role, path string) string {
	if path == "" {
		return role
	}
	return strings.TrimSuffix(role, "/") + "/" + strings.TrimSuffix(path, "/")
}

// unitName names a unit for the owner and the agent: the leaf role's file,
// or the role and the entry ("skills/weather/", "memory/user.md").
func unitName(role, path string) string { return role + path }

// isDirUnit reports whether the unit is a directory (a skill bundle).
func isDirUnit(path string) bool { return strings.HasSuffix(path, "/") }
