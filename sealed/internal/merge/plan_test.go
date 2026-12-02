package merge

import (
	"reflect"
	"testing"
)

// Every three-way combination of one unit with a base; "" is absent.
func TestDecide(t *testing.T) {
	const A, B, C = "0xa", "0xb", "0xc"
	cases := []struct {
		name          string
		base, th, our string
		want          Case
		need          bool
	}{
		// theirs == base: keep ours, whatever ours is.
		{"untouched everywhere", A, A, A, "", false},
		{"only ours changed", A, A, B, "", false},
		{"only ours deleted", A, A, "", "", false},
		{"only ours added", "", "", A, "", false},
		{"absent everywhere", "", "", "", "", false},
		// ours == base: take theirs.
		{"only theirs changed", A, B, A, CaseTake, true},
		{"only theirs deleted", A, "", A, CaseTake, true},
		{"only theirs added", "", A, "", CaseTake, true},
		// ours == theirs: nothing.
		{"both changed alike", A, B, B, "", false},
		{"both deleted", A, "", "", "", false},
		{"both added alike", "", A, A, "", false},
		// both changed differently: conflict.
		{"both changed differently", A, B, C, CaseConflict, true},
		{"both added differently", "", A, B, CaseConflict, true},
		{"theirs deleted, ours changed", A, "", B, CaseConflict, true},
		{"ours deleted, theirs changed", A, B, "", CaseConflict, true},
	}
	for _, tc := range cases {
		c, need := Decide(tc.base, tc.th, tc.our, true)
		if c != tc.want || need != tc.need {
			t.Errorf("%s: Decide(%q,%q,%q) = %q,%v; want %q,%v", tc.name, tc.base, tc.th, tc.our, c, need, tc.want, tc.need)
		}
	}
}

// Without a base, every unit whose ours differs from theirs is for the
// agent; agreeing sides need nothing.
func TestDecideWithoutBase(t *testing.T) {
	cases := []struct {
		th, our string
		need    bool
	}{
		{"0xa", "0xa", false},
		{"", "", false},
		{"0xa", "0xb", true},
		{"0xa", "", true},
		{"", "0xa", true},
	}
	for _, tc := range cases {
		c, need := Decide("ignored", tc.th, tc.our, false)
		if need != tc.need || (need && c != CaseNoBase) {
			t.Errorf("Decide(no base, %q, %q) = %q,%v; want no-base %v", tc.th, tc.our, c, need, tc.need)
		}
	}
}

func TestPlanRole(t *testing.T) {
	sides := RoleSides{
		Role: "skills/",
		Base: map[string]string{"keep.md": "0x1", "take.md": "0x1", "gone.md": "0x1", "both/": "0x1", "mine.md": "0x1"},
		Theirs: map[string]string{
			"keep.md": "0x1", "take.md": "0x2", "both/": "0x2", "mine.md": "0x1", "new.md": "0x9", "same.md": "0x5",
		},
		Ours: map[string]string{
			"keep.md": "0x1", "take.md": "0x1", "gone.md": "0x1", "both/": "0x3", "mine.md": "0x7", "same.md": "0x5",
		},
	}
	got := PlanRole(sides)
	want := []Unit{
		{Role: "skills/", Path: "both/", Case: CaseConflict, Base: "0x1", Theirs: "0x2", Ours: "0x3"},
		{Role: "skills/", Path: "gone.md", Case: CaseTake, Base: "0x1", Ours: "0x1"},
		{Role: "skills/", Path: "new.md", Case: CaseTake, Theirs: "0x9"},
		{Role: "skills/", Path: "take.md", Case: CaseTake, Base: "0x1", Theirs: "0x2", Ours: "0x1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanRole =\n%+v\nwant\n%+v", got, want)
	}

	// No base: only the differing units, all no-base; the base map is
	// ignored.
	sides.BaseState = BaseMissing
	got = PlanRole(sides)
	paths := map[string]Case{}
	for _, u := range got {
		paths[u.Path] = u.Case
		if u.Base != "" {
			t.Errorf("%s carries a base without one", u.Path)
		}
	}
	wantPaths := map[string]Case{"both/": CaseNoBase, "gone.md": CaseNoBase, "mine.md": CaseNoBase, "new.md": CaseNoBase, "take.md": CaseNoBase}
	if !reflect.DeepEqual(paths, wantPaths) {
		t.Fatalf("no base: %v, want %v", paths, wantPaths)
	}

	// The upstream dropped the role: each of ours is the agent's call.
	got = PlanRole(RoleSides{Role: "memory/", BaseState: BaseRemovedRole, Ours: map[string]string{"a.md": "0x1", "b.md": "0x2"}})
	if len(got) != 2 || got[0].Case != CaseRemovedRole || got[1].Path != "b.md" {
		t.Fatalf("removed role: %+v", got)
	}

	// A leaf role is one unit at path "".
	got = PlanRole(RoleSides{Role: leafRole, Base: map[string]string{"": "0x1"}, Theirs: map[string]string{"": "0x2"}, Ours: map[string]string{"": "0x1"}})
	if len(got) != 1 || got[0].Path != "" || got[0].Case != CaseTake {
		t.Fatalf("leaf: %+v", got)
	}
}

func TestUnitRel(t *testing.T) {
	for _, tc := range []struct{ role, path, want string }{
		{leafRole, "", "APPEND_SYSTEM.md"},
		{"skills/", "weather/", "skills/weather"},
		{"skills/", "flat.md", "skills/flat.md"},
		{"memory-public/", "m.md", "memory-public/m.md"},
	} {
		if got := unitRel(tc.role, tc.path); got != tc.want {
			t.Errorf("unitRel(%q,%q) = %q, want %q", tc.role, tc.path, got, tc.want)
		}
	}
	if !CaseConflict.ForAgent() || CaseTake.ForAgent() {
		t.Fatal("ForAgent")
	}
}

// A unit the last merge left for the owner is planned against its own base,
// whatever the role's base is, and drops out once both sides agree.
func TestPlanRole_UnitsLeftLastTime(t *testing.T) {
	got := PlanRole(RoleSides{
		Role:   "memory/",
		Base:   map[string]string{"a.md": "T", "b.md": "T", "c.md": "x", "d.md": "D"},
		Theirs: map[string]string{"a.md": "T", "b.md": "T", "c.md": "x", "d.md": "D"},
		Ours:   map[string]string{"a.md": "O", "b.md": "O", "c.md": "y", "d.md": "D"},
		Again: map[string]UnitBase{
			"a.md": {Known: true, Hash: "A0"}, // conflict against its old base
			"b.md": {Known: true},             // absent at its base: both created it
			"c.md": {},                        // no base
			"d.md": {Known: true, Hash: "D0"}, // both agree now
		},
	})
	want := []Unit{
		{Role: "memory/", Path: "a.md", Case: CaseConflict, Base: "A0", Theirs: "T", Ours: "O", Again: true},
		{Role: "memory/", Path: "b.md", Case: CaseConflict, Theirs: "T", Ours: "O", Again: true},
		{Role: "memory/", Path: "c.md", Case: CaseNoBase, Theirs: "x", Ours: "y", Again: true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("unit %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
