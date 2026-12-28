package uploader

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

type cleaner struct {
	hs    *houses
	marks int64
	gone  map[string]int64
	going map[string]bool
}

func cleans(hs *houses, c *taken) *cleaner {
	cl := &cleaner{hs: hs, gone: map[string]int64{}, going: map[string]bool{}}
	c.during = func() {
		last, d := c.commits[len(c.commits)-1], &Deleted{}
		for _, f := range last.Files {
			switch {
			case cl.going[f.Hash]:
				d.Going = append(d.Going, f.Hash)
			case cl.gone[f.Hash] != 0 && !slices.Contains(last.Again, Mark{Hash: f.Hash, Mark: cl.gone[f.Hash]}):
				d.Gone = append(d.Gone, Mark{Hash: f.Hash, Mark: cl.gone[f.Hash]})
			}
		}
		if len(d.Gone)+len(d.Going) > 0 {
			c.next = []error{&Answered{Err: d, Over: true}}
			return
		}
		for _, m := range last.Again {
			delete(cl.gone, m.Hash)
		}
	}
	return cl
}

func (cl *cleaner) delete(t *testing.T, files []File) {
	t.Helper()
	for _, f := range files {
		hash, err := hashOf(f.Hash)
		if err != nil {
			t.Fatal(err)
		}
		delete(cl.hs.accounts[cl.hs.mine], hash)
		cl.marks++
		cl.gone[f.Hash] = cl.marks
		delete(cl.going, f.Hash)
	}
}

func without(files, others []File) []File {
	return slices.DeleteFunc(slices.Clone(files), func(f File) bool { return slices.Contains(others, f) })
}

func (cl *cleaner) allThere(t *testing.T, files []File) {
	t.Helper()
	for _, f := range files {
		if hash, err := hashOf(f.Hash); err != nil || cl.hs.accounts[cl.hs.mine][hash] == nil {
			t.Fatalf("%s is named and not there (%v)", f.Hash, err)
		}
	}
}

func skills(t *testing.T, h *uploadHarness, files ...string) {
	t.Helper()
	of := map[string][]byte{}
	for _, f := range files {
		name, content, _ := strings.Cut(f, "=")
		of[name] = []byte(content)
	}
	h.stubManifestRole(t, "skills/", of)
}

func thereAndBack(t *testing.T) (h *uploadHarness, c *taken, cl *cleaner, former []File) {
	h, hs, c := moved(t)
	cl = cleans(hs, c)
	skills(t, h, "a.md=a1", "b.md=b1", "c.md=c1")
	apply(t, h)
	first := c.commits[len(c.commits)-1].Files
	skills(t, h, "a.md=a2", "b.md=b1", "c.md=c2")
	apply(t, h)
	if former = without(first, c.commits[len(c.commits)-1].Files); len(former) != 3 {
		t.Fatalf("%d files went out of use", len(former))
	}
	skills(t, h, "a.md=a1", "b.md=b1", "c.md=c1", "d.md=d1")
	return h, c, cl, former
}

func TestDeleted_ContentThatComesBackIsStoredAnew(t *testing.T) {
	for name, going := range map[string]bool{"gone": false, "about to go": true} {
		t.Run(name, func(t *testing.T) {
			h, c, cl, former := thereAndBack(t)
			if going {
				for _, f := range former {
					cl.going[f.Hash] = true
				}
			} else {
				cl.delete(t, former)
			}
			commits, uploads := len(c.commits), cl.hs.uploads
			apply(t, h)
			tries := c.commits[commits:]
			if len(tries) != 2 {
				t.Fatalf("handed in %d times", len(tries))
			}
			last := tries[1]
			if len(without(former, last.Files)) != len(former) || len(last.Again) != 0 {
				t.Fatalf("names what is deleted: %v, again %v", last.Files, last.Again)
			}
			cl.allThere(t, last.Files)
			if n := cl.hs.uploads - uploads; n != 5 {
				t.Fatalf("%d uploads: d.md and a list, then a.md, c.md and another list", n)
			}
			if first := without(tries[0].Files, last.Files); len(first) != 3 || len(last.Loose) != 1 || !slices.Contains(first, last.Loose[0]) {
				t.Fatalf("the list of the first try is told: %v of %v", last.Loose, first)
			}
			skills(t, h, "a.md=a1")
			apply(t, h)
			if n := len(c.commits) - commits; n != 3 {
				t.Fatalf("the next save is refused, too: %d", n)
			}
		})
	}
}

func TestDeleted_AFileCopiedAsItIsIsSaidToBeThereAgain(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	cl := cleans(hs, c)
	source := []File{}
	for account, files := range hs.accounts {
		for hash := range files {
			if account != hs.mine {
				source = append(source, File{Account: hs.mine, Hash: "0x" + hex.EncodeToString(hash[:]), Size: len(files[hash])})
			}
		}
	}
	for _, f := range source {
		cl.going[f.Hash] = true
	}
	ctx := context.Background()
	var deleted *Deleted
	if err := h.up.Apply(ctx, h.plaintexts()); !errors.As(err, &deleted) || len(deleted.Going) == 0 {
		t.Fatalf("what is there now may go still: %v", err)
	}
	if n := len(c.commits); n != 2 || len(c.commits[1].Again) != 0 {
		t.Fatalf("handed in %d times, again %v", n, c.commits[n-1].Again)
	}
	cl.delete(t, source)
	apply(t, h)
	last := c.commits[len(c.commits)-1]
	if len(last.Again) != len(last.Files) || len(cl.gone) != len(source)-len(last.Again) {
		t.Fatalf("%d files, again %d", len(last.Files), len(last.Again))
	}
	cl.allThere(t, last.Files)
	cl.delete(t, source)
	apply(t, h)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 6"))
	apply(t, h)
	cl.allThere(t, c.commits[len(c.commits)-1].Files)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 7"))
	apply(t, h)
	if again := c.commits[len(c.commits)-1].Again; len(again) != 0 {
		t.Fatalf("said once more: %v", again)
	}
}

func TestDeleted_ASaveThatWasNotAnsweredIsPutTogetherAnew(t *testing.T) {
	h, c, cl, former := thereAndBack(t)
	hook := c.during
	c.during, c.next = nil, []error{unsettled()}
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, ErrUnsettled) {
		t.Fatal(err)
	}
	c.during = hook
	cl.delete(t, former)
	apply(t, h)
	cl.allThere(t, c.commits[len(c.commits)-1].Files)
	if h.up.Unsettled() {
		t.Fatal("still open")
	}
}

func TestDeleted_TheLastSaveToo(t *testing.T) {
	h, c, cl, former := thereAndBack(t)
	cl.delete(t, former)
	if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil {
		t.Fatal(err)
	}
	last := c.commits[len(c.commits)-1]
	cl.allThere(t, last.Files)
	if !last.Last {
		t.Fatal("not the last one")
	}
}

func TestDeleted_AFileThatIsBackAndNamedByNothingIsToldToo(t *testing.T) {
	h, hs, c := moved(t)
	old := [32]byte{7}
	hs.accounts["mine"][old] = []byte("copied once more, and changed before the save")
	h.up.deleted[old], h.up.loose[old] = 12, 45
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 9"))
	apply(t, h)
	last := c.commits[len(c.commits)-1]
	if name := "0x" + hex.EncodeToString(old[:]); len(last.Loose) != 1 || last.Loose[0].Hash != name || !slices.Equal(last.Again, []Mark{{Hash: name, Mark: 12}}) {
		t.Fatalf("loose %v, again %v", last.Loose, last.Again)
	}
}

func TestDeleted_WhatWasToldLastCounts(t *testing.T) {
	h, hs, _ := moved(t)
	f := File{Account: hs.mine, Hash: "0x" + strings.Repeat("ab", 32), Size: 1}
	for _, told := range []*Deleted{
		{Gone: []Mark{{Hash: f.Hash, Mark: 1}}},
		{Gone: []Mark{{Hash: f.Hash, Mark: 2}}},
		{Going: []string{f.Hash}},
		{Gone: []Mark{{Hash: f.Hash, Mark: 3}}},
	} {
		h.up.lose(told)
		if again := h.up.uploadedAgain([]File{f}); !slices.Equal(again, told.Gone) {
			t.Fatalf("told %v, says %v", told, again)
		}
	}
}
