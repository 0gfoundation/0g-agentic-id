package dataplane

import (
	"encoding/json"
	"testing"
)

func TestPointer_ParsesV1AndV2(t *testing.T) {
	const fallback = "https://indexer.fallback"
	for _, c := range []struct {
		name string
		raw  string
		v2   bool
		at   Location
	}{
		{"v1 with indexer", `{"root_hash":"0xab","indexer":"https://indexer.old","size":3}`, false, Location{Indexer: "https://indexer.old"}},
		{"v1 without indexer", `{"root_hash":"0xab","size":3}`, false, Location{Indexer: fallback}},
		{"v1 empty indexer", `{"root_hash":"0xab","indexer":"","size":3}`, false, Location{Indexer: fallback}},
		{"v2", `{"root_hash":"0xcd","indexer":"https://relayer.example","size":3,"storage":"0g-storage-v2"}`, true, Location{Indexer: fallback, Relayer: "https://relayer.example"}},
		{"unknown storage reads as v1", `{"root_hash":"0xcd","indexer":"https://indexer.other","size":3,"storage":"0g-storage-v9"}`, false, Location{Indexer: "https://indexer.other"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var p Pointer
			if err := json.Unmarshal([]byte(c.raw), &p); err != nil {
				t.Fatal(err)
			}
			if p.V2() != c.v2 {
				t.Errorf("V2() = %v, want %v", p.V2(), c.v2)
			}
			if got := p.Location(fallback); got != c.at {
				t.Errorf("Location = %+v, want %+v", got, c.at)
			}
		})
	}
}

func TestPointer_MarshalsV1AsBeforeAndV2WithItsTag(t *testing.T) {
	v1, _ := json.Marshal(Pointer{RootHash: "0xab", Indexer: "https://indexer.example", Size: 3})
	if want := `{"root_hash":"0xab","indexer":"https://indexer.example","size":3}`; string(v1) != want {
		t.Errorf("v1 pointer = %s, want %s", v1, want)
	}
	v2, _ := json.Marshal(Pointer{RootHash: "0xcd", Indexer: "https://relayer.example", Size: 3, Storage: StorageV2})
	if want := `{"root_hash":"0xcd","indexer":"https://relayer.example","size":3,"storage":"0g-storage-v2"}`; string(v2) != want {
		t.Errorf("v2 pointer = %s, want %s", v2, want)
	}
}
