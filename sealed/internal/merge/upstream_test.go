package merge

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func h32(b byte) [32]byte {
	var h [32]byte
	h[0], h[31] = b, b
	return h
}

func TestRecordRoundTrip(t *testing.T) {
	merged := []MergedItem{{Role: "framework", DataHash: hashHex(h32(1))}, {Role: "skills/", DataHash: hashHex(h32(2))}}
	r := NewRecord(big.NewInt(5), merged, 1234, "", nil)
	b, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"source_agent_id":"5","merged":[{"role":"framework","data_hash":"` + hashHex(h32(1)) +
		`"},{"role":"skills/","data_hash":"` + hashHex(h32(2)) + `"}],"block":1234}`
	if string(b) != want {
		t.Fatalf("encoded\n%s\nwant\n%s", b, want)
	}
	back, err := DecodeRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	if back.SourceAgentID != "5" || back.Block != 1234 || len(back.Merged) != 2 || back.Merged[1] != merged[1] {
		t.Fatalf("decoded %+v", back)
	}
	// An empty list encodes as [], not null.
	b, err = NewRecord(big.NewInt(9), nil, 0, "", nil).Encode()
	if err != nil || !strings.Contains(string(b), `"merged":[]`) {
		t.Fatalf("empty: %s, %v", b, err)
	}
}

func TestDecodeRecordRefuses(t *testing.T) {
	good := hashHex(h32(1))
	for name, in := range map[string]string{
		"not json":        `{`,
		"version":         `{"v":2,"source_agent_id":"5","merged":[],"block":1}`,
		"hex source":      `{"v":1,"source_agent_id":"0x5","merged":[],"block":1}`,
		"zero source":     `{"v":1,"source_agent_id":"0","merged":[],"block":1}`,
		"leading zero":    `{"v":1,"source_agent_id":"05","merged":[],"block":1}`,
		"no role":         `{"v":1,"source_agent_id":"5","merged":[{"role":"","data_hash":"` + good + `"}],"block":1}`,
		"short hash":      `{"v":1,"source_agent_id":"5","merged":[{"role":"x","data_hash":"0x01"}],"block":1}`,
		"unprefixed hash": `{"v":1,"source_agent_id":"5","merged":[{"role":"x","data_hash":"` + good[2:] + `"}],"block":1}`,
	} {
		if _, err := DecodeRecord([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The digest is keccak256 over the 32-byte hashes concatenated in order.
func TestDigest(t *testing.T) {
	a, b := h32(1), h32(2)
	want := crypto.Keccak256(append(append([]byte{}, a[:]...), b[:]...))
	got := Digest([][32]byte{a, b})
	if !bytes.Equal(got[:], want) {
		t.Fatalf("digest %x, want %x", got, want)
	}
	if DigestHex([][32]byte{a, b}) != "0x"+hex.EncodeToString(want) {
		t.Fatal("DigestHex")
	}
	// Fixed vector shared with the SDK (sdk/typescript upstreamDigest test).
	if DigestHex([][32]byte{a, b}) != "0x28faffb31be2af2ee4492554f3173df559d1e66aab67b77d0b87c31d0c479b6f" {
		t.Fatal("DigestHex differs from the vector the SDK pins")
	}
	if Digest([][32]byte{b, a}) == got {
		t.Fatal("order does not matter to the digest")
	}
	empty := Digest(nil)
	if !bytes.Equal(empty[:], crypto.Keccak256(nil)) {
		t.Fatal("empty digest")
	}
}

// The record's commit carries the source and the digest its description
// names.
func TestRecordCommit(t *testing.T) {
	// The digest covers the tracked roles only: the framework is left out.
	merged := []MergedItem{{Role: leafRole, DataHash: hashHex(h32(3))}, {Role: "framework", DataHash: hashHex(h32(5))}, {Role: "memory/", DataHash: hashHex(h32(4))}}
	up, err := NewRecord(big.NewInt(77), merged, 9, "", nil).Commit()
	if err != nil {
		t.Fatal(err)
	}
	if up.Source != "77" || up.Digest != DigestHex([][32]byte{h32(3), h32(4)}) {
		t.Fatalf("commit %+v", up)
	}
	if r, err := DecodeRecord(up.Plaintext); err != nil || r.Block != 9 {
		t.Fatalf("plaintext %s, %v", up.Plaintext, err)
	}
}

// The mint block is the earliest block at which the token exists.
func TestFindMintBlock(t *testing.T) {
	for _, tc := range []struct{ mint, head uint64 }{{0, 0}, {0, 10}, {7, 7}, {1, 2}, {123456, 9_000_000}, {9_000_000, 9_000_000}} {
		calls := 0
		got, err := FindMintBlock(context.Background(), tc.head, func(_ context.Context, b uint64) (bool, error) {
			calls++
			return b >= tc.mint, nil
		})
		if err != nil || got != tc.mint {
			t.Errorf("mint %d head %d: got %d, %v", tc.mint, tc.head, got, err)
		}
		if calls > 70 {
			t.Errorf("mint %d head %d: %d calls", tc.mint, tc.head, calls)
		}
	}
	if _, err := FindMintBlock(context.Background(), 10, func(context.Context, uint64) (bool, error) { return false, nil }); err == nil {
		t.Fatal("a token that does not exist at head was found")
	}
	boom := errors.New("missing trie node")
	_, err := FindMintBlock(context.Background(), 100, func(_ context.Context, b uint64) (bool, error) {
		if b < 100 {
			return false, boom
		}
		return true, nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the read error", err)
	}
}

// A record keeps its merge id and the units left for the owner; a unit of a
// role the merge never takes, a path that does not fit its role, or a base
// that is not a dataHash is refused.
func TestRecord_DeferredUnits(t *testing.T) {
	h := "0x" + strings.Repeat("ab", 32)
	left := []DeferredUnit{{Role: leafRole, Base: h}, {Role: "memory/", Path: "a.md"}, {Role: "skills/", Path: "s/", NoBase: true}}
	r := NewRecord(big.NewInt(5), nil, 7, "m1", left)
	b, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeRecord(b)
	if err != nil || back.MergeID != "m1" || len(back.Deferred) != 3 || back.Deferred[0] != left[0] || back.Deferred[2] != left[2] {
		t.Fatalf("decoded %+v, %v", back, err)
	}
	up, err := r.Commit()
	if err != nil || up.Merge != "m1" || up.Deferred != 3 {
		t.Fatalf("commit %+v, %v", up, err)
	}
	// A record without them decodes with none.
	if r, err := DecodeRecord([]byte(`{"v":1,"source_agent_id":"5","merged":[],"block":1}`)); err != nil || r.MergeID != "" || r.Deferred != nil {
		t.Fatalf("old record %+v, %v", r, err)
	}
	for _, bad := range []DeferredUnit{
		{Role: "framework", Path: ""},
		{Role: leafRole, Path: "x"},
		{Role: "memory/", Path: ""},
		{Role: "memory/", Path: "a.md", Base: "0x12"},
		{Role: "memory/", Path: "a.md", Base: h, NoBase: true},
	} {
		if _, err := NewRecord(big.NewInt(5), nil, 7, "m1", []DeferredUnit{bad}).Encode(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
