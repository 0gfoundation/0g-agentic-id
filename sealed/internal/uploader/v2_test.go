package uploader

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/state"
)

const testRelayer = "https://relayer.example"

func pointersOnChain(t *testing.T, h *uploadHarness) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, e := range h.chain.entries {
		var d struct {
			Role       string          `json:"role"`
			StoragePtr json.RawMessage `json:"storage_ptr"`
		}
		if err := json.Unmarshal([]byte(e.DataDescription), &d); err != nil {
			t.Fatal(err)
		}
		out[d.Role] = string(d.StoragePtr)
		var p dataplane.Pointer
		if err := json.Unmarshal(d.StoragePtr, &p); err != nil {
			t.Fatal(err)
		}
		if p.RootHash != "0x"+hex.EncodeToString(e.DataHash[:]) {
			t.Errorf("%s: root_hash %s, dataHash 0x%x", d.Role, p.RootHash, e.DataHash)
		}
	}
	return out
}

func commitBoth(t *testing.T, v2 bool) (*uploadHarness, map[string]string) {
	t.Helper()
	h := newHarness(t, []framework.RoleSpec{
		{Name: "APPEND_SYSTEM.md", Shape: framework.Leaf},
		{Name: "skills/", Shape: framework.DirectoryManifest},
	})
	if v2 {
		h.up.useV2(dataplane.V2{Relayer: testRelayer})
	}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	h.stubManifestRole(t, "skills/", map[string][]byte{"a/": []byte("a1")})
	if err := h.up.Apply(context.Background(), h.plaintexts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return h, pointersOnChain(t, h)
}

func TestApply_V1PointerKeepsItsShape(t *testing.T) {
	h, ptrs := commitBoth(t, false)
	for _, e := range h.chain.entries {
		role := roleOf(e.DataDescription)
		want := fmt.Sprintf(`{"root_hash":"0x%x","indexer":"https://indexer.example","size":`, e.DataHash)
		if !strings.HasPrefix(ptrs[role], want) || strings.Contains(ptrs[role], "storage") {
			t.Errorf("%s pointer = %s, want the v1 shape %s<size>}", role, ptrs[role], want)
		}
	}
}

func TestApply_V2PointerNamesTheRelayerAndStorage(t *testing.T) {
	h, ptrs := commitBoth(t, true)
	if len(h.chain.entries) != 2 {
		t.Fatalf("%d entries on chain", len(h.chain.entries))
	}
	for _, e := range h.chain.entries {
		role := roleOf(e.DataDescription)
		var p dataplane.Pointer
		_ = json.Unmarshal([]byte(ptrs[role]), &p)
		want := fmt.Sprintf(`{"root_hash":"0x%x","indexer":"%s","size":%d,"storage":"0g-storage-v2"}`, e.DataHash, testRelayer, p.Size)
		if ptrs[role] != want {
			t.Errorf("%s pointer = %s, want %s", role, ptrs[role], want)
		}
		if p.Size <= 0 {
			t.Errorf("%s pointer has no size", role)
		}
	}
}

func TestCommitFunds_V2CountsOnlyTheUpdate(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{{Name: "framework", Shape: framework.Leaf}})
	price := big.NewInt(2000_000_000_000)
	fc := &fundsChain{mockChain: h.chain, balance: big.NewInt(1), price: price}
	h.with(t, h.storage, fc)
	h.up.useV2(dataplane.V2{Relayer: testRelayer})
	f, err := h.up.CommitFunds(context.Background(), CommitPlan{Uploads: 3, Entries: 6, Send: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := new(big.Int).Mul(price, big.NewInt(UpdateGasFor(6))); f.Need.Cmp(want) != 0 {
		t.Errorf("need %s; want the update's gas alone, %s", f.Need, want)
	}
	f, _ = h.up.CommitFunds(context.Background(), CommitPlan{Uploads: 3})
	if f.Need.Sign() != 0 {
		t.Errorf("uploads without a transaction need %s under v2; want 0", f.Need)
	}
}

func TestFundsFor_V2UploadNeedsNoGas(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{{Name: "framework", Shape: framework.Leaf}})
	fc := &fundsChain{mockChain: h.chain, balance: big.NewInt(0), price: big.NewInt(2000_000_000_000)}
	h.with(t, h.storage, fc)
	h.up.useV2(dataplane.V2{Relayer: testRelayer})
	f, err := h.up.FundsFor(context.Background(), errors.New("uploader.Apply: upload framework: 0g-storage upload: relayclient: 402 ACCOUNT no_funds"))
	if err != nil {
		t.Fatal(err)
	}
	if f.Need.Sign() != 0 || f.Short() {
		t.Errorf("a failed v2 upload needs %s (short %v); want no gas", f.Need, f.Short())
	}
	f, _ = h.up.FundsFor(context.Background(), errors.New("uploader.Apply: chain.Update: execution reverted"))
	if f.Need.Cmp(new(big.Int).Mul(fc.price, big.NewInt(UpdateGas))) != 0 {
		t.Errorf("a failed update needs %s; want an update's gas", f.Need)
	}
}

func TestNew_UsesV2WhenAdvertised(t *testing.T) {
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	v2 := &dataplane.V2{Relayer: testRelayer, ChainID: 16602, Payouts: common.HexToAddress("0x01"), Attestor: "https://attestor.example"}
	dataplane.UseV2(v2)
	t.Cleanup(func() { dataplane.UseV2(nil) })
	up, err := New(&mockAdapter{}, state.New(), nil, big.NewInt(1), crypto.FromECDSA(priv), "http://rpc", "http://indexer")
	if err != nil {
		t.Fatal(err)
	}
	ds := up.storage.(*dataplaneStorage)
	if ds.v2 == nil || *ds.v2 != *v2 || ds.indexerURL != "http://indexer" || !ds.signer.Equal(priv) {
		t.Fatalf("storage = %+v; want v2 uploads signed by the agent_seal key, v1 reads through the indexer", ds)
	}
	if up.indexerURL != testRelayer || up.storageTag != dataplane.StorageV2 || up.uploadsPayGas() {
		t.Fatalf("uploader records indexer %q storage %q", up.indexerURL, up.storageTag)
	}

	dataplane.UseV2(nil)
	up, _ = New(&mockAdapter{}, state.New(), nil, big.NewInt(1), crypto.FromECDSA(priv), "http://rpc", "http://indexer")
	if up.storage.(*dataplaneStorage).v2 != nil || up.indexerURL != "http://indexer" || up.storageTag != "" || !up.uploadsPayGas() {
		t.Fatal("without v2 advertised the uploader is not the v1 one")
	}
}

func TestApply_SwitchesToV2WhenTheSourceAdvertisesIt(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{{Name: "APPEND_SYSTEM.md", Shape: framework.Leaf}})
	var advertised *dataplane.V2
	asked := 0
	h.up.SetStorageSource(func(context.Context) *dataplane.V2 {
		asked++
		return advertised
	})
	commit := func(content string) string {
		t.Helper()
		h.stubLeafRole("APPEND_SYSTEM.md", []byte(content))
		if err := h.up.Apply(context.Background(), h.plaintexts()); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return pointersOnChain(t, h)["APPEND_SYSTEM.md"]
	}

	if p := commit("persona v1"); strings.Contains(p, "storage") || !strings.Contains(p, "https://indexer.example") || asked != 1 {
		t.Fatalf("v1 commit: pointer %s, source asked %d times", p, asked)
	}
	advertised = &dataplane.V2{Relayer: testRelayer}
	if p := commit("persona v2"); !strings.Contains(p, `"indexer":"`+testRelayer+`"`) || !strings.Contains(p, `"storage":"0g-storage-v2"`) || asked != 2 {
		t.Fatalf("after v2 appeared: pointer %s, source asked %d times", p, asked)
	}
	advertised = nil
	if p := commit("persona v3"); !strings.Contains(p, `"storage":"0g-storage-v2"`) || asked != 2 {
		t.Fatalf("v2 went back to v1: pointer %s, source asked %d times", p, asked)
	}
}

func TestPlanCommit_SwitchesBeforePricing(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{{Name: "framework", Shape: framework.Leaf}})
	h.up.SetStorageSource(func(context.Context) *dataplane.V2 { return &dataplane.V2{Relayer: testRelayer} })
	h.stubLeafRole("framework", []byte("x"))
	if _, err := h.up.PlanCommit(context.Background(), h.plaintexts(), nil); err != nil {
		t.Fatal(err)
	}
	if h.up.uploadsPayGas() {
		t.Fatal("PlanCommit priced a commit on v1 although the source advertises v2")
	}
}

func TestDataplaneStorage_SwitchesItsUploads(t *testing.T) {
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dataplane.UseV2(nil)
	up, err := New(&mockAdapter{}, state.New(), nil, big.NewInt(1), crypto.FromECDSA(priv), "http://rpc", "http://indexer")
	if err != nil {
		t.Fatal(err)
	}
	v2 := dataplane.V2{Relayer: testRelayer, ChainID: 16602}
	up.SetStorageSource(func(context.Context) *dataplane.V2 { return &v2 })
	up.refreshStorage(context.Background())
	ds := up.storage.(*dataplaneStorage)
	if ds.v2 == nil || *ds.v2 != v2 || up.indexerURL != testRelayer || up.storageTag != dataplane.StorageV2 {
		t.Fatalf("after the switch: storage v2 %+v, indexer %q, storage %q", ds.v2, up.indexerURL, up.storageTag)
	}
}
