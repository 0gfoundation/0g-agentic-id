package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain/chaintest"
)

type world struct {
	mu          sync.Mutex
	head        uint64
	grows       bool
	minted      uint64
	noBatch     bool
	noMulticall bool
	noRegistry  bool
	noValidator bool
	oneKeyShort bool
	requests    int
	alone       int
}

var (
	aSeal     = [32]byte{7}
	registry  = common.HexToAddress("0x00000000000000000000000000000000000000D4")
	validator = common.HexToAddress(stubValidator)
	own       = common.HexToAddress(stubIdentity)
)

func (w *world) version(block uint64) byte { return byte(block % 200) }

func (w *world) answer(to common.Address, data []byte, block uint64) (out []byte, ok bool) {
	a := parsed(AgenticIDABI)
	pad := func(b []byte) []byte { return common.LeftPadBytes(b, 32) }
	sel := hex.EncodeToString(data[:4])
	switch {
	case to == multicallAt:
		if w.noMulticall {
			return nil, true
		}
		return chaintest.Answer(data, block, func(to common.Address, data []byte) ([]byte, bool) { return w.answer(to, data, block) })
	case to == own && sel == hex.EncodeToString(trustRegistrySelector):
		if w.noRegistry {
			return nil, false
		}
		return pad(registry[:]), true
	case to == registry && sel == hex.EncodeToString(listedSelector):
		kind := [32]byte(data[4:36])
		n := byte(1)
		if kind == [32]byte(KindHarness) {
			n = 2
		}
		out = append(pad([]byte{32}), pad([]byte{2})...)
		return append(append(out, common.RightPadBytes([]byte{n, w.version(block)}, 32)...), common.RightPadBytes([]byte{n, 99}, 32)...), true
	case to == validator && sel == hex.EncodeToString(getIdentityRegistrySelector):
		if w.noValidator {
			return nil, true
		}
		return pad(own[:]), true
	case to != own:
		return nil, true
	}
	m, err := a.MethodById(data[:4])
	if err != nil {
		return nil, false
	}
	v := w.version(block)
	switch m.Name {
	case "getAgentIdBySealId":
		if block < w.minted {
			return pad(nil), true
		}
		return pad([]byte{45}), true
	case "sealedKeysOf":
		keys := [][]byte{{v}, {v, v}}
		if w.oneKeyShort {
			keys = keys[:1]
		}
		out, err = m.Outputs.Pack(keys)
	case "intelligentDatasOf":
		out, err = m.Outputs.Pack([]IntelligentData{{DataDescription: fmt.Sprint(v), DataHash: [32]byte{v}}, {DataDescription: "b", DataHash: [32]byte{v, v}}})
	case "ownerOf":
		out, err = m.Outputs.Pack(common.BytesToAddress([]byte{v}))
	default:
		return nil, false
	}
	return out, err == nil
}

func (w *world) one(raw json.RawMessage) map[string]any {
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(raw, &req)
	said := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	no := func(code int, m string) map[string]any {
		said["error"] = map[string]any{"code": code, "message": m}
		return said
	}
	if w.grows {
		w.head++
	}
	switch req.Method {
	case "eth_chainId":
		said["result"] = "0x40da"
	case "eth_blockNumber":
		said["result"] = "0x" + strconv.FormatUint(w.head, 16)
	case "eth_getCode":
		var at common.Address
		_ = json.Unmarshal(req.Params[0], &at)
		said["result"] = "0x60"
		if at == validator && w.noValidator {
			said["result"] = "0x"
		}
	case "eth_call":
		var call struct {
			To          common.Address
			Input, Data string
		}
		_ = json.Unmarshal(req.Params[0], &call)
		var tag string
		_ = json.Unmarshal(req.Params[1], &tag)
		block := w.head
		if tag != "latest" {
			block, _ = strconv.ParseUint(strings.TrimPrefix(tag, "0x"), 16, 64)
		}
		in := call.Input
		if in == "" {
			in = call.Data
		}
		data, _ := hex.DecodeString(strings.TrimPrefix(in, "0x"))
		if call.To != multicallAt {
			w.alone++
		}
		out, ok := w.answer(call.To, data, block)
		if !ok {
			return no(3, "execution reverted")
		}
		said["result"] = "0x" + hex.EncodeToString(out)
	default:
		return no(-32601, "method not found")
	}
	return said
}

func (w *world) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.requests++
	body, _ := io.ReadAll(r.Body)
	var many []json.RawMessage
	if json.Unmarshal(body, &many) != nil {
		_ = json.NewEncoder(rw).Encode(w.one(body))
		return
	}
	if w.noBatch {
		_ = json.NewEncoder(rw).Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "no batches"}})
		return
	}
	said := make([]map[string]any, len(many))
	for i, m := range many {
		said[i] = w.one(m)
	}
	_ = json.NewEncoder(rw).Encode(said)
}

func (w *world) open(t *testing.T) (*Client, View, error) {
	t.Helper()
	srv := httptest.NewServer(w)
	t.Cleanup(srv.Close)
	c, v, err := Open(context.Background(), srv.URL, stubIdentity, Subject{Seal: aSeal, Validator: validator})
	if c != nil {
		t.Cleanup(c.Close)
	}
	return c, v, err
}

func (w *world) check(t *testing.T, c *Client, v View) {
	t.Helper()
	b := w.version(v.Block)
	if c.ChainID().Int64() != 16602 || v.AgentID.Int64() != 45 || v.Identity != own || v.Unproven != nil || v.Unlisted != nil {
		t.Fatalf("chain %s, view %+v", c.ChainID(), v)
	}
	if len(v.Entries) != 2 || len(v.Keys) != 2 || v.Entries[0].DataHash != [32]byte{b} || v.Keys[1][0] != b || v.Owner != common.BytesToAddress([]byte{b}) {
		t.Fatalf("not all of block %d (%d): %+v", v.Block, b, v)
	}
	if v.Sealed[0] != [32]byte{1, b} || v.Harness[0] != [32]byte{2, b} {
		t.Fatalf("the lists are of another block than %d: %x %x", v.Block, v.Sealed, v.Harness)
	}
}

func TestOpen_ReadsEverythingOfOneBlockInTwoRequests(t *testing.T) {
	w := &world{head: 100, grows: true}
	c, v, err := w.open(t)
	if err != nil {
		t.Fatal(err)
	}
	w.check(t, c, v)
	if w.requests != 2 || w.alone != 0 {
		t.Fatalf("%d requests, %d single calls", w.requests, w.alone)
	}
	if c.Floor() != v.Block {
		t.Fatalf("the floor is %d after a view of block %d", c.Floor(), v.Block)
	}
}

func TestOpen_AsksOneByOneWhereItCannotAskAtOnce(t *testing.T) {
	for name, w := range map[string]*world{
		"no batches":            {head: 100, noBatch: true},
		"no multicall contract": {head: 100, noMulticall: true},
		"neither":               {head: 100, noBatch: true, noMulticall: true},
	} {
		t.Run(name, func(t *testing.T) {
			c, v, err := w.open(t)
			if err != nil {
				t.Fatal(err)
			}
			w.check(t, c, v)
			if w.alone == 0 {
				t.Fatal("nothing was asked alone")
			}
		})
	}
}

func TestLook_SeesTheMintAndANewerBlock(t *testing.T) {
	w := &world{head: 100, minted: 102}
	c, v, err := w.open(t)
	if err != nil || v.Minted() || len(v.Sealed) != 2 || v.Block != 100 {
		t.Fatalf("%+v %v", v, err)
	}
	w.head = 103
	v, err = c.Look(context.Background(), Subject{Seal: aSeal, Validator: validator})
	if err != nil || v.Block != 103 {
		t.Fatalf("%+v %v", v, err)
	}
	w.check(t, c, v)
	if w.alone != 0 {
		t.Fatalf("%d single calls", w.alone)
	}
}

func TestView_KeepsWhatItCouldReadWhenAPartIsMissing(t *testing.T) {
	for _, at := range []bool{false, true} {
		w := &world{head: 100, noRegistry: true, noMulticall: at}
		_, v, err := w.open(t)
		if err != nil || v.Unlisted == nil || len(v.Entries) != 2 || v.Unproven != nil {
			t.Fatalf("no registry (alone %v): %+v %v", at, v, err)
		}
		if _, err := v.Versions(context.Background(), [32]byte(KindHarness)); err == nil {
			t.Fatal("an unreadable list was handed out")
		}
		if ok, err := v.Listed(context.Background(), [32]byte(KindSealed), [32]byte{1, 99}); ok || err == nil {
			t.Fatalf("listed %v %v on an unreadable list", ok, err)
		}
		w = &world{head: 100, noValidator: true, noMulticall: at}
		if _, v, err = w.open(t); err != nil || v.Unproven == nil || len(v.Sealed) != 2 {
			t.Fatalf("no validator (alone %v): %+v %v", at, v, err)
		}
	}
}

func TestOpen_RefusesEntriesWithoutTheirKeys(t *testing.T) {
	for _, at := range []bool{false, true} {
		if _, _, err := (&world{head: 100, oneKeyShort: true, noMulticall: at}).open(t); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("alone %v: %v", at, err)
		}
	}
}

func TestView_AnswersLikeTheRegistry(t *testing.T) {
	v := View{Sealed: [][32]byte{{1}, {2}}, Harness: [][32]byte{{3}}}
	ctx := context.Background()
	if last, _ := v.Latest(ctx, [32]byte(KindSealed)); last != [32]byte{2} {
		t.Fatalf("latest %x", last)
	}
	if last, err := (View{}).Latest(ctx, [32]byte(KindSealed)); last != [32]byte{} || err != nil {
		t.Fatalf("latest of an empty list: %x %v", last, err)
	}
	if ok, _ := v.Listed(ctx, [32]byte(KindSealed), [32]byte{3}); ok {
		t.Fatal("a harness package passes for a sealed")
	}
	if ok, _ := v.Listed(ctx, [32]byte(KindHarness), [32]byte{3}); !ok {
		t.Fatal("a listed package is not found")
	}
	if _, err := v.Versions(ctx, [32]byte{9}); err == nil {
		t.Fatal("a kind the view does not hold was answered")
	}
}

func TestView_KnowsItsOwnerForAMoment(t *testing.T) {
	v := View{At: time.Now(), AgentID: big.NewInt(7), Owner: common.Address{7}}
	if owner, ok := v.FreshOwner(time.Second); !ok || owner != v.Owner {
		t.Fatalf("%v %v", owner, ok)
	}
	v.At = v.At.Add(-2 * time.Second)
	if _, ok := v.FreshOwner(time.Second); ok {
		t.Fatal("an old view answers for the owner")
	}
	if _, ok := (View{At: time.Now()}).FreshOwner(time.Second); ok {
		t.Fatal("nobody owns what is not minted")
	}
}
