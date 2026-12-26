package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

type node struct {
	mu     sync.Mutex
	client *Client
	head   uint64
	calls  int
	asked  []uint64
	at     map[uint64][]IntelligentData
	keys   map[uint64][][]byte
	ahead  uint64
	sent   string
	mined  bool
	fails  map[string]int
	hangs  chan struct{}
}

func (n *node) entries(block uint64) ([]IntelligentData, [][]byte) {
	for b := block; b > 0; b-- {
		if v, ok := n.at[b]; ok {
			return v, n.keys[b]
		}
	}
	return nil, nil
}

func (n *node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	n.calls++
	n.head += n.ahead
	var result any
	fail := ""
	method := req.Method
	if n.fails[method] > 0 {
		n.fails[method]--
		method, fail = "", "upstream request timeout"
	}
	if n.hangs != nil && method == "eth_call" {
		hangs := n.hangs
		n.hangs = nil
		n.mu.Unlock()
		<-hangs
		n.mu.Lock()
	}
	switch method {
	case "eth_chainId":
		result = "0x40da"
	case "eth_blockNumber":
		result = "0x" + strconv.FormatUint(n.head, 16)
	case "eth_gasPrice", "eth_estimateGas", "eth_getTransactionCount":
		result = "0x1"
	case "eth_sendRawTransaction":
		switch n.sent {
		case "":
			result = common.Hash{1}
		case "cut":
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		default:
			fail = n.sent
		}
	case "eth_getTransactionReceipt":
		if n.mined {
			result = map[string]any{"transactionHash": common.Hash{1}, "blockNumber": "0x" + strconv.FormatUint(n.head, 16), "blockHash": common.Hash{1}, "transactionIndex": "0x0", "status": "0x1",
				"gasUsed": "0x1", "cumulativeGasUsed": "0x1", "logs": []any{}, "logsBloom": "0x" + strings.Repeat("0", 512), "type": "0x0", "effectiveGasPrice": "0x1"}
		}
	case "eth_call":
		var call struct{ Input, Data string }
		_ = json.Unmarshal(req.Params[0], &call)
		var tag string
		_ = json.Unmarshal(req.Params[1], &tag)
		block, err := strconv.ParseUint(strings.TrimPrefix(tag, "0x"), 16, 64)
		if err != nil || block > n.head {
			fail = "header not found"
			break
		}
		n.asked = append(n.asked, block)
		raw, _ := hex.DecodeString(strings.TrimPrefix(call.Input+call.Data, "0x"))
		m, _ := n.client.abi.MethodById(raw[:4])
		entries, keys := n.entries(block)
		var out []byte
		switch m.Name {
		case "sealedKeysOf":
			out, _ = m.Outputs.Pack(keys)
		case "ownerOf":
			out, _ = m.Outputs.Pack(common.BigToAddress(new(big.Int).SetUint64(block)))
		default:
			out, _ = m.Outputs.Pack(entries)
		}
		result = "0x" + hex.EncodeToString(out)
	}
	answer := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}
	if fail != "" {
		answer = map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": fail}}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func atNode(t *testing.T) *node {
	t.Helper()
	pause := ReadPause
	ReadPause = time.Millisecond
	t.Cleanup(func() { ReadPause = pause })
	v := func(b byte) ([]IntelligentData, [][]byte) {
		return []IntelligentData{{DataDescription: fmt.Sprint(b), DataHash: [32]byte{b}}}, [][]byte{{b}}
	}
	n := &node{head: 100, at: map[uint64][]IntelligentData{}, keys: map[uint64][][]byte{}}
	n.at[50], n.keys[50] = v(1)
	n.at[100], n.keys[100] = v(2)
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	c, err := Dial(context.Background(), srv.URL, "0x00000000000000000000000000000000000000A9")
	if err != nil {
		t.Fatal(err)
	}
	n.client = c
	return n
}

var agent = big.NewInt(42)

func TestReads_NeverGoBack(t *testing.T) {
	n := atNode(t)
	ctx := context.Background()
	got, err := n.client.IntelligentDatasOf(ctx, agent)
	if err != nil || got[0].DataHash != ([32]byte{2}) || n.client.Floor() != 100 {
		t.Fatalf("%v, %v, floor %d", got, err, n.client.Floor())
	}
	n.head = 99
	for name, read := range map[string]func() error{
		"entries": func() error { _, err := n.client.IntelligentDatasOf(ctx, agent); return err },
		"keys":    func() error { _, err := n.client.SealedKeysOf(ctx, agent); return err },
		"both":    func() error { _, _, err := n.client.StateOf(ctx, agent); return err },
	} {
		if err := read(); !errors.Is(err, ErrBehind) {
			t.Fatalf("%s from a node behind: %v", name, err)
		}
	}
	n.head, n.ahead = 98, 1
	if got, err = n.client.IntelligentDatasOf(ctx, agent); err != nil || got[0].DataHash != ([32]byte{2}) {
		t.Fatalf("a node that catches up: %v, %v", got, err)
	}
	n.ahead, n.head = 0, 130
	if _, err = n.client.IntelligentDatasOf(ctx, agent); err != nil || n.client.Floor() != 100 {
		t.Fatalf("the same version raises the floor to %d, %v", n.client.Floor(), err)
	}
	n.client.NotBefore(120)
	n.client.NotBefore(110)
	if n.client.Floor() != 120 {
		t.Fatalf("floor %d", n.client.Floor())
	}
	for _, block := range n.asked {
		if block < 98 {
			t.Fatalf("read at block %d", block)
		}
	}
}

func TestReads_ABootIsPatient(t *testing.T) {
	n := atNode(t)
	n.client.NotBefore(100)
	n.head, n.ahead = 80, 1
	if _, err := n.client.IntelligentDatasOf(context.Background(), agent); !errors.Is(err, ErrBehind) {
		t.Fatalf("err = %v", err)
	}
	n.head = 80
	n.client.BePatient(true)
	if _, err := n.client.IntelligentDatasOf(context.Background(), agent); err != nil {
		t.Fatal(err)
	}
	n.client.BePatient(false)
	n.head = 80
	if _, err := n.client.IntelligentDatasOf(context.Background(), agent); !errors.Is(err, ErrBehind) {
		t.Fatalf("still patient: %v", err)
	}
}

func TestReads_ABlockNumberThatFailsIsAskedForAgain(t *testing.T) {
	n := atNode(t)
	for _, c := range []struct {
		fails   int
		patient bool
		ok      bool
	}{{1, false, true}, {readTries - 1, false, true}, {readTries, false, false}, {patientFor - 1, true, true}, {patientFor, true, false}} {
		n.fails = map[string]int{"eth_blockNumber": c.fails}
		n.client.BePatient(c.patient)
		_, err := n.client.IntelligentDatasOf(context.Background(), agent)
		if c.ok != (err == nil) || err != nil && !strings.Contains(err.Error(), "block number: upstream request timeout") {
			t.Fatalf("%+v: %v", c, err)
		}
	}
	n.fails = map[string]int{"eth_blockNumber": 1000}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := n.client.IntelligentDatasOf(ctx, agent); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "block number") {
		t.Fatalf("err = %v", err)
	}
}

func TestOwnerAtHead_IsReadAsPatientlyAsTheEntries(t *testing.T) {
	n := atNode(t)
	n.client.NotBefore(100)
	n.head, n.ahead = 97, 1
	n.fails = map[string]int{"eth_call": 1}
	owner, err := n.client.OwnerAtHead(context.Background(), agent)
	if err != nil || owner.Big().Uint64() < 100 {
		t.Fatalf("owner as of block %d, %v", owner.Big(), err)
	}
	n.head, n.ahead = 90, 0
	if _, err := n.client.OwnerAtHead(context.Background(), agent); !errors.Is(err, ErrBehind) {
		t.Fatalf("err = %v", err)
	}
}

func TestDialPatiently(t *testing.T) {
	n := atNode(t)
	srv := httptest.NewServer(n)
	defer srv.Close()
	for fails, ok := range map[int]bool{patientFor - 1: true, patientFor: false} {
		n.fails = map[string]int{"eth_chainId": fails}
		c, err := DialPatiently(context.Background(), srv.URL, "0x00000000000000000000000000000000000000A9")
		if ok != (err == nil) || ok && c.ChainID().Uint64() != 0x40da {
			t.Fatalf("%d failures: %v", fails, err)
		}
	}
	n.fails = map[string]int{"eth_chainId": 1000}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := DialPatiently(ctx, srv.URL, "0x00000000000000000000000000000000000000A9"); err == nil {
		t.Fatal("no error")
	}
}

func TestReads_ACallThatIsNeverAnsweredEnds(t *testing.T) {
	limit := oneCall
	oneCall = 100 * time.Millisecond
	t.Cleanup(func() { oneCall = limit })
	n := atNode(t)
	never := make(chan struct{})
	defer close(never)
	n.hangs = never
	ended := make(chan error, 1)
	go func() {
		_, err := n.client.IntelligentDatasOf(context.Background(), agent)
		ended <- err
	}()
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("not asked again: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("waits for ever")
	}
}

func TestReads_EntriesAndKeysAreOfOneBlock(t *testing.T) {
	n := atNode(t)
	n.head, n.ahead = 98, 1
	entries, keys, err := n.client.StateOf(context.Background(), agent)
	if err != nil || len(entries) != 1 || entries[0].DataHash[0] != keys[0][0] {
		t.Fatalf("%v with %v, %v", entries, keys, err)
	}
	if len(n.asked) != 2 || n.asked[0] != n.asked[1] {
		t.Fatalf("read at %v", n.asked)
	}
	n.keys[100] = nil
	n.ahead, n.head = 0, 100
	if _, _, err = n.client.StateOf(context.Background(), agent); err == nil {
		t.Fatal("an entry without a key")
	}
}

func TestWaitForFloor(t *testing.T) {
	n := atNode(t)
	n.client.NotBefore(110)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := n.client.WaitForFloor(ctx); !errors.Is(err, ErrBehind) {
		t.Fatalf("err = %v", err)
	}
	n.ahead = 2
	if err := n.client.WaitForFloor(context.Background()); err != nil || n.head < 110 {
		t.Fatalf("at %d: %v", n.head, err)
	}
}

func TestUpdate_WhatMayStillBeMinedIsSaidToBe(t *testing.T) {
	key, _ := crypto.GenerateKey()
	for _, c := range []struct {
		sent  string
		mined bool
		may   bool
	}{{sent: "nonce too low"}, {sent: "insufficient funds for gas * price + value"}, {sent: "already known", may: true}, {sent: "cut", may: true}, {may: true}, {mined: true}} {
		n := atNode(t)
		n.sent, n.mined = c.sent, c.mined
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := n.client.Update(ctx, agent, n.at[100], n.keys[100], crypto.FromECDSA(key))
		cancel()
		if c.mined != (err == nil) || errors.Is(err, ErrMayLand) != c.may || c.sent != "" && c.sent != "cut" && !strings.Contains(err.Error(), c.sent) {
			t.Fatalf("%+v: %v", c, err)
		}
		if c.mined && n.client.Floor() != n.head {
			t.Fatalf("the next read may be older than the own update: floor %d", n.client.Floor())
		}
	}
}
