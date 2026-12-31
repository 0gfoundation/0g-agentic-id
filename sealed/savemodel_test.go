package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math/big"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	_ "unsafe"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/datahash"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/chain"
	"seal-verify/internal/chain/chaintest"
	"seal-verify/internal/commit"
	"seal-verify/internal/config"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/manifest"
	"seal-verify/internal/privsep"
	"seal-verify/internal/report"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
)

var (
	modelWorlds = flag.Int("model.worlds", 150, "how many worlds the save model runs")
	modelSeed   = flag.Int64("model.seed", 0, "run this one world")
	modelFirst  = flag.Int64("model.first", 1, "the first world")
	modelSteps  = flag.Int("model.steps", 40, "steps of a world")
	modelBeside = flag.Int("model.beside", 40, "worlds whose attestor works beside the requests")
	modelLives  = flag.Int("model.lives", 60, "lives of a container on v1 that end with a reset")
)

const (
	modelContract = "0x00000000000000000000000000000000000000A1"
	modelChunk    = 256
	modelTooLarge = 1500
)

type modelVersion struct {
	block   uint64
	entries []chain.IntelligentData
	keys    [][]byte
}

type modelTx struct {
	hash    common.Hash
	nonce   uint64
	entries []chain.IntelligentData
	keys    [][]byte
}

type modelChain struct {
	mu       sync.Mutex
	abi      abi.ABI
	rnd      *rand.Rand
	versions []modelVersion
	head     uint64
	lag      uint64
	pool     []modelTx
	mined    map[common.Hash]uint64
	nonce    uint64
	slow     bool
	refuse   bool
	fails    map[string]int
	hangs    chan struct{}
}

func (c *modelChain) tip() modelVersion { return c.versions[len(c.versions)-1] }

func (c *modelChain) at(block uint64) modelVersion {
	v := c.versions[0]
	for _, x := range c.versions {
		if x.block <= block {
			v = x
		}
	}
	return v
}

func (c *modelChain) write(entries []chain.IntelligentData, keys [][]byte) uint64 {
	c.head += 1 + uint64(c.rnd.Intn(3))
	c.versions = append(c.versions, modelVersion{c.head, entries, keys})
	return c.head
}

func (c *modelChain) mine() {
	for _, tx := range c.pool {
		c.mined[tx.hash] = c.write(tx.entries, tx.keys)
		c.nonce++
	}
	c.pool = nil
}

func (c *modelChain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	var many []json.RawMessage
	if json.Unmarshal(body, &many) != nil {
		_ = json.NewEncoder(w).Encode(c.reply(body))
		return
	}
	said := make([]any, len(many))
	for i, one := range many {
		said[i] = c.reply(one)
	}
	_ = json.NewEncoder(w).Encode(said)
}

func (c *modelChain) reply(body []byte) any {
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(body, &req)
	c.mu.Lock()
	if hangs := c.hangs; hangs != nil && req.Method == "eth_call" {
		c.hangs = nil
		c.mu.Unlock()
		<-hangs
		c.mu.Lock()
	}
	result, fail := c.answer(req.Method, req.Params)
	c.mu.Unlock()
	out := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}
	if fail != "" {
		out = map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": fail}}
	}
	return out
}

func quantity(n uint64) string { return "0x" + strconv.FormatUint(n, 16) }

func (c *modelChain) failsNow(what string) bool {
	if c.fails[what] == 0 {
		return false
	}
	c.fails[what]--
	return true
}

func (c *modelChain) answer(method string, params []json.RawMessage) (any, string) {
	if c.failsNow(method) {
		return nil, "upstream request timeout"
	}
	head := c.head
	if c.lag > 0 && c.rnd.Intn(2) == 0 {
		head -= min(head-1, uint64(c.rnd.Int63n(int64(c.lag)+1)))
	}
	switch method {
	case "eth_chainId":
		return "0x40da", ""
	case "eth_blockNumber":
		return quantity(head), ""
	case "eth_gasPrice":
		return "0x1", ""
	case "eth_estimateGas":
		if c.refuse {
			return nil, "execution reverted"
		}
		return "0x186a0", ""
	case "eth_getBalance":
		return "0xffffffffffff", ""
	case "eth_getTransactionCount":
		return quantity(c.nonce + uint64(len(c.pool))), ""
	case "eth_sendRawTransaction":
		return c.send(params)
	case "eth_getTransactionReceipt":
		var h common.Hash
		_ = json.Unmarshal(params[0], &h)
		block, ok := c.mined[h]
		if !ok || block > head {
			return nil, ""
		}
		return map[string]any{"transactionHash": h, "blockNumber": quantity(block), "blockHash": common.Hash{1}, "transactionIndex": "0x0", "status": "0x1", "gasUsed": "0x1",
			"cumulativeGasUsed": "0x1", "logs": []any{}, "logsBloom": "0x" + strings.Repeat("0", 512), "type": "0x0", "effectiveGasPrice": "0x1"}, ""
	case "eth_call":
		return c.call(params, head)
	}
	return nil, "no such method " + method
}

func (c *modelChain) send(params []json.RawMessage) (any, string) {
	var raw string
	_ = json.Unmarshal(params[0], &raw)
	b, _ := hex.DecodeString(strings.TrimPrefix(raw, "0x"))
	var tx types.Transaction
	if err := tx.UnmarshalBinary(b); err != nil {
		return nil, err.Error()
	}
	in, err := c.abi.Methods["update"].Inputs.Unpack(tx.Data()[4:])
	if err != nil {
		return nil, err.Error()
	}
	t := modelTx{hash: tx.Hash(), nonce: tx.Nonce(), entries: *abi.ConvertType(in[1], new([]chain.IntelligentData)).(*[]chain.IntelligentData), keys: in[2].([][]byte)}
	c.pool = append(c.pool, t)
	if !c.slow {
		c.mine()
	}
	return t.hash, ""
}

func (c *modelChain) call(params []json.RawMessage, head uint64) (any, string) {
	var call struct {
		To          common.Address
		Input, Data string
	}
	_ = json.Unmarshal(params[0], &call)
	var tag string
	_ = json.Unmarshal(params[1], &tag)
	block := head
	if n, err := strconv.ParseUint(strings.TrimPrefix(tag, "0x"), 16, 64); err == nil && tag != "latest" {
		if n > head {
			return nil, "header not found"
		}
		block = n
	}
	in := call.Input
	if in == "" {
		in = call.Data
	}
	raw, _ := hex.DecodeString(strings.TrimPrefix(in, "0x"))
	if call.To != chaintest.Multicall {
		out, fail := c.one(raw, block)
		return "0x" + hex.EncodeToString(out), fail
	}
	fails := ""
	out, ok := chaintest.Answer(raw, block, func(_ common.Address, data []byte) ([]byte, bool) {
		out, fail := c.one(data, block)
		if fail == nodeFails {
			fails = fail
		}
		return out, fail == ""
	})
	if !ok && fails == "" {
		fails = "execution reverted"
	}
	return "0x" + hex.EncodeToString(out), fails
}

const nodeFails = "upstream request timeout"

func (c *modelChain) one(raw []byte, block uint64) ([]byte, string) {
	m, err := c.abi.MethodById(raw[:4])
	if err != nil {
		return nil, "execution reverted"
	}
	if c.failsNow(m.Name) {
		return nil, nodeFails
	}
	v := c.at(block)
	var out []byte
	switch m.Name {
	case "getAgentIdBySealId":
		out, err = m.Outputs.Pack(big.NewInt(42))
	case "ownerOf":
		out, err = m.Outputs.Pack(common.HexToAddress("0xC1"))
	case "intelligentDatasOf":
		out, err = m.Outputs.Pack(v.entries)
	case "sealedKeysOf":
		out, err = m.Outputs.Pack(v.keys)
	}
	if err != nil {
		return nil, err.Error()
	}
	return out, ""
}

type modelRow struct {
	number  int
	payload string
	state   string
	last    bool
	out     bool
	boot    string
	again   string
	disk    int
	bases   []string
	block   uint64
	wire    modelWire
}

type modelWire struct {
	Base    string `json:"base"`
	Block   uint64 `json:"block"`
	Entries []struct {
		Description string `json:"description"`
		Hash        string `json:"hash"`
	} `json:"entries"`
	SealedKeys []string        `json:"sealed_keys"`
	Files      []uploader.File `json:"files"`
	Loose      []uploader.File `json:"loose"`
	Again      []uploader.Mark `json:"again"`
	Last       bool            `json:"last"`
	Ask        bool            `json:"ask"`
	Left       string          `json:"left"`

	Over json.RawMessage `json:"over"`
}

func (p modelWire) entries() []chain.IntelligentData {
	out := []chain.IntelligentData{}
	for _, e := range p.Entries {
		h, _ := hex.DecodeString(strings.TrimPrefix(e.Hash, "0x"))
		out = append(out, chain.IntelligentData{DataDescription: e.Description, DataHash: [32]byte(h)})
	}
	return out
}

type modelMark struct {
	mark int64
	gone bool
}

type modelAttestor struct {
	mu     sync.Mutex
	w      *modelWorld
	token  string
	closed string
	boots  int
	disks  map[string]int
	rows   []*modelRow
	stuck  bool
	beside bool
	holds  time.Duration
	pace   int

	lastAsks int
	over     string
	word     json.RawMessage
	left     string
	leftBy   string
	said     int
	lists    map[string][]uploader.File
	told     map[string]int64
	going    map[string]modelMark
	marks    int64
	cleaned  int
	refusals int
	max      int64
	fault    string
	refuses  string

	turnsAway string
	meanwhile func()
	gone      bool
	isCut     func() bool
}

func (a *modelAttestor) held(more ...[]uploader.File) int64 {
	all := map[string]int64{}
	for h, n := range a.told {
		all[h] = n
	}
	for _, list := range more {
		for _, f := range list {
			all[f.Hash] = int64(f.Size)
		}
	}
	var sum int64
	for _, n := range all {
		sum += n
	}
	return sum
}

func (a *modelAttestor) knows(hash common.Hash, more ...[]uploader.File) bool {
	name := "0x" + hex.EncodeToString(hash[:])
	_, told := a.told[name]
	return told || slices.ContainsFunc(slices.Concat(more...), func(f uploader.File) bool { return f.Hash == name })
}

func (a *modelAttestor) lastBlock() uint64 {
	var block uint64
	for _, r := range a.rows {
		block = max(block, r.block)
	}
	return block
}

func (a *modelAttestor) opens() (open []*modelRow) {
	for _, r := range a.rows {
		if r.state == "queued" {
			open = append(open, r)
		}
	}
	return open
}

func (a *modelAttestor) openFiles() (lists [][]uploader.File) {
	for _, r := range a.opens() {
		lists = append(lists, r.wire.Files, r.wire.Loose)
	}
	return lists
}

func (a *modelAttestor) tookLast(boot string) bool {
	return slices.ContainsFunc(a.rows, func(r *modelRow) bool {
		return r.last && r.boot == boot && (r.state == "queued" || r.state == "done")
	})
}

func (a *modelAttestor) holdsLast(boot string) bool {
	return a.tookLast(boot) || slices.ContainsFunc(a.rows, func(r *modelRow) bool {
		return r.last && r.again == boot && (r.state == "queued" || r.state == "done")
	})
}

const (
	endedSilently = "it ended without a word"
	notSavedYet   = "it was not saved yet"
)

func (a *modelAttestor) lossOf(boot string) (words string, word json.RawMessage) {
	state := ""
	for _, r := range slices.Backward(a.rows) {
		if a.over == boot || r.last && r.boot == boot {
			state = r.state
			break
		}
	}
	left := ""
	if a.leftBy == boot {
		left = a.left
	}
	switch {
	case state == "failed":
		words = state
	case a.over == boot:
		words = cmp.Or(left, notSavedYet)
	case state == "stale":
		words = state
	case state == "":
		words = cmp.Or(left, endedSilently)
	}
	if a.over == boot {
		word = a.word
	}
	return words, word
}

func (w *modelWorld) lostBefore(boot string) string {
	words, word := w.att.lossOf(boot)
	onChain := []decryptedEntry{}
	for _, e := range w.chain.tip().entries {
		var d storageDescription
		_ = json.Unmarshal([]byte(e.DataDescription), &d)
		onChain = append(onChain, decryptedEntry{Role: d.Role, DataHash: e.DataHash})
	}
	return whatIsLost(words, word, onChain)
}

func (a *modelAttestor) place(boot string, last bool) (ok bool, instead *modelRow) {
	open := a.opens()
	if len(open) == 0 {
		return true, nil
	}
	newest := open[len(open)-1]
	same := newest.disk == a.disks[boot]
	follows := last && same && !a.tookLast(boot)
	replaces := !newest.out && (follows || same && newest.boot != boot)
	if replaces {
		return true, newest
	}
	return follows, nil
}

func (a *modelAttestor) workNow() {
	if !a.stuck && !a.beside {
		a.carryOutAll()
	}
}

func (a *modelAttestor) carryOutAll() {
	for _, r := range a.opens() {
		a.carryOut(r)
	}
}

func (a *modelAttestor) carryOut(r *modelRow) {
	c := a.w.chain
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range slices.Concat(r.wire.Files, r.wire.Loose) {
		a.told[f.Hash] = int64(f.Size)
	}
	next := r.wire.entries()
	live := commit.Digest(c.tip().entries)
	switch {
	case live == commit.Digest(next):
		r.state, r.block = "done", c.head
	case slices.Contains(r.bases, live):
		keys := [][]byte{}
		for _, k := range r.wire.SealedKeys {
			b, _ := hex.DecodeString(strings.TrimPrefix(k, "0x"))
			keys = append(keys, b)
		}
		r.state, r.block = "done", c.write(next, keys)
	default:
		r.state = "stale"
		return
	}
	a.lists[commit.Digest(next)] = r.wire.Files
}

func (a *modelAttestor) clean(rnd *rand.Rand) {
	a.w.chain.mu.Lock()
	live := commit.Digest(a.w.chain.tip().entries)
	a.w.chain.mu.Unlock()
	newest := ""
	for _, r := range a.rows {
		if r.state == "done" {
			newest = commit.Digest(r.wire.entries())
		}
	}
	if newest != live || len(a.opens()) > 0 {
		return
	}
	named := map[string]bool{}
	for _, f := range a.lists[live] {
		named[f.Hash] = true
	}
	a.marks++
	for _, hash := range slices.Sorted(maps.Keys(a.told)) {
		if _, marked := a.going[hash]; !marked && !named[hash] && rnd.Intn(4) > 0 {
			a.going[hash] = modelMark{mark: a.marks}
		}
	}
	a.w.rel.mu.Lock()
	defer a.w.rel.mu.Unlock()
	for _, hash := range slices.Sorted(maps.Keys(a.going)) {
		if named[hash] {
			a.w.fail("%s is named, and about to be deleted", hash)
		}
		mark := a.going[hash]
		if mark.gone {
			continue
		}
		switch rnd.Intn(8) {
		case 0:
		case 1:
			delete(a.w.rel.files["mine"], common.HexToHash(hash))
		case 2:
			if mark.mark == a.marks {
				delete(a.going, hash)
			}
		default:
			delete(a.w.rel.files["mine"], common.HexToHash(hash))
			delete(a.told, hash)
			a.going[hash] = modelMark{mark.mark, true}
			a.cleaned++
		}
	}
}

func (a *modelAttestor) refusesDeleted(p modelWire) string {
	gone, going := []uploader.Mark{}, []string{}
	for _, f := range p.Files {
		mark, marked := a.going[f.Hash]
		told := uploader.Mark{Hash: f.Hash, Mark: mark.mark}
		switch {
		case !marked, mark.gone && slices.Contains(p.Again, told):
		case mark.gone:
			gone = append(gone, told)
		default:
			going = append(going, f.Hash)
		}
	}
	if len(gone)+len(going) == 0 {
		for _, m := range p.Again {
			if a.going[m.Hash] == (modelMark{m.Mark, true}) {
				delete(a.going, m.Hash)
			}
		}
		return ""
	}
	a.refusals++
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"code": "files_gone", "message": "m"}, "gone": gone, "going": going})
	return string(body)
}

func (a *modelAttestor) from(p modelWire) {
	c := a.w.chain
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := slices.ContainsFunc(c.versions, func(v modelVersion) bool {
		return v.block <= p.Block && commit.Digest(v.entries) == p.Base
	})
	if !seen || p.Block > c.head {
		a.w.fail("a save says that it was made from %s at block %d, and the chain (at %d) did not have it by then", p.Base[:10], p.Block, c.head)
	}
}

func (a *modelAttestor) giveUp(r *modelRow) {
	r.state = "failed"
	for _, f := range slices.Concat(r.wire.Files, r.wire.Loose) {
		a.told[f.Hash] = int64(f.Size)
	}
}

func (a *modelAttestor) hold(row *modelRow) {
	for until := time.Now().Add(a.holds); row.state == "queued" && time.Now().Before(until); {
		a.mu.Unlock()
		time.Sleep(time.Millisecond)
		a.mu.Lock()
	}
}

func (w *modelWorld) attestorWorksBeside(holds time.Duration) {
	w.att.mu.Lock()
	w.att.beside, w.att.holds = true, holds
	w.att.mu.Unlock()
	go w.att.work(rand.New(rand.NewSource(w.seed+7)), w.over)
}

func (a *modelAttestor) work(rnd *rand.Rand, until <-chan struct{}) {
	looks := map[*modelRow]int{}
	for {
		select {
		case <-until:
			return
		case <-time.After(time.Duration(500+rnd.Intn(4000)) * time.Microsecond):
		}
		a.mu.Lock()
		if rnd.Intn(3) == 0 {
			a.clean(rnd)
		}
		if open := a.opens(); len(open) > 0 && !a.stuck {
			r := open[0]
			a.w.chain.mu.Lock()
			live := commit.Digest(a.w.chain.tip().entries)
			a.w.chain.mu.Unlock()
			looks[r]++
			if live == commit.Digest(r.wire.entries()) || slices.Contains(r.bases, live) || looks[r] == 3 {
				a.carryOut(r)
			} else {
				r.out = true
			}
		}
		a.mu.Unlock()
	}
}

func (a *modelAttestor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.isCut = func() bool {
		select {
		case <-r.Context().Done():
			return true
		case <-time.After(time.Second):
			return false
		}
	}
	fault := a.fault
	a.fault = ""
	if fault == "away" || a.gone {
		hangUp(w)
		return
	}
	if a.meanwhile != nil && !strings.Contains(string(raw), `\"ask\":true`) {
		a.meanwhile()
	}
	if a.turnsAway != "" && !strings.Contains(string(raw), `\"ask\":true`) {
		switch a.turnsAway {
		case "answer lost":
			a.take(raw)
			hangUp(w)
		case "no answer":
			hangUp(w)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprintf(w, `{"error":{"code":"%s","message":"m"}}`, a.turnsAway)
		}
		return
	}
	if refuses := a.refuses; refuses != "" {
		a.refuses = ""
		status := map[string]int{"commits_off": 409, "commit_pace": 429, "unauthorized": 401}[refuses]
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":{"code":"%s","message":"m"}}`, refuses)
		return
	}
	status, text, after := a.take(raw)
	if fault == "answer lost" {
		hangUp(w)
		return
	}
	if fault == "gateway" {
		status, text = 502, "bad gateway"
	}
	if after > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(after))
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

func hangUp(w http.ResponseWriter) {
	if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
		_ = conn.Close()
	}
}

func (a *modelAttestor) take(raw []byte) (int, string, int) {
	var body map[string]string
	_ = json.Unmarshal(raw, &body)
	var p modelWire
	_ = json.Unmarshal([]byte(body["payload"]), &p)
	if token := body["status_binding"]; token != a.token && !(p.Last && token == a.closed) {
		return 403, `{"error":{"code":"not_the_current_boot","message":"m"}}`, 0
	}
	if !p.Ask && len(p.Entries) == 0 {
		return 400, `{"error":{"code":"malformed_commit","message":"a commit without entries"}}`, 0
	}
	boot := body["status_binding"]
	ok, instead := a.place(boot, p.Last)
	if p.Ask && p.Last && (p.Over != nil || p.Left != "") {
		a.left, a.leftBy = p.Left, boot
	}
	switch {
	case p.Over != nil:
		a.over, a.word = boot, p.Over
		return 200, `{"next_in":0}`, 0
	case !p.Ask && a.over == body["status_binding"] && !a.isCut():
		a.w.fail("a save comes after it has said that nothing more is saved")
	}
	if p.Ask {
		if p.Last {
			a.lastAsks++
		}
		if !ok {
			a.workNow()
			return 409, `{"error":{"code":"commit_running","message":"m"}}`, 10
		}
		wait := 0
		if a.pace > 0 && !p.Last {
			a.pace--
			wait = 1
		}
		return 200, fmt.Sprintf(`{"next_in":%d,"block":%d,"held_bytes":%d,"max_bytes":%d,"open":%v}`, wait, a.lastBlock(), a.held(), a.max, len(a.opens()) > 0), 0
	}
	a.from(p)
	var row *modelRow
	for _, r := range a.opens() {
		if r.payload == body["payload"] {
			row = r
		}
	}
	if n := len(a.rows); row == nil && p.Last && n > 0 && a.rows[n-1].payload == body["payload"] && a.rows[n-1].state != "failed" {
		row = a.rows[n-1]
	}
	first := row == nil
	switch {
	case row != nil:
		row.again = boot
	case !ok:
		return 409, `{"error":{"code":"commit_running","message":"m"}}`, 1
	default:
		if after := a.held(p.Files, p.Loose); after > a.held() && after > a.max {
			return 413, fmt.Sprintf(`{"error":{"code":"storage_full","message":"m"},"held_bytes":%d,"max_bytes":%d}`, a.held(), a.max), 0
		}
		if refused := a.refusesDeleted(p); refused != "" {
			return 409, refused, 0
		}
		row = &modelRow{number: len(a.rows) + 1, payload: body["payload"], state: "queued", last: p.Last, wire: p, out: a.said%3 == 0,
			boot: boot, disk: a.disks[boot], bases: []string{p.Base}}
		for _, r := range a.opens() {
			row.bases = append(row.bases, append(r.bases, commit.Digest(r.wire.entries()))...)
		}
		if instead != nil {
			a.giveUp(instead)
		}
		a.rows = append(a.rows, row)
	}
	if !p.Last || !first {
		a.workNow()
	}
	if a.beside && !p.Last {
		a.hold(row)
	}
	a.said++
	switch row.state {
	case "done":
		return 200, fmt.Sprintf(`{"commit":%d,"tx_hash":"0x01","block":%d,"held_bytes":%d,"max_bytes":%d}`, row.number, row.block, a.held(), a.max), 0
	case "stale":
		return 409, `{"error":{"code":"stale_commit","message":"m"}}`, 0
	default:
		return 202, fmt.Sprintf(`{"commit":%d}`, row.number), 0
	}
}

type modelUpload struct {
	account string
	hash    common.Hash
	leaves  int
	chunks  map[int][]byte
}

type modelRelayer struct {
	mu       sync.Mutex
	w        *modelWorld
	domain   relayauth.Domain
	accounts map[common.Address]string
	files    map[string]map[common.Hash][]byte
	uploads  map[uint64]*modelUpload
	refuse   string
	failNext int
	over     string
	unknown  int64
	unseen   map[common.Hash]bool
	delay    time.Duration
	requests int
	noReads  bool
	inFlight int
	most     int
}

func (f *modelRelayer) stored(account string) int64 {
	var sum int64
	for _, b := range f.files[account] {
		sum += int64(len(b))
	}
	return sum
}

func (f *modelRelayer) send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *modelRelayer) caller(w http.ResponseWriter, r *http.Request, st func(uint64) relayauth.Statement) (string, bool) {
	at, _ := strconv.ParseUint(r.Header.Get("X-0G-Signed-At"), 10, 64)
	sig, _ := hex.DecodeString(strings.TrimPrefix(r.Header.Get("X-0G-Signature"), "0x"))
	addr, err := relayauth.Recover(f.domain, st(at), sig)
	account := f.accounts[addr]
	switch {
	case err != nil || account == "":
		f.send(w, 401, relaywire.Error{Code: "PermissionDenied", Reason: "AUTHORIZATION_INVALID", Message: "bad signature"})
	case account == "mine" && f.refuse != "":
		f.send(w, 402, relaywire.Error{Code: "PermissionDenied", Reason: "ACCOUNT", AccountReason: f.refuse, Message: "no"})
	default:
		return account, true
	}
	return "", false
}

func (f *modelRelayer) handler(base func() string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, _ *http.Request) {
		f.send(w, 200, relaywire.Info{ChunkSize: modelChunk, MaxFileSize: 1 << 30, MaxChunksPerFile: 1 << 20, MaxPartBytes: 1 << 20, Replicas: 1, Domain: relaywire.DomainOf(f.domain)})
	})
	mux.HandleFunc("POST /v1/uploads", func(w http.ResponseWriter, r *http.Request) {
		var b relaywire.BeginRequest
		_ = json.NewDecoder(r.Body).Decode(&b)
		hash := common.Hash(b.DataHash)
		account, ok := f.caller(w, r, func(at uint64) relayauth.Statement {
			return relayauth.Statement{Kind: relayauth.Upload, DataHash: hash, FileSize: uint64(*b.FileSize), SignedAt: at}
		})
		if !ok {
			return
		}
		if f.failNext > 0 {
			f.failNext--
			f.send(w, 400, relaywire.Error{Code: "InvalidArgument", Message: "not today"})
			return
		}
		leaves, _ := datahash.Unpack(b.ChunkHashes)
		if _, ok := f.files[account][hash]; ok {
			f.send(w, 200, relaywire.Begun{FileID: 1, ChunkSize: modelChunk, Chunks: len(leaves), Dedup: true})
			return
		}
		id := uint64(len(f.uploads) + 1)
		f.uploads[id] = &modelUpload{account: account, hash: hash, leaves: len(leaves), chunks: map[int][]byte{}}
		f.send(w, 200, relaywire.Begun{FileID: relaywire.Decimal(id), ChunkSize: modelChunk, Chunks: len(leaves), Capability: []byte("cap"), Missing: relaywire.ChunkRanges{{From: 0, To: len(leaves)}}})
	})
	mux.HandleFunc("PUT /v1/uploads/{id}/chunks/{from}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
		from, _ := strconv.Atoi(r.PathValue("from"))
		body, _ := io.ReadAll(r.Body)
		n := 0
		for off := 0; off < len(body); off += modelChunk {
			f.uploads[id].chunks[from+n] = bytes.Clone(body[off:min(off+modelChunk, len(body))])
			n++
		}
		f.send(w, 200, relaywire.Written{Stored: relaywire.ChunkRanges{{From: from, To: from + n}}, Moved: relaywire.Moved{}})
	})
	mux.HandleFunc("POST /v1/uploads/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
		u := f.uploads[id]
		var data []byte
		for i := 0; i < u.leaves; i++ {
			data = append(data, u.chunks[i]...)
		}
		f.files[u.account][u.hash] = data
		if now := f.stored("mine"); now > f.w.att.max+f.unknown && f.over == "" {
			f.over = fmt.Sprintf("the account holds %d bytes, its card pays for %d, and %d were lost sight of in crashes", now, f.w.att.max, f.unknown)
		}
		f.send(w, 200, relaywire.Completed{DataHash: relaywire.Hash(u.hash)})
	})
	mux.HandleFunc("POST /v1/hot/{hash}", func(w http.ResponseWriter, r *http.Request) {
		if f.noReads {
			f.send(w, 503, relaywire.Error{Code: "Unavailable", Reason: "NO_HOT_NODE", Message: "no reads today"})
			return
		}
		h, _ := relaywire.ParseHash(r.PathValue("hash"))
		account, ok := f.caller(w, r, func(at uint64) relayauth.Statement {
			return relayauth.Statement{Kind: relayauth.HotDownload, DataHash: h, SignedAt: at}
		})
		if !ok {
			return
		}
		data, ok := f.files[account][common.Hash(h)]
		if !ok {
			f.send(w, 404, relaywire.Error{Code: "NotFound", Message: "no such file"})
			return
		}
		f.send(w, 200, relaywire.HotTicket{URL: base() + "/node/" + account + "/" + r.PathValue("hash") + "?ticket=t", Ticket: "t", ProviderID: 7, FileSize: int64(len(data)), MaxBytes: 4 * int64(len(data)), ChunkSize: modelChunk, ExpiresAt: 1 << 40})
	})
	mux.HandleFunc("GET /node/{account}/{hash}", func(w http.ResponseWriter, r *http.Request) {
		h, _ := relaywire.ParseHash(r.PathValue("hash"))
		data := f.files[r.PathValue("account")][common.Hash(h)]
		w.Header().Set("ETag", `"`+r.PathValue("hash")+`"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(200)
		_, _ = w.Write(data)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		if r.URL.Path != "/" {
			f.requests++
		}
		f.inFlight++
		f.most = max(f.most, f.inFlight)
		delay := f.delay
		f.mu.Unlock()
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
		case <-f.w.over:
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.inFlight--
		mux.ServeHTTP(w, r)
	})
}

type modelDisk struct {
	framework.Framework
	dir       string
	during    func(role, path string)
	illegible string
}

var modelRoles = []framework.RoleSpec{
	{Name: "APPEND_SYSTEM.md", Shape: framework.Leaf},
	{Name: "memory/", Shape: framework.DirectoryManifest},
	{Name: "skills/", Shape: framework.DirectoryManifest},
}

func (d *modelDisk) Roles() []framework.RoleSpec { return modelRoles }

func (d *modelDisk) KeepsUncommitted(string) bool { return true }

func (d *modelDisk) Defaults(role string) []byte {
	if strings.HasSuffix(role, "/") {
		b, _ := manifest.New().Marshal()
		return b
	}
	return nil
}

func (d *modelDisk) path(role, name string) string {
	return filepath.Join(d.dir, strings.TrimSuffix(role, "/"), name)
}

func (d *modelDisk) HandleLegacy(_ context.Context, role string, plaintext []byte) error {
	if role == "persona" {
		d.write("APPEND_SYSTEM.md", string(plaintext))
	}
	return nil
}

func (d *modelDisk) modes() map[string]os.FileMode {
	out := map[string]os.FileMode{}
	for name := range d.files() {
		if st, err := os.Stat(filepath.Join(d.dir, name)); err == nil {
			out[name] = st.Mode()
		}
	}
	return out
}

func (d *modelDisk) files() map[string]string {
	out := map[string]string{}
	for _, r := range modelRoles {
		if r.Shape == framework.Leaf {
			if b, err := os.ReadFile(d.path("", r.Name)); err == nil && len(b) > 0 {
				out[r.Name] = string(b)
			}
			continue
		}
		list, _ := os.ReadDir(d.path(r.Name, ""))
		for _, e := range list {
			if b, err := os.ReadFile(d.path(r.Name, e.Name())); err == nil {
				out[r.Name+e.Name()] = string(b)
			}
		}
	}
	return out
}

func (d *modelDisk) write(name, content string) {
	p := filepath.Join(d.dir, name)
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if content == "" {
		_ = os.Remove(p)
		return
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		panic(err)
	}
}

func (d *modelDisk) EvolutionFor(_ context.Context, role string) ([]byte, error) {
	if role == d.illegible {
		return nil, errors.New("input/output error")
	}
	if !strings.HasSuffix(role, "/") {
		b, err := os.ReadFile(d.path("", role))
		if os.IsNotExist(err) || len(b) == 0 {
			return nil, nil
		}
		return b, err
	}
	m := manifest.New()
	list, _ := os.ReadDir(d.path(role, ""))
	for _, e := range list {
		b, err := os.ReadFile(d.path(role, e.Name()))
		if err != nil {
			return nil, err
		}
		if len(b) > modelTooLarge {
			m.Entries = append(m.Entries, manifest.Held(e.Name(), manifest.EntryFile))
			continue
		}
		m.Entries = append(m.Entries, manifest.Entry{Path: e.Name(), Kind: manifest.EntryFile, ContentHash: manifest.HashHex(b), Size: len(b)})
	}
	return m.Marshal()
}

func (d *modelDisk) LoadEntry(_ context.Context, role, path string) ([]byte, error) {
	if d.during != nil {
		d.during(role, path)
	}
	b, err := os.ReadFile(d.path(role, path))
	if err == nil && len(b) > modelTooLarge {
		return nil, errors.New("too large")
	}
	return b, err
}

func (d *modelDisk) Restore(_ context.Context, role string, plaintext []byte) error {
	if strings.HasSuffix(role, "/") {
		return os.MkdirAll(d.path(role, ""), 0o700)
	}
	if len(plaintext) > 0 {
		d.write(role, string(plaintext))
	}
	return nil
}

func (d *modelDisk) RestoreEntry(_ context.Context, role, path string, plaintext []byte) error {
	d.write(role+path, "")
	d.write(role+path, string(plaintext))
	return nil
}

type modelGate struct {
	mu     sync.Mutex
	left   int
	after  bool
	dead   bool
	frozen chan struct{}
	over   chan struct{}
	asked  []string
}

func (g *modelGate) noting(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			g.mu.Lock()
			g.asked = append(g.asked, r.Method+" "+r.URL.Path)
			g.mu.Unlock()
		}
		h.ServeHTTP(w, r)
	})
}

func (g *modelGate) askedStorage() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.asked)
}

func (g *modelGate) died() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dead
}

func (g *modelGate) arrive() (freeze, carryOut bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dead {
		return true, false
	}
	if g.left == 0 {
		return false, true
	}
	if g.left--; g.left > 0 {
		return false, true
	}
	g.dead = true
	return true, g.after
}

func (g *modelGate) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		freeze, carryOut := g.arrive()
		if !freeze {
			h.ServeHTTP(w, r)
			return
		}
		if carryOut {
			h.ServeHTTP(&deafWriter{ResponseWriter: httptest.NewRecorder()}, r)
		}
		g.mu.Lock()
		select {
		case <-g.frozen:
		default:
			close(g.frozen)
		}
		g.mu.Unlock()
		<-g.over
	})
}

type deafWriter struct{ http.ResponseWriter }

func (deafWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { return nil, nil, io.EOF }

type modelProc struct {
	gate   *modelGate
	saving *saves
	agent  *state.Agent
	srv    [3]*httptest.Server
	disk   *modelDisk
}

type modelWorld struct {
	t       *testing.T
	seed    int64
	sealID  string
	rnd     *rand.Rand
	ctx     context.Context
	end     context.CancelFunc
	chain   *modelChain
	att     *modelAttestor
	rel     *modelRelayer
	seal    []byte
	payouts common.Address
	keys    map[string]dataplane.StorageKey
	wallet  bool
	clone   bool
	patient bool
	over    chan struct{}

	box       int
	disk      *modelDisk
	stateDir  string
	settled   bool
	proc      *modelProc
	counter   int
	history   map[string][]string
	confirmed map[string]int
	log       []string
	servers   []*httptest.Server
	last      time.Time
	slow      time.Duration
	failed    bool

	kem     *hybridkem.Key
	hybrid  bool
	v1      map[string][]byte
	legacy  bool
	merges  int
	merged  int
	carried int
	v1Away  bool
	broke   bool
	moved   bool
	late    []modelTx
	erased  bool
	early   bool

	readsMu sync.Mutex
	reads   []*readAhead

	changed bool
}

func (w *modelWorld) say(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if took := time.Since(w.last); took > time.Second/2 {
		line = fmt.Sprintf("(%.1f s) %s", took.Seconds(), line)
		w.slow += took
	}
	w.last = time.Now()
	w.log = append(w.log, line)
}

func (w *modelWorld) fail(format string, args ...any) {
	if w.failed {
		return
	}
	w.failed = true
	w.t.Errorf("world %d (wallet %v, clone %v, from v1 %v, hybrid keys %v, minted persona %v): %s\n  %s", w.seed, w.wallet, w.clone, w.v1 != nil, w.kem != nil, w.legacy, fmt.Sprintf(format, args...), strings.Join(w.log, "\n  "))
}

func inAHurry(t *testing.T) {
	t.Setenv(attestorhttp.DevEnv, "true")
	oldDir, oldAgain, oldPause, oldBackoff, oldNoNode, oldWrite := framework.StateDir, lastAgain, chain.ReadPause, dataplane.ReadBackoff, dataplane.NoNodeWait, writeState
	lastAgain, chain.ReadPause, dataplane.ReadBackoff, dataplane.NoNodeWait = 2*time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond
	t.Cleanup(func() {
		dataplane.DropEarly()
		framework.StateDir, lastAgain, chain.ReadPause, dataplane.ReadBackoff, dataplane.NoNodeWait, writeState = oldDir, oldAgain, oldPause, oldBackoff, oldNoNode, oldWrite
		dataplane.UseV2(nil)
	})
}

func anyModelWorld(t *testing.T, seed int64) *modelWorld {
	rnd := rand.New(rand.NewSource(seed))
	w := newModelWorld(t, seed, rnd, rnd.Intn(4) == 0, rnd.Intn(3) == 0)
	if !w.clone && rnd.Intn(3) == 0 {
		w.mintedWithAPersonaRole()
	}
	if !w.clone && !w.wallet && modelOldStorage != "" && rnd.Intn(2) == 0 {
		w.mintedOnV1()
		if rnd.Intn(2) == 0 {
			w.rel.refuse = "no_funds"
		}
	}
	if rnd.Intn(2) == 0 {
		root := bytes.Repeat([]byte{byte(seed), byte(seed >> 8), 7, 1}, hybridkem.RootSize/4)
		var err error
		if w.kem, err = hybridkem.AgentKey(root); err != nil {
			t.Fatal(err)
		}
	}
	w.early = seed%2 == 0
	return w
}

var modelOldStorage string

//go:linkname uploadToV1 seal-verify/internal/dataplane.uploadToV1
var uploadToV1 func(ctx context.Context, ciphertext []byte, indexerURL, rpcURL string, signer *ecdsa.PrivateKey) ([32]byte, error)

func (w *modelWorld) uploadsToV1(_ context.Context, ct []byte, _, _ string, _ *ecdsa.PrivateKey) ([32]byte, error) {
	switch {
	case w.v1 == nil:
		w.fail("a file of an agent that was never on the old storage goes there")
		return [32]byte{}, errors.New("no")
	case w.v1Away:
		return [32]byte{}, errors.New("0g-storage upload: no node answers")
	case w.broke:
		return [32]byte{}, errors.New("0g-storage upload: insufficient funds for gas")
	}
	root := sha256.Sum256(ct)
	name := "0x" + hex.EncodeToString(root[:])
	w.v1[name] = bytes.Clone(ct)
	return root, os.WriteFile(filepath.Join(modelOldStorage, name), ct, 0o644)
}

func (w *modelWorld) unmoved() bool {
	w.chain.mu.Lock()
	defer w.chain.mu.Unlock()
	return w.v1 != nil && !w.wallet && !slices.ContainsFunc(w.chain.tip().entries, isOnV2)
}

func (w *modelWorld) withoutACard() {
	w.quiet()
	w.edit()
	w.rel.mu.Lock()
	w.rel.refuse = "no_funds"
	w.rel.mu.Unlock()
	for range 8 {
		w.say("the card pays nothing: %v", w.save(w.proc, true))
	}
	if !w.unmoved() {
		return
	}
	disk, chain := w.disk.files(), w.onChain()
	for name := range w.history {
		if len(disk[name]) <= modelTooLarge && disk[name] != chain[name] {
			w.fail("the card pays nothing, and %s is %q on the disk and %q on chain", name, short(disk[name]), short(chain[name]))
		}
	}
	if got := w.proc.saving.issue(time.Now()); got != "storage refused: no_funds" && !strings.Contains(got, "takes no note") || w.proc.saving.upload.Unsettled() {
		w.fail("it saves on the old storage and says %q, unsettled %v", got, w.proc.saving.upload.Unsettled())
	}
	w.saved(w.committable())
}

func oldStorage(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		return
	}
	real := uploadToV1
	t.Cleanup(func() { uploadToV1 = real })
	base, err := os.MkdirTemp("/var/lib", "savemodel-")
	if err != nil {
		t.Logf("no agents on v1: %v", err)
		return
	}
	t.Cleanup(func() {
		modelOldStorage = ""
		_ = os.RemoveAll(base)
	})
	bin := filepath.Join(base, "bin")
	script := "#!/bin/sh\n[ -e " + base + "/away ] && exit 1\nwhile [ $# -gt 0 ]; do case $1 in --root) r=$2;; --file) f=$2;; esac; shift; done\ncp " + base + "/$r $f\n"
	for _, err := range []error{os.Chmod(base, 0o755), os.Mkdir(bin, 0o755), os.WriteFile(filepath.Join(bin, "0g-storage-client"), []byte(script), 0o755)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	if _, err := privsep.LookPath("0g-storage-client"); err != nil {
		t.Logf("no agents on v1: %v", err)
		return
	}
	modelOldStorage = base
}

func (w *modelWorld) mintedWithAPersonaRole() {
	w.legacy = true
	v := &w.chain.versions[0]
	files := w.att.lists[commit.Digest(v.entries)]
	delete(w.att.lists, commit.Digest(v.entries))
	for i := range v.entries {
		v.entries[i].DataDescription = strings.Replace(v.entries[i].DataDescription, `"role":"APPEND_SYSTEM.md"`, `"role":"persona"`, 1)
	}
	w.att.lists[commit.Digest(v.entries)] = files
}

func (w *modelWorld) mintedOnV1() {
	w.v1 = map[string][]byte{}
	v := &w.chain.versions[0]
	for i := range v.entries {
		v.entries[i].DataDescription = strings.Replace(v.entries[i].DataDescription, `,"storage":"0g-storage-v2"`, "", 1)
	}
	for h, ct := range w.rel.files["mine"] {
		name := "0x" + hex.EncodeToString(h[:])
		w.v1[name] = ct
		if err := os.WriteFile(filepath.Join(modelOldStorage, name), ct, 0o644); err != nil {
			w.t.Fatal(err)
		}
	}
	w.rel.files["mine"] = map[common.Hash][]byte{}
	w.att.told, w.att.lists = map[string]int64{}, map[string][]uploader.File{}
}

func newModelWorld(t *testing.T, seed int64, rnd *rand.Rand, wallet, clone bool) *modelWorld {
	a, err := abi.JSON(strings.NewReader(chain.AgenticIDABI))
	if err != nil {
		t.Fatal(err)
	}
	seal, _ := crypto.GenerateKey()
	w := &modelWorld{t: t, seed: seed, sealID: fmt.Sprintf("%064x", 1<<40+seed), rnd: rnd, seal: crypto.FromECDSA(seal), payouts: common.HexToAddress("0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b"),
		keys: map[string]dataplane.StorageKey{}, over: make(chan struct{}), history: map[string][]string{}, confirmed: map[string]int{}}
	w.last = time.Now()
	w.ctx, w.end = context.WithCancel(context.Background())
	w.wallet, w.clone = wallet, clone
	w.rel = &modelRelayer{w: w, domain: relayauth.Domain{ChainID: 16602, VerifyingContract: w.payouts}, accounts: map[common.Address]string{},
		files: map[string]map[common.Hash][]byte{"mine": {}, "source": {}}, uploads: map[uint64]*modelUpload{}, unseen: map[common.Hash]bool{}}
	for _, name := range []string{"mine", "source"} {
		k, _ := crypto.GenerateKey()
		w.keys[name] = dataplane.StorageKey{Account: name, Key: k}
		w.rel.accounts[crypto.PubkeyToAddress(k.PublicKey)] = name
	}
	w.chain = &modelChain{abi: a, rnd: rand.New(rand.NewSource(seed + 1)), head: 100, mined: map[common.Hash]uint64{}}
	w.att = &modelAttestor{w: w, disks: map[string]int{}, lists: map[string][]uploader.File{}, told: map[string]int64{}, going: map[string]modelMark{}, max: 1 << 20}
	if rnd.Intn(4) == 0 {
		w.att.max = 14_000
	}
	for _, name := range modelNames {
		w.history[name] = []string{""}
	}
	w.mint(crypto.CompressPubkey(&seal.PublicKey))
	w.newBox()
	return w
}

func (w *modelWorld) mint(pub []byte) {
	home := "mine"
	if w.clone {
		home = "source"
	}
	put := func(ct []byte) common.Hash {
		sum, err := datahash.Compute(bytes.NewReader(ct), int64(len(ct)), modelChunk)
		if err != nil {
			w.t.Fatal(err)
		}
		h := common.Hash(sum.DataHash)
		w.rel.files[home][h] = ct
		if home == "mine" {
			w.att.told["0x"+hex.EncodeToString(h[:])] = int64(len(ct))
		}
		return h
	}
	files := []uploader.File{}
	name := func(h common.Hash, size int) {
		files = append(files, uploader.File{Account: home, Hash: "0x" + hex.EncodeToString(h[:]), Size: size})
	}
	entry := func(role string, plaintext []byte, dk []byte) chain.IntelligentData {
		ct, _ := dataplane.Encrypt(plaintext, dk)
		h := put(ct)
		name(h, len(ct))
		return chain.IntelligentData{DataHash: h, DataDescription: fmt.Sprintf(`{"role":"%s","storage_ptr":{"root_hash":"0x%x","indexer":"https://relayer","size":%d,"storage":"0g-storage-v2"},"encryption":"AES-GCM-256"}`, role, h, len(ct))}
	}
	var entries []chain.IntelligentData
	var keys [][]byte
	for _, role := range []string{"APPEND_SYSTEM.md", "memory/"} {
		dk, _ := dataplane.NewDataKey()
		sk, err := dataplane.SealDataKey(dk, pub)
		if err != nil {
			w.t.Fatal(err)
		}
		plaintext := []byte("persona 0")
		if role == "memory/" {
			m := manifest.New()
			for _, f := range []string{"m0.md", "m1.md"} {
				content := []byte(f + " 0")
				ct, _ := dataplane.Encrypt(content, dk)
				h := put(ct)
				name(h, len(ct))
				m.Entries = append(m.Entries, manifest.Entry{Path: f, Kind: manifest.EntryFile, ContentHash: manifest.HashHex(content), Size: len(content),
					StoragePtr: manifest.StoragePtr{RootHash: "0x" + hex.EncodeToString(h[:]), Size: len(ct)}})
				w.history["memory/"+f] = []string{string(content)}
			}
			plaintext, _ = m.Marshal()
		} else {
			w.history[role] = []string{"persona 0"}
		}
		entries, keys = append(entries, entry(role, plaintext, dk)), append(keys, sk)
	}
	w.chain.versions = []modelVersion{{block: 90, entries: entries, keys: keys}}
	w.att.lists[commit.Digest(entries)] = files
}

func (w *modelWorld) newBox() {
	w.box++
	dir := filepath.Join(w.t.TempDir(), strconv.Itoa(w.box))
	w.disk = &modelDisk{dir: filepath.Join(dir, "disk")}
	w.stateDir = filepath.Join(dir, "state")
	w.settled = false
	w.late = nil
	writeState = framework.WriteStateSync
	_ = os.MkdirAll(w.disk.dir, 0o700)
	_ = os.MkdirAll(w.stateDir, 0o700)
}

func (w *modelWorld) noReadGoesOn() {
	w.readsMu.Lock()
	defer w.readsMu.Unlock()
	for _, a := range w.reads {
		a.close()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			a.mu.Lock()
			busy := a.busy
			a.mu.Unlock()
			if busy == 0 {
				break
			}
		}
	}
}

func (w *modelWorld) run(gate *modelGate, f func()) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); {
		select {
		case <-done:
			gate.mu.Lock()
			defer gate.mu.Unlock()
			return !gate.dead
		case <-gate.frozen:
			return false
		case <-time.After(50 * time.Millisecond):
			w.chain.mu.Lock()
			w.chain.mine()
			w.chain.mu.Unlock()
		}
	}
	w.fail("hangs")
	return false
}

func (w *modelWorld) died(how string) {
	w.say("crash %s", how)
	w.proc = nil
	w.lostSight()
}

func (w *modelWorld) lostSight() {
	w.att.mu.Lock()
	defer w.att.mu.Unlock()
	w.rel.mu.Lock()
	known := w.att.held(w.att.openFiles()...)
	w.rel.unknown = max(w.rel.unknown, w.rel.stored("mine")-known)
	for hash := range w.rel.files["mine"] {
		if !w.att.knows(hash, w.att.openFiles()...) {
			w.rel.unseen[hash] = true
		}
	}
	w.rel.mu.Unlock()
}

func (w *modelWorld) serve(gate *modelGate) (srv [3]*httptest.Server) {
	var relayer string
	for i, h := range []http.Handler{w.chain, w.att, gate.noting(w.rel.handler(func() string { return relayer }))} {
		srv[i] = httptest.NewServer(gate.wrap(h))
		w.servers = append(w.servers, srv[i])
	}
	relayer = srv[2].URL
	return srv
}

func (w *modelWorld) storage(relayer string) *dataplane.V2 {
	v2 := &dataplane.V2{Relayer: relayer, ChainID: 16602, Payouts: w.payouts, Write: w.keys["mine"], HeldBytes: w.att.held(), MaxBytes: w.att.max}
	if w.clone {
		v2.Read = []dataplane.StorageKey{w.keys["source"]}
	}
	if w.early {
		v2.Files = append(w.rel.named(), dataplane.NamedFile{Hash: [32]byte{1}, Size: 1})
	}
	return v2
}

func (f *modelRelayer) named() (files []dataplane.NamedFile) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, account := range f.files {
		for hash, content := range account {
			files = append(files, dataplane.NamedFile{Hash: hash, Size: int64(len(content))})
		}
	}
	return files
}

func (w *modelWorld) boot(crash int, after bool) {
	w.lostSight()
	w.att.mu.Lock()
	stays := w.rnd.Intn(3) > 0
	for _, r := range w.att.opens() {
		switch {
		case stays && r.disk == w.box:
			w.say("it starts while its own save %d is open (out %v)", r.number, r.out)
		case w.att.stuck && w.rnd.Intn(2) == 0:
			w.att.giveUp(r)
			w.say("the worker gave up save %d", r.number)
		default:
			w.att.carryOut(r)
			w.say("the worker carried out save %d: %s", r.number, r.state)
		}
	}
	w.att.boots++
	w.att.token, w.att.closed = fmt.Sprintf("%064x", w.att.boots), ""
	w.att.disks[w.att.token] = w.box
	token, block := w.att.token, w.att.lastBlock()
	w.att.mu.Unlock()

	if !w.settled {
		w.chain.mu.Lock()
		if w.chain.tip().block > block {
			w.chain.lag = 0
		}
		w.chain.mu.Unlock()
	}
	gate := &modelGate{left: crash, after: after, frozen: make(chan struct{}), over: w.over}
	p := &modelProc{gate: gate, agent: state.New(), disk: w.disk, srv: w.serve(gate)}
	framework.StateDir = w.stateDir
	dataplane.UseV2(w.storage(p.srv[2].URL))
	before, modes := w.disk.files(), w.disk.modes()
	commits := commitsByAttestor
	if w.wallet {
		commits, block = "", 0
	}
	var err error
	disk := w.disk
	ended := w.run(gate, func() {
		if rec, known := loadSynced(); !known || rec.SealID != w.sealID {
			dataplane.ReadEarly(nil)
			defer dataplane.DropEarly()
		}
		var res *chainBootstrapResult
		if res, err = chainBootstrap(p.srv[0].URL, modelContract, w.sealID, w.seal, w.kem, "http://indexer", max(block, lastSeenBlock(w.sealID)), nil); err != nil {
			return
		}
		res.hybridDataKeys = w.kem != nil
		reads := readsFor(disk, res, w.sealID)
		defer reads.close()
		w.readsMu.Lock()
		w.reads = append(w.reads, reads)
		w.readsMu.Unlock()
		known, own, rerr := restoreRoles(w.ctx, disk, disk, p.agent, res, w.sealID)
		if err = rerr; err != nil {
			return
		}
		declared := map[string]bool{}
		for _, r := range modelRoles {
			declared[r.Name] = true
		}
		made, merr := takeInLegacyRoles(w.ctx, disk, disk, p.agent, res.entries, declared, own, true, w.sealID, res.owner)
		if err = merr; err != nil {
			return
		}
		if !own {
			known.MadeFrom = made
		}
		record := startRecord(w.sealID, res.owner, p.agent, disk.Roles(), known, res.client)
		cfg := &config.Bootstrap{AttestorURL: p.srv[1].URL, ChainRPC: p.srv[0].URL, FallbackIndexer: "http://indexer", StatusBinding: report.NewBinding(token)}
		cfg.Attestation.SealID = w.sealID
		if p.saving, err = newSaves(cfg, disk, false, p.agent, res, w.seal, commits, record, func() bool { return false }); err != nil {
			return
		}
		if !w.patient {
			p.saving.once.Do(func() { close(p.saving.hurry) })
		}
		p.saving.watchFor(disk, p.agent, func(ctx context.Context, plaintexts map[string][]byte) {}, nil)
	})
	if !ended {
		w.died(fmt.Sprintf("while booting (after request %d, answered %v)", crash, after))
		if w.settled {
			w.unchanged("a boot that died", before, modes)
		}
		return
	}
	if asked := gate.askedStorage(); w.settled && len(asked) > 0 {
		w.fail("a start of the same container asks the storage: %v", asked)
	}
	if err != nil {
		if w.settled || w.rel.refuse == "" && !w.rel.noReads && !(w.v1Away && w.v1 != nil) {
			w.fail("boot: %v", err)
		}
		w.say("boot: %v", err)
		if w.settled {
			w.unchanged("a boot that failed", before, modes)
		}
		return
	}
	gate.mu.Lock()
	gate.left = 0
	gate.mu.Unlock()
	w.proc = p
	w.say("boot %d in box %d", w.att.boots, w.box)
	if w.settled {
		w.unchanged("a boot", before, modes)
	} else {
		w.settled = true
		w.newer("a new container", w.disk.files())
		for name, content := range w.disk.files() {
			w.note(name, content)
		}
		for name := range w.history {
			if _, ok := w.disk.files()[name]; !ok {
				w.note(name, "")
			}
		}
	}
}

func (w *modelWorld) unchanged(what string, before map[string]string, modes map[string]os.FileMode) {
	now, modesNow := w.disk.files(), w.disk.modes()
	for name := range w.history {
		if now[name] != before[name] || modesNow[name] != modes[name] {
			w.fail("%s changed %s on the disk from %q (%v) to %q (%v)", what, name, short(before[name]), modes[name], short(now[name]), modesNow[name])
		}
	}
}

func short(s string) string { return s[:min(len(s), 40)] }

func (w *modelWorld) note(name, content string) {
	if list := w.history[name]; len(list) == 0 || list[len(list)-1] != content {
		w.history[name] = append(list, content)
	}
}

func (w *modelWorld) index(name, content string) int {
	list := w.history[name]
	for i := len(list) - 1; i >= 0; i-- {
		if list[i] == content {
			return i
		}
	}
	return -1
}

func (w *modelWorld) newer(what string, files map[string]string) {
	for name := range w.history {
		i := w.index(name, files[name])
		if i < 0 {
			w.fail("%s has %s as %q, which was never on the disk", what, name, short(files[name]))
		}
		if at, ok := w.confirmed[name]; ok && i < at {
			w.fail("%s has %s as %q (number %d), and number %d (%q) was saved", what, name, short(files[name]), i, at, short(w.history[name][at]))
		}
	}
}

func (w *modelWorld) onChain() map[string]string {
	w.att.mu.Lock()
	defer w.att.mu.Unlock()
	w.chain.mu.Lock()
	tip := w.chain.tip()
	w.chain.mu.Unlock()
	w.rel.mu.Lock()
	defer w.rel.mu.Unlock()
	out := map[string]string{}
	listed, used := map[string]bool{}, map[string]bool{}
	list, told := w.att.lists[commit.Digest(tip.entries)]
	for _, f := range list {
		listed[f.Account+f.Hash] = true
	}
	read := func(hash string, dk []byte) []byte {
		raw, _ := hex.DecodeString(strings.TrimPrefix(hash, "0x"))
		for _, account := range []string{"mine", "source"} {
			if account == "source" && !w.clone {
				continue
			}
			ct, ok := w.rel.files[account][common.Hash(raw)]
			if !ok {
				continue
			}
			if !w.wallet && told && !listed[account+hash] && !(account == "mine" && listed["source"+hash]) {
				w.fail("the attestor's list of the version on chain does not name %s in %s", hash[:10], account)
			}
			used[account+hash], used["source"+hash] = true, true
			pt, err := dataplane.Decrypt(ct, dk)
			if err != nil {
				w.fail("%s does not open: %v", hash[:10], err)
			}
			return pt
		}
		w.fail("%s is named on chain and stored nowhere", hash[:10])
		return nil
	}
	if !w.wallet && !told && slices.ContainsFunc(tip.entries, isOnV2) {
		w.fail("the attestor has no list of the version on chain")
	}
	for i, e := range tip.entries {
		var d struct {
			Role string `json:"role"`
		}
		_ = json.Unmarshal([]byte(e.DataDescription), &d)
		dk, err := dataplane.OpenDataKey(tip.keys[i], w.seal, w.kem)
		if err != nil {
			w.fail("the key of %s: %v", d.Role, err)
			return out
		}
		if w.hybrid && !hybridkem.IsHybrid(tip.keys[i]) {
			w.fail("%s is back on an old data key", d.Role)
		}
		read := read
		if !isOnV2(e) {
			read = w.readV1
		}
		pt := read("0x"+hex.EncodeToString(e.DataHash[:]), dk)
		if !strings.HasSuffix(d.Role, "/") {
			if d.Role == "persona" {
				d.Role = "APPEND_SYSTEM.md"
			}
			out[d.Role] = string(pt)
			continue
		}
		m, err := manifest.Unmarshal(pt)
		if err != nil {
			w.fail("the manifest of %s: %v", d.Role, err)
			return out
		}
		for _, c := range m.Entries {
			content := read(c.StoragePtr.RootHash, dk)
			if manifest.HashHex(content) != c.ContentHash || len(content) != c.Size {
				w.fail("%s%s on chain holds something else than it says", d.Role, c.Path)
			}
			out[d.Role+c.Path] = string(content)
		}
	}
	for f := range listed {
		if !w.wallet && !used[f] {
			w.fail("the attestor's list names %s, which the version on chain does not have", f[:16])
		}
	}
	return out
}

func isOnV2(e chain.IntelligentData) bool {
	return strings.Contains(e.DataDescription, dataplane.StorageV2)
}

func (w *modelWorld) readV1(hash string, dk []byte) []byte {
	ct, ok := w.v1[hash]
	if !ok {
		w.fail("%s is named on chain as on v1 and is not there", hash[:10])
		return nil
	}
	pt, err := dataplane.Decrypt(ct, dk)
	if err != nil {
		w.fail("%s on v1 does not open: %v", hash[:10], err)
	}
	return pt
}

func (w *modelWorld) check(what string) {
	if w.rel.over != "" {
		w.fail("%s: %s", what, w.rel.over)
	}
	if w.erased {
		return
	}
	if w.moved = w.moved || w.v1 != nil && !w.unmoved(); w.moved && w.unmoved() {
		w.fail("%s: the agent went back to the old storage", what)
	}
	w.newer("the chain after "+what, w.onChain())
	if got := w.mergeOnChain(); got < w.merged && !w.failed {
		w.fail("%s: the chain names merge %d, and merge %d was committed", what, got, w.merged)
	}
}

var modelNames = []string{"APPEND_SYSTEM.md", "memory/m0.md", "memory/m1.md", "memory/m2.md", "memory/m3.md", "skills/s0.md"}

func (w *modelWorld) edit() {
	name := modelNames[w.rnd.Intn(len(modelNames))]
	w.counter++
	content := fmt.Sprintf("%s %d %s", name, w.counter, strings.Repeat("x", w.rnd.Intn(400)))
	switch k := w.rnd.Intn(12); {
	case k < 2:
		content = ""
	case k < 4 && len(w.history[name]) > 0:
		if content = w.history[name][w.rnd.Intn(len(w.history[name]))]; strings.HasPrefix(content, "merged ") {
			content += " by hand"
		}
	case k == 4 && strings.Contains(name, "/"):
		content = fmt.Sprintf("%s %d %s", name, w.counter, strings.Repeat("y", modelTooLarge))
	case k == 5 && strings.HasPrefix(name, "memory/"):
		content = "the same words in several files"
	}
	w.disk.write(name, content)
	w.note(name, content)
	if strings.HasPrefix(name, "skills/") && content != "" {
		if err := os.Chmod(filepath.Join(w.disk.dir, name), 0o700); err != nil {
			w.fail("%v", err)
		}
	}
	w.say("edit %s: %q (%d)", name, short(content), len(content))
}

func (w *modelWorld) thereAndBack() {
	name := modelNames[w.rnd.Intn(len(modelNames))]
	w.counter += 2
	first, second := fmt.Sprintf("%s there %d", name, w.counter), fmt.Sprintf("%s back %d", name, w.counter)
	for _, content := range []string{first, second, first} {
		if w.proc == nil {
			return
		}
		w.disk.write(name, content)
		w.note(name, content)
		w.say("%s goes there and back: %q", name, content)
		w.act("tick", func(p *modelProc) error { return w.save(p, false) })
		w.cleanUp()
	}
}

func (w *modelWorld) cleanUp() {
	w.att.mu.Lock()
	defer w.att.mu.Unlock()
	had := w.att.cleaned
	w.att.clean(w.rnd)
	w.say("%d files are deleted", w.att.cleaned-had)
}

func (w *modelWorld) drifted(p *modelProc) (map[string][]byte, bool) {
	plaintexts := p.saving.watch.Read(w.ctx)
	for _, r := range modelRoles {
		if p.agent.CurrentEntry(r.Name).ContentHash != p.agent.ChainEntry(r.Name).ContentHash {
			return plaintexts, true
		}
	}
	return plaintexts, false
}

func (w *modelWorld) committable() map[string]int {
	out := map[string]int{}
	files := w.disk.files()
	for name := range w.history {
		if len(files[name]) <= modelTooLarge {
			out[name] = w.index(name, files[name])
		}
	}
	return out
}

func (w *modelWorld) save(p *modelProc, look bool) error {
	why := ""
	if look {
		var err error
		if why, err = p.saving.upload.Behind(w.ctx); err != nil {
			return err
		}
	}
	plaintexts, drift := w.drifted(p)
	if !drift && why == "" {
		return nil
	}
	return p.saving.upload.Apply(w.ctx, plaintexts)
}

func (w *modelWorld) saved(at map[string]int) {
	for name, i := range at {
		w.confirmed[name] = max(w.confirmed[name], i)
	}
}

func (w *modelWorld) step() {
	if w.rnd.Intn(5) == 0 {
		w.cleanUp()
	}
	if w.proc == nil {
		w.sleep()
		return
	}
	switch k := w.rnd.Intn(100); {
	case k < 6:
		w.thereAndBack()
	case k < 28:
		w.edit()
	case k < 52:
		w.act("tick", func(p *modelProc) error { return w.save(p, false) })
	case k < 60:
		w.act("look", func(p *modelProc) error { return w.save(p, true) })
	case k < 65:
		w.proc = nil
		w.died("between two steps")
	case k < 70:
		w.stop(false)
	case k < 75:
		w.stop(true)
	case k < 79 && w.unmoved():
		w.withoutACard()
	case k < 76:
		w.erase()
	case k < 80:
		w.merge()
	case k < 84 && w.kem != nil:
		w.act("new keys", w.rekey)
	case k < 91:
		w.trouble()
	case k < 96:
		w.att.mu.Lock()
		if w.att.stuck = !w.att.stuck; !w.att.stuck {
			w.att.carryOutAll()
		}
		w.say("the worker is stuck: %v", w.att.stuck)
		w.att.mu.Unlock()
	default:
		w.chain.mu.Lock()
		w.chain.mine()
		w.chain.slow = false
		w.chain.mu.Unlock()
		w.say("mined")
		w.lateOnesLand()
	}
}

func (w *modelWorld) sleep() {
	if w.settled && !w.wallet && w.rnd.Intn(12) == 0 {
		w.quiet()
		w.say("%d files are erased while it sleeps, and there is money again", w.wipe())
		if w.boot(0, false); w.proc == nil {
			w.fail("it does not start, and its disk has everything")
			return
		}
		for range 6 {
			w.say("look: %v", w.save(w.proc, true))
		}
		w.erased = false
		w.check("everything was written anew after a sleep")
		return
	}
	if w.wallet && w.settled && !w.clone && w.rnd.Intn(4) == 0 {
		w.wallet = false
		w.chain.mu.Lock()
		w.late, w.chain.pool, w.chain.slow, w.chain.refuse = w.chain.pool, nil, false, false
		w.chain.mu.Unlock()
		w.att.mu.Lock()
		w.att.lists[commit.Digest(w.chain.tip().entries)] = w.filesOnChain()
		w.att.mu.Unlock()
		w.say("the attestor sends the saves from now on, and %d transactions of the wallet hang", len(w.late))
	}
	crash, after := 0, false
	if w.rnd.Intn(5) == 0 {
		crash, after = 1+w.rnd.Intn(25), w.rnd.Intn(2) == 0
	}
	if w.rnd.Intn(4) == 0 {
		what := []string{"ownerOf", "eth_blockNumber", "eth_chainId", "intelligentDatasOf", "sealedKeysOf"}[w.rnd.Intn(5)]
		w.chain.mu.Lock()
		w.chain.fails = map[string]int{what: 1 + w.rnd.Intn(4)}
		w.chain.mu.Unlock()
		w.say("%s fails for a while", what)
	}
	w.boot(crash, after)
	w.chain.mu.Lock()
	w.chain.fails = nil
	w.chain.mu.Unlock()
}

func (w *modelWorld) lateOnesLand() {
	if len(w.late) == 0 || w.proc == nil {
		return
	}
	w.chain.mu.Lock()
	for _, tx := range w.late {
		w.chain.write(tx.entries, tx.keys)
	}
	w.late, w.hybrid, w.merged = nil, false, 0
	w.att.mu.Lock()
	w.att.lists[commit.Digest(w.chain.tip().entries)] = w.filesOnChain()
	w.att.mu.Unlock()
	w.chain.mu.Unlock()
	w.say("the wallet's old transactions are mined on top of the newer saves")
	w.quiet()
	for range 4 {
		w.say("look: %v", w.save(w.proc, true))
	}
	if _, drift := w.drifted(w.proc); drift {
		w.fail("an old transaction of its own was mined, and the newer version is not saved again")
	}
}

func (w *modelWorld) quiet() {
	w.att.mu.Lock()
	w.att.stuck, w.att.fault, w.att.refuses, w.att.pace = false, "", "", 0
	w.att.carryOutAll()
	w.att.max += 1 << 20
	w.att.mu.Unlock()
	w.broke = false
	w.rel.mu.Lock()
	w.rel.refuse, w.rel.failNext, w.rel.noReads = "", 0, false
	w.rel.mu.Unlock()
	w.setV1Away(false)
	w.chain.mu.Lock()
	w.chain.lag, w.chain.slow, w.chain.refuse, w.chain.fails = 0, false, false, nil
	w.chain.mine()
	w.chain.mu.Unlock()
	writeState = framework.WriteStateSync
}

func (w *modelWorld) filesOnChain() []uploader.File {
	out := []uploader.File{}
	tip := w.chain.tip()
	name := func(hash string, size int) {
		out = append(out, uploader.File{Account: "mine", Hash: hash, Size: size})
	}
	for i, e := range tip.entries {
		if !isOnV2(e) {
			continue
		}
		var d struct {
			Role string `json:"role"`
			Ptr  struct {
				Size int `json:"size"`
			} `json:"storage_ptr"`
		}
		_ = json.Unmarshal([]byte(e.DataDescription), &d)
		name("0x"+hex.EncodeToString(e.DataHash[:]), d.Ptr.Size)
		if !strings.HasSuffix(d.Role, "/") {
			continue
		}
		dk, err := dataplane.OpenDataKey(tip.keys[i], w.seal, w.kem)
		if err != nil {
			w.fail("the key of %s: %v", d.Role, err)
			return out
		}
		pt, err := dataplane.Decrypt(w.rel.files["mine"][common.Hash(e.DataHash)], dk)
		if err != nil {
			w.fail("the list of %s: %v", d.Role, err)
			return out
		}
		m, err := manifest.Unmarshal(pt)
		if err != nil {
			w.fail("the list of %s: %v", d.Role, err)
			return out
		}
		for _, c := range m.Entries {
			name(c.StoragePtr.RootHash, c.StoragePtr.Size)
		}
	}
	return out
}

func (w *modelWorld) rekey(p *modelProc) error {
	moved := false
	left, err := p.saving.upload.Rekey(w.ctx, func() map[string][]byte {
		moved = true
		return p.saving.watch.Read(w.ctx)
	})
	if err == nil && left == 0 && !p.saving.upload.Unsettled() {
		w.hybrid = true
	}
	if err == nil && !moved {
		return errors.New("nothing to move")
	}
	return err
}

func (w *modelWorld) merge() {
	w.act("merge", func(p *modelProc) error {
		w.merges++
		k := w.merges
		name := "memory/m1.md"
		had := w.disk.files()[name]
		write := func(content string) {
			w.disk.write(name, content)
			w.note(name, content)
		}
		write(fmt.Sprintf("merged %d", k))
		up := &uploader.UpstreamCommit{Plaintext: []byte(fmt.Sprintf(`{"v":1,"merge":%d}`, k)), Source: "7", Digest: "0x" + strings.Repeat("ab", 32), Merge: "merge-" + strconv.Itoa(k)}
		p.saving.upload.CarryUpstream(up)
		w.carried = k
		var err error
		for range 3 {
			if err = p.saving.upload.ApplyWith(w.ctx, p.saving.watch.Read(w.ctx), up); err == nil {
				w.merged = k
				return nil
			}
		}
		if p.gate.died() || errors.Is(err, uploader.ErrUnsettled) || errors.Is(err, chain.ErrMayLand) {
			return err
		}
		write(had)
		p.saving.upload.CarryUpstream(nil)
		w.carried = 0
		return err
	})
}

func (w *modelWorld) setV1Away(away bool) {
	w.v1Away = away
	if modelOldStorage == "" {
		return
	}
	if away {
		_ = os.WriteFile(filepath.Join(modelOldStorage, "away"), nil, 0o644)
	} else {
		_ = os.Remove(filepath.Join(modelOldStorage, "away"))
	}
}

func (w *modelWorld) mergeOnChain() int {
	w.chain.mu.Lock()
	defer w.chain.mu.Unlock()
	for _, e := range w.chain.tip().entries {
		if _, rest, ok := strings.Cut(e.DataDescription, `"merge":"merge-`); ok {
			id, _, _ := strings.Cut(rest, `"`)
			n, _ := strconv.Atoi(id)
			return n
		}
	}
	return 0
}

func (w *modelWorld) act(name string, f func(p *modelProc) error) {
	p := w.proc
	at := w.committable()
	crash, after := 0, false
	if w.rnd.Intn(6) == 0 {
		crash, after = 1+w.rnd.Intn(30), w.rnd.Intn(2) == 0
		if w.wallet && w.rnd.Intn(3) == 0 {
			w.chain.mu.Lock()
			w.chain.slow = true
			w.chain.mu.Unlock()
		}
	}
	p.gate.mu.Lock()
	p.gate.left, p.gate.after = crash, after
	p.gate.mu.Unlock()
	w.changed = false
	if w.rnd.Intn(8) == 0 {
		w.disk.during = func(role, path string) {
			w.disk.during = nil
			w.changed = true
			w.counter++
			content := fmt.Sprintf("%s%s %d while it was read", role, path, w.counter)
			w.disk.write(role+path, content)
			w.note(role+path, content)
		}
	}
	var err error
	ended := w.run(p.gate, func() { err = f(p) })
	w.disk.during = nil
	p.gate.mu.Lock()
	p.gate.left = 0
	p.gate.mu.Unlock()
	if !ended {
		w.died(fmt.Sprintf("in a %s (request %d, answered %v)", name, crash, after))
		return
	}
	if err == nil && !p.saving.upload.Unsettled() {
		w.saved(at)
	}
	w.say("%s: %v", name, err)
}

func (w *modelWorld) well() (all, butStuck bool) {
	w.att.mu.Lock()
	defer w.att.mu.Unlock()
	w.rel.mu.Lock()
	defer w.rel.mu.Unlock()
	w.chain.mu.Lock()
	defer w.chain.mu.Unlock()
	rest := !w.wallet && !w.rel.noReads && !w.v1Away && w.att.fault == "" && w.att.refuses == "" && w.rel.refuse == "" && w.rel.failNext == 0 && w.chain.lag == 0 && w.att.max >= 1<<20
	return rest && !w.att.stuck, rest && w.att.stuck
}

func (w *modelWorld) stop(reset bool) {
	well, stuck := w.well()
	w.att.mu.Lock()
	open := len(w.att.opens())
	boot, closed := w.att.token, w.rnd.Intn(2) == 0
	if closed {
		w.att.token, w.att.closed = "closed", w.att.token
	}
	w.att.mu.Unlock()
	what := map[bool]string{true: "reset", false: "stop"}[reset]
	if !w.wallet {
		budget := time.Duration(20+w.rnd.Intn(80)) * time.Millisecond
		if well || stuck {
			budget = 10 * time.Second
		}
		w.say("%s: all is well %v (or would be but for the worker %v), the boot is closed %v, %d saves are open, unsettled %v", what, well, stuck, closed, open, w.proc.saving.upload.Unsettled())
		at, whole := w.committable(), true
		last := errors.New("not handed in")
		w.act(what, func(p *modelProc) error {
			ctx, cancel := context.WithTimeout(w.ctx, budget)
			defer cancel()
			handInLast(ctx, p.saving.watch, func(ctx context.Context, read func() map[string][]byte) error {
				last = p.saving.upload.HandInLast(ctx, read)
				w.att.mu.Lock()
				defer w.att.mu.Unlock()
				if stuck && errors.Is(last, uploader.ErrUnsettled) && w.att.holdsLast(boot) {
					return nil
				}
				return last
			})
			p.saving.upload.SetLeft(leftBehind(last, ""))
			_ = p.saving.upload.NoMore(ctx, p.saving.upload.LastWord(p.saving.watch.Read(ctx)))
			return last
		})
		if stuck && w.proc != nil {
			w.att.mu.Lock()
			if last != nil && w.att.holdsLast(boot) {
				w.say("the last save is taken: %v", last)
				last = nil
			}
			if w.rnd.Intn(2) == 0 {
				w.att.carryOutAll()
			} else {
				whole = last != nil
			}
			w.att.mu.Unlock()
		}
		if (well || stuck) && whole && w.proc != nil && !w.changed {
			w.lastSaveHasItAll(last, at)
		}
		w.att.mu.Lock()
		saysAllIsSaved := w.att.over == boot && len(w.att.opens()) == 0 && w.lostBefore(boot) == ""
		w.att.mu.Unlock()
		if saysAllIsSaved && w.proc != nil && !w.changed {
			w.lastSaveHasItAll(nil, at)
		}
	}
	if w.proc != nil {
		w.say("ends (reset %v)", reset)
		w.died("by order")
	}
	if reset {
		w.newBox()
	}
}

func (w *modelWorld) lastSaveHasItAll(last error, at map[string]int) {
	if last != nil {
		w.fail("all is well and there is time, and the last save says %v", last)
		return
	}
	disk, chain := w.disk.files(), w.onChain()
	for name := range at {
		if disk[name] != chain[name] {
			w.fail("the last save says that it is done, and %s is %q on the disk and %q on chain", name, short(disk[name]), short(chain[name]))
		}
	}
}

func (w *modelWorld) wipe() int {
	gone := 0
	for h := range w.rel.files["mine"] {
		if gone++; w.seed%2 == 0 || gone%2 == 0 {
			delete(w.rel.files["mine"], h)
		}
	}
	for name, content := range w.disk.files() {
		if len(content) > modelTooLarge {
			w.history[name] = append(w.history[name], "", content)
			delete(w.confirmed, name)
		}
	}
	if copied, _ := os.ReadFile(filepath.Join(w.stateDir, upstreamCopyFile)); !strings.Contains(string(copied), fmt.Sprintf(`"merge":"merge-%d"`, w.mergeOnChain())) {
		w.merged = 0
		if w.carried == w.mergeOnChain() {
			w.carried = 0
		}
	}
	w.erased, w.late = true, nil
	return gone
}

func (w *modelWorld) erase() {
	p := w.proc
	w.edit()
	w.setV1Away(false)
	w.rel.mu.Lock()
	w.rel.refuse, w.rel.noReads = "no_funds", false
	w.rel.mu.Unlock()
	w.chain.mu.Lock()
	w.chain.lag, w.chain.refuse, w.chain.slow = 0, false, false
	w.chain.mine()
	w.chain.mu.Unlock()
	w.att.mu.Lock()
	w.att.stuck, w.att.fault, w.att.refuses, w.att.pace = false, "", "", 0
	w.att.carryOutAll()
	w.att.max += 1 << 20
	w.att.mu.Unlock()
	before := p.saving.upload.Doubts()
	for range 3 {
		w.say("no money: %v", w.save(p, true))
	}
	if p.saving.upload.Doubts() == before {
		w.rel.refuse = ""
		return
	}
	w.rel.mu.Lock()
	gone := w.wipe()
	w.rel.refuse, w.rel.failNext = "", 0
	w.rel.mu.Unlock()
	w.say("%d files are erased, and there is money again", gone)
	for range 6 {
		w.say("look: %v", w.save(p, true))
	}
	w.erased = false
	w.check("everything was written anew")
}

func (w *modelWorld) trouble() {
	kinds := []string{"away", "answer lost", "answer lost", "gateway", "pace", "upload", "behind", "level", "card ends", "more room", "refused by the chain", "a read fails", "commits_off", "commit_pace", "unauthorized", "full disk", "room on the disk", "no reads", "reads again", "v1 away", "v1 back", "the purse"}
	k := kinds[w.rnd.Intn(len(kinds))]
	w.say("trouble: %s", k)
	w.att.mu.Lock()
	defer w.att.mu.Unlock()
	switch k {
	case "away", "answer lost", "gateway":
		w.att.fault = k
	case "pace":
		w.att.pace = 1 + w.rnd.Intn(3)
	case "upload":
		w.rel.failNext = 1 + w.rnd.Intn(2)
	case "behind":
		w.chain.lag = uint64(1 + w.rnd.Intn(4))
	case "level":
		w.chain.lag = 0
	case "card ends":
		w.rel.refuse = map[bool]string{true: "", false: "no_funds"}[w.rel.refuse != ""]
	case "more room":
		w.att.max += 4000
	case "refused by the chain":
		w.chain.refuse = !w.chain.refuse
	case "a read fails":
		w.chain.fails = map[string]int{[]string{"eth_blockNumber", "intelligentDatasOf", "sealedKeysOf"}[w.rnd.Intn(3)]: 1 + w.rnd.Intn(6)}
	case "commits_off", "commit_pace", "unauthorized":
		w.att.refuses = k
	case "full disk":
		writeState = func(string, []byte) error { return errors.New("no space left on device") }
	case "room on the disk":
		writeState = framework.WriteStateSync
	case "no reads", "reads again":
		w.rel.mu.Lock()
		w.rel.noReads = k == "no reads"
		w.rel.mu.Unlock()
	case "the purse":
		w.broke = !w.broke
	case "v1 away", "v1 back":
		w.setV1Away(k == "v1 away")
	}
}

func (w *modelWorld) calm() {
	w.quiet()
	w.say("all is calm")
	if w.proc == nil {
		w.boot(0, false)
	}
	w.lateOnesLand()
	for range 8 {
		if w.failed {
			return
		}
		w.say("look: %v", w.save(w.proc, true))
	}
	w.erased = false
	if w.onlyTheRecordIsOnV1() {
		w.died("between two steps, and the next start moves the record of the merge")
		w.boot(0, false)
		for range 4 {
			w.say("look: %v", w.save(w.proc, true))
		}
	}
	w.check("everything is calm")
	if w.failed {
		return
	}
	if w.v1 != nil && !w.wallet && slices.ContainsFunc(w.chain.tip().entries, func(e chain.IntelligentData) bool { return !isOnV2(e) }) {
		w.fail("something is still on v1")
	}
	disk, chain := w.disk.files(), w.onChain()
	if w.carried > 0 && chain["memory/m1.md"] == fmt.Sprintf("merged %d", w.carried) && w.mergeOnChain() < w.carried {
		w.fail("the files of merge %d are on chain, and the record there names merge %d", w.carried, w.mergeOnChain())
	}
	for name := range w.history {
		if len(disk[name]) <= modelTooLarge && disk[name] != chain[name] {
			w.fail("%s is %q on the disk and %q on chain, and nothing happens", name, short(disk[name]), short(chain[name]))
		}
	}
	if why, err := w.proc.saving.upload.Behind(w.ctx); why != "" || err != nil {
		w.fail("still behind: %q, %v", why, err)
	}
	if _, drift := w.drifted(w.proc); drift || w.proc.saving.upload.Unsettled() {
		w.fail("still drifted, or unsettled")
	}
	if rec, ok := loadSynced(); ok {
		for _, e := range w.chain.tip().entries {
			var d struct {
				Role string `json:"role"`
			}
			_ = json.Unmarshal([]byte(e.DataDescription), &d)
			declared := slices.ContainsFunc(modelRoles, func(r framework.RoleSpec) bool { return r.Name == d.Role })
			if _, known := rec.contentOf(d.Role, "0x"+hex.EncodeToString(e.DataHash[:])); declared && !known {
				w.fail("the record does not know the version of %s that is on chain", d.Role)
			}
		}
	} else {
		w.fail("no record")
	}
	if w.wallet || w.unexplained() <= 0 {
		return
	}
	w.writes("memory/m0.md", "one more")
	w.say("one more save, which tells what is left over: %v", w.save(w.proc, false))
	if more := w.unexplained(); more > 0 {
		w.fail("the account holds %d bytes more than the attestor knows of and crashes explain", more)
	}
}

func (w *modelWorld) onlyTheRecordIsOnV1() bool {
	onV1 := slices.DeleteFunc(slices.Clone(w.chain.tip().entries), isOnV2)
	return w.v1 != nil && !w.wallet && len(onV1) == 1 && strings.Contains(onV1[0].DataDescription, `"merge":`)
}

func (w *modelWorld) unexplained() int64 {
	w.att.mu.Lock()
	defer w.att.mu.Unlock()
	w.rel.mu.Lock()
	defer w.rel.mu.Unlock()
	var sum int64
	for hash, data := range w.rel.files["mine"] {
		if !w.rel.unseen[hash] && !w.att.knows(hash) {
			sum += int64(len(data))
		}
	}
	return sum
}

func (w *modelWorld) close() {
	w.setV1Away(false)
	framework.StateDir = w.t.TempDir()
	w.end()
	close(w.over)
	for _, s := range w.servers {
		s.CloseClientConnections()
		s.Close()
	}
	w.noReadGoesOn()
}

func TestSaveModel(t *testing.T) { runModelWorlds(t, *modelWorlds, false) }

func TestSaveModel_TheAttestorWorksBesideTheRequests(t *testing.T) {
	runModelWorlds(t, *modelBeside, true)
}

func runModelWorlds(t *testing.T, worlds int, beside bool) {
	inAHurry(t)
	oldStorage(t)
	first, n := *modelFirst, int64(worlds)
	if *modelSeed != 0 {
		first, n = *modelSeed, 1
	}
	bad, cleaned, refusals := 0, 0, 0
	for seed := first; seed < first+n && bad < 5; seed++ {
		w := anyModelWorld(t, seed)
		uploadToV1 = w.uploadsToV1
		if beside {
			w.attestorWorksBeside(20 * time.Millisecond)
		}
		for i := 0; i < *modelSteps && !w.failed; i++ {
			w.step()
			if !w.failed {
				w.check("step " + strconv.Itoa(i))
			}
		}
		if !w.failed {
			w.calm()
		}
		w.close()
		if w.slow > 5*time.Second && !w.failed {
			t.Logf("world %d took %s in slow steps:\n  %s", seed, w.slow, strings.Join(w.log, "\n  "))
		}
		if w.failed {
			bad++
		}
		cleaned, refusals = cleaned+w.att.cleaned, refusals+w.att.refusals
	}
	t.Logf("%d files were deleted, %d saves named some of them", cleaned, refusals)
	if n > 30 && (cleaned < 100 || refusals < 10) {
		t.Error("the clean-up is not tried")
	}
}
