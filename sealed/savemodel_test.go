package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/datahash"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/chain"
	"seal-verify/internal/commit"
	"seal-verify/internal/config"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/manifest"
	"seal-verify/internal/report"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
)

var (
	modelWorlds = flag.Int("model.worlds", 150, "how many worlds the save model runs")
	modelSeed   = flag.Int64("model.seed", 0, "run this one world")
	modelFirst  = flag.Int64("model.first", 1, "the first world")
	modelSteps  = flag.Int("model.steps", 40, "steps of a world")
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
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	c.mu.Lock()
	result, fail := c.answer(req.Method, req.Params)
	c.mu.Unlock()
	out := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}
	if fail != "" {
		out = map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": fail}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func quantity(n uint64) string { return "0x" + strconv.FormatUint(n, 16) }

func (c *modelChain) answer(method string, params []json.RawMessage) (any, string) {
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
	var call struct{ Input, Data string }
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
	m, err := c.abi.MethodById(raw[:4])
	if err != nil {
		return nil, err.Error()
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
	return "0x" + hex.EncodeToString(out), ""
}

type modelRow struct {
	number  int
	payload string
	state   string
	last    bool
	block   uint64
	wire    modelWire
}

type modelWire struct {
	Base    string `json:"base"`
	Entries []struct {
		Description string `json:"description"`
		Hash        string `json:"hash"`
	} `json:"entries"`
	SealedKeys []string        `json:"sealed_keys"`
	Files      []uploader.File `json:"files"`
	Loose      []uploader.File `json:"loose"`
	Last       bool            `json:"last"`
	Ask        bool            `json:"ask"`
	Over       bool            `json:"over"`
}

func (p modelWire) entries() []chain.IntelligentData {
	out := []chain.IntelligentData{}
	for _, e := range p.Entries {
		h, _ := hex.DecodeString(strings.TrimPrefix(e.Hash, "0x"))
		out = append(out, chain.IntelligentData{DataDescription: e.Description, DataHash: [32]byte(h)})
	}
	return out
}

type modelAttestor struct {
	mu     sync.Mutex
	w      *modelWorld
	token  string
	closed string
	boots  int
	rows   []*modelRow
	stuck  bool
	pace   int

	lastAsks int
	over     string
	said     int
	lists    map[string][]uploader.File
	told     map[string]int64
	max      int64
	fault    string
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

func (a *modelAttestor) lastBlock() uint64 {
	var block uint64
	for _, r := range a.rows {
		block = max(block, r.block)
	}
	return block
}

func (a *modelAttestor) open() *modelRow {
	if n := len(a.rows); n > 0 && a.rows[n-1].state == "queued" {
		return a.rows[n-1]
	}
	return nil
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
	case live == r.wire.Base:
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

func (a *modelAttestor) giveUp(r *modelRow) {
	r.state = "failed"
	for _, f := range slices.Concat(r.wire.Files, r.wire.Loose) {
		a.told[f.Hash] = int64(f.Size)
	}
}

func (a *modelAttestor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	defer a.mu.Unlock()
	fault := a.fault
	a.fault = ""
	if fault == "away" {
		hangUp(w)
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
	open := a.open()
	switch {
	case p.Over:
		a.over = body["status_binding"]
		return 200, `{"next_in":0}`, 0
	case !p.Ask && a.over == body["status_binding"]:
		a.w.fail("a save comes after it has said that nothing more is saved")
	}
	if p.Ask {
		if p.Last {
			a.lastAsks++
		}
		if open != nil {
			return 409, `{"error":{"code":"commit_running","message":"m"}}`, 10
		}
		wait := 0
		if a.pace > 0 && !p.Last {
			a.pace--
			wait = 1
		}
		return 200, fmt.Sprintf(`{"next_in":%d,"block":%d,"held_bytes":%d,"max_bytes":%d}`, wait, a.lastBlock(), a.held(), a.max), 0
	}
	row := open
	switch {
	case open != nil && open.payload == body["payload"]:
	case open != nil:
		return 409, `{"error":{"code":"commit_running","message":"m"}}`, 1
	default:
		if after := a.held(p.Files, p.Loose); after > a.held() && after > a.max {
			return 413, fmt.Sprintf(`{"error":{"code":"storage_full","message":"m"},"held_bytes":%d,"max_bytes":%d}`, a.held(), a.max), 0
		}
		row = &modelRow{number: len(a.rows) + 1, payload: body["payload"], state: "queued", last: p.Last, wire: p}
		a.rows = append(a.rows, row)
	}
	if !a.stuck && !(p.Last && a.said%2 == 0) {
		a.carryOut(row)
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
		defer f.mu.Unlock()
		mux.ServeHTTP(w, r)
	})
}

type modelDisk struct {
	framework.Framework
	dir    string
	during func(role, path string)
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
	w.t.Errorf("world %d (wallet %v, clone %v): %s\n  %s", w.seed, w.wallet, w.clone, fmt.Sprintf(format, args...), strings.Join(w.log, "\n  "))
}

func inAHurry(t *testing.T) {
	t.Setenv(attestorhttp.DevEnv, "true")
	oldDir, oldAgain, oldPause, oldBackoff := framework.StateDir, lastAgain, chain.ReadPause, dataplane.ReadBackoff
	lastAgain, chain.ReadPause, dataplane.ReadBackoff = 2*time.Millisecond, time.Millisecond, time.Millisecond
	t.Cleanup(func() {
		framework.StateDir, lastAgain, chain.ReadPause, dataplane.ReadBackoff = oldDir, oldAgain, oldPause, oldBackoff
		dataplane.UseV2(nil)
	})
}

func anyModelWorld(t *testing.T, seed int64) *modelWorld {
	rnd := rand.New(rand.NewSource(seed))
	return newModelWorld(t, seed, rnd, rnd.Intn(4) == 0, rnd.Intn(3) == 0)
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
		files: map[string]map[common.Hash][]byte{"mine": {}, "source": {}}, uploads: map[uint64]*modelUpload{}}
	for _, name := range []string{"mine", "source"} {
		k, _ := crypto.GenerateKey()
		w.keys[name] = dataplane.StorageKey{Account: name, Key: k}
		w.rel.accounts[crypto.PubkeyToAddress(k.PublicKey)] = name
	}
	w.chain = &modelChain{abi: a, rnd: rand.New(rand.NewSource(seed + 1)), head: 100, mined: map[common.Hash]uint64{}}
	w.att = &modelAttestor{w: w, lists: map[string][]uploader.File{}, told: map[string]int64{}, max: 1 << 20}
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
	_ = os.MkdirAll(w.disk.dir, 0o700)
	_ = os.MkdirAll(w.stateDir, 0o700)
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
	known := w.att.held()
	if open := w.att.open(); open != nil {
		known = w.att.held(open.wire.Files, open.wire.Loose)
	}
	w.rel.unknown = max(w.rel.unknown, w.rel.stored("mine")-known)
	w.rel.mu.Unlock()
}

func (w *modelWorld) boot(crash int, after bool) {
	w.lostSight()
	w.att.mu.Lock()
	for w.att.open() != nil {
		if w.att.stuck && w.rnd.Intn(2) == 0 {
			w.att.giveUp(w.att.open())
			w.say("the worker gave up")
		} else {
			w.att.carryOut(w.att.open())
			w.say("the worker carried out the open commit: %s", w.att.rows[len(w.att.rows)-1].state)
		}
	}
	w.att.boots++
	w.att.token, w.att.closed = fmt.Sprintf("%064x", w.att.boots), ""
	token, block, held, most := w.att.token, w.att.lastBlock(), w.att.held(), w.att.max
	w.att.mu.Unlock()

	if w.wallet && !w.settled {
		w.chain.mu.Lock()
		w.chain.lag = 0
		w.chain.mu.Unlock()
	}
	gate := &modelGate{left: crash, after: after, frozen: make(chan struct{}), over: w.over}
	p := &modelProc{gate: gate, agent: state.New(), disk: w.disk}
	var relURL string
	for i, h := range []http.Handler{w.chain, w.att, w.rel.handler(func() string { return relURL })} {
		p.srv[i] = httptest.NewServer(gate.wrap(h))
		w.servers = append(w.servers, p.srv[i])
	}
	relURL = p.srv[2].URL
	framework.StateDir = w.stateDir
	v2 := &dataplane.V2{Relayer: relURL, ChainID: 16602, Payouts: w.payouts, Write: w.keys["mine"], HeldBytes: held, MaxBytes: most}
	if w.clone {
		v2.Read = []dataplane.StorageKey{w.keys["source"]}
	}
	dataplane.UseV2(v2)
	before := w.disk.files()
	commits := commitsByAttestor
	if w.wallet {
		commits, block = "", 0
	}
	var err error
	disk := w.disk
	ended := w.run(gate, func() {
		var res *chainBootstrapResult
		if res, err = chainBootstrap(p.srv[0].URL, modelContract, w.sealID, w.seal, nil, "http://indexer", max(block, lastSeenBlock(w.sealID)), nil); err != nil {
			return
		}
		prev, kept, rerr := restoreRoles(w.ctx, disk, disk, p.agent, res, w.sealID)
		if err = rerr; err != nil {
			return
		}
		record := startRecord(w.sealID, res.owner, p.agent, disk.Roles(), prev, kept, res.client)
		cfg := &config.Bootstrap{AttestorURL: p.srv[1].URL, ChainRPC: p.srv[0].URL, FallbackIndexer: "http://indexer", StatusBinding: report.NewBinding(token)}
		cfg.Attestation.SealID = w.sealID
		if p.saving, err = newSaves(cfg, disk, false, p.agent, res, w.seal, commits, record, func() bool { return false }); err != nil {
			return
		}
		if !w.patient {
			p.saving.once.Do(func() { close(p.saving.hurry) })
		}
		p.saving.watchFor(disk, p.agent, func(ctx context.Context, plaintexts map[string][]byte) {})
	})
	if !ended {
		w.died(fmt.Sprintf("while booting (after request %d, answered %v)", crash, after))
		if w.settled {
			w.unchanged("a boot that died", before)
		}
		return
	}
	if err != nil {
		if w.rel.refuse == "" {
			w.fail("boot: %v", err)
		}
		w.say("boot: %v", err)
		w.unchanged("a boot that failed", before)
		return
	}
	gate.mu.Lock()
	gate.left = 0
	gate.mu.Unlock()
	w.proc = p
	w.say("boot %d in box %d", w.att.boots, w.box)
	if w.settled {
		w.unchanged("a boot", before)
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

func (w *modelWorld) unchanged(what string, before map[string]string) {
	now := w.disk.files()
	for name := range w.history {
		if now[name] != before[name] {
			w.fail("%s changed %s on the disk from %q to %q", what, name, short(before[name]), short(now[name]))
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
	if !w.wallet && !told {
		w.fail("the attestor has no list of the version on chain")
	}
	for i, e := range tip.entries {
		var d struct {
			Role string `json:"role"`
		}
		_ = json.Unmarshal([]byte(e.DataDescription), &d)
		dk, err := dataplane.UnsealDataKey(tip.keys[i], w.seal)
		if err != nil {
			w.fail("the key of %s: %v", d.Role, err)
			return out
		}
		pt := read("0x"+hex.EncodeToString(e.DataHash[:]), dk)
		if !strings.HasSuffix(d.Role, "/") {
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

func (w *modelWorld) check(what string) {
	if w.rel.over != "" {
		w.fail("%s: %s", what, w.rel.over)
	}
	w.newer("the chain after "+what, w.onChain())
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
		content = w.history[name][w.rnd.Intn(len(w.history[name]))]
	case k == 4 && strings.Contains(name, "/"):
		content = fmt.Sprintf("%s %d %s", name, w.counter, strings.Repeat("y", modelTooLarge))
	case k == 5 && strings.HasPrefix(name, "memory/"):
		content = "the same words in several files"
	}
	w.disk.write(name, content)
	w.note(name, content)
	w.say("edit %s: %q (%d)", name, short(content), len(content))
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
	if w.proc == nil {
		crash, after := 0, false
		if w.rnd.Intn(5) == 0 {
			crash, after = 1+w.rnd.Intn(25), w.rnd.Intn(2) == 0
		}
		w.boot(crash, after)
		return
	}
	switch k := w.rnd.Intn(100); {
	case k < 30:
		w.edit()
	case k < 58:
		w.act("tick", func(p *modelProc) error { return w.save(p, false) })
	case k < 66:
		w.act("look", func(p *modelProc) error { return w.save(p, true) })
	case k < 72:
		w.proc = nil
		w.died("between two steps")
	case k < 77:
		w.stop(false)
	case k < 82:
		w.stop(true)
	case k < 83:
		w.erase()
	case k < 90:
		w.trouble()
	case k < 96:
		w.att.mu.Lock()
		w.att.stuck = !w.att.stuck
		if open := w.att.open(); open != nil && !w.att.stuck {
			w.att.carryOut(open)
		}
		w.say("the worker is stuck: %v", w.att.stuck)
		w.att.mu.Unlock()
	default:
		w.chain.mu.Lock()
		w.chain.mine()
		w.chain.slow = false
		w.chain.mu.Unlock()
		w.say("mined")
	}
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
	if w.rnd.Intn(8) == 0 {
		w.disk.during = func(role, path string) {
			w.disk.during = nil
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

func (w *modelWorld) stop(reset bool) {
	w.att.mu.Lock()
	if w.rnd.Intn(2) == 0 {
		w.att.token, w.att.closed = "closed", w.att.token
	}
	w.att.mu.Unlock()
	if !w.wallet {
		budget := time.Duration(20+w.rnd.Intn(80)) * time.Millisecond
		w.act(map[bool]string{true: "reset", false: "stop"}[reset], func(p *modelProc) error {
			ctx, cancel := context.WithTimeout(w.ctx, budget)
			defer cancel()
			last := errors.New("not handed in")
			handInLast(ctx, p.saving.watch, func(ctx context.Context, plaintexts map[string][]byte) error {
				last = p.saving.upload.HandInLast(ctx, plaintexts)
				return last
			})
			_ = p.saving.upload.NoMore(ctx)
			return last
		})
	}
	if w.proc != nil {
		w.say("ends (reset %v)", reset)
		w.died("by order")
	}
	if reset {
		w.newBox()
	}
}

func (w *modelWorld) erase() {
	p := w.proc
	w.edit()
	w.rel.mu.Lock()
	w.rel.refuse = "no_funds"
	w.rel.mu.Unlock()
	w.chain.mu.Lock()
	w.chain.lag, w.chain.refuse, w.chain.slow = 0, false, false
	w.chain.mine()
	w.chain.mu.Unlock()
	w.att.mu.Lock()
	w.att.stuck, w.att.fault, w.att.pace = false, "", 0
	if open := w.att.open(); open != nil {
		w.att.carryOut(open)
	}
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
	gone := 0
	for h := range w.rel.files["mine"] {
		if gone++; w.seed%2 == 0 || gone%2 == 0 {
			delete(w.rel.files["mine"], h)
		}
	}
	w.rel.refuse, w.rel.failNext = "", 0
	w.rel.mu.Unlock()
	w.say("%d files are erased, and there is money again", gone)
	for name, content := range w.disk.files() {
		if len(content) > modelTooLarge {
			w.history[name] = append(w.history[name], "", content)
			delete(w.confirmed, name)
		}
	}
	for range 6 {
		w.say("look: %v", w.save(p, true))
	}
	w.check("everything was written anew")
}

func (w *modelWorld) trouble() {
	kinds := []string{"away", "answer lost", "answer lost", "gateway", "pace", "upload", "behind", "level", "card ends", "more room", "refused by the chain"}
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
	}
}

func (w *modelWorld) calm() {
	w.att.mu.Lock()
	w.att.stuck, w.att.fault, w.att.pace = false, "", 0
	if open := w.att.open(); open != nil {
		w.att.carryOut(open)
	}
	w.att.max += 1 << 20
	w.att.mu.Unlock()
	w.rel.refuse, w.rel.failNext = "", 0
	w.chain.mu.Lock()
	w.chain.lag, w.chain.slow, w.chain.refuse = 0, false, false
	w.chain.mine()
	w.chain.mu.Unlock()
	w.say("all is calm")
	if w.proc == nil {
		w.boot(0, false)
	}
	for range 8 {
		if w.failed {
			return
		}
		w.say("look: %v", w.save(w.proc, true))
	}
	w.check("everything is calm")
	if w.failed {
		return
	}
	w.att.mu.Lock()
	known := w.att.held()
	w.att.mu.Unlock()
	disk, chain := w.disk.files(), w.onChain()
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
		for role, list := range rec.Handed {
			if slices.Contains(list, rec.Roles[role]) {
				w.fail("the record still waits for the version of %s that is on chain", role)
			}
		}
	} else {
		w.fail("no record")
	}
	if !w.wallet && w.rel.stored("mine")-known > w.rel.unknown {
		w.fail("the account holds %d bytes, the attestor knows of %d, and crashes explain %d", w.rel.stored("mine"), known, w.rel.unknown)
	}
}

func (w *modelWorld) close() {
	framework.StateDir = w.t.TempDir()
	w.end()
	close(w.over)
	for _, s := range w.servers {
		s.CloseClientConnections()
		s.Close()
	}
}

func TestSaveModel(t *testing.T) {
	inAHurry(t)
	first, n := *modelFirst, int64(*modelWorlds)
	if *modelSeed != 0 {
		first, n = *modelSeed, 1
	}
	bad := 0
	for seed := first; seed < first+n && bad < 5; seed++ {
		w := anyModelWorld(t, seed)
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
	}
}
