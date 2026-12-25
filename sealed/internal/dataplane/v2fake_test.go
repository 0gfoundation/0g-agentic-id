package dataplane

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/account"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/datahash"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/common"
)

const fakeChunk = 256

type fakeUpload struct {
	hash   common.Hash
	size   int64
	leaves []datahash.Hash
	chunks map[int][]byte
}

type fakeRelayer struct {
	srv    *httptest.Server
	domain relayauth.Domain

	mu             sync.Mutex
	registered     map[common.Address]bool
	staleStanding  bool
	standingRefuse *relaywire.Error
	files          map[common.Hash][]byte
	uploads        map[uint64]*fakeUpload
	calls          []string
}

func newFakeRelayer(t *testing.T, d relayauth.Domain) *fakeRelayer {
	t.Helper()
	f := &fakeRelayer{domain: d, registered: map[common.Address]bool{}, files: map[common.Hash][]byte{}, uploads: map[uint64]*fakeUpload{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", f.info)
	mux.HandleFunc("GET /v1/standing", f.standing)
	mux.HandleFunc("POST /v1/uploads", f.begin)
	mux.HandleFunc("PUT /v1/uploads/{id}/chunks/{from}", f.part)
	mux.HandleFunc("POST /v1/uploads/{id}/complete", f.complete)
	mux.HandleFunc("GET /v1/files/{hash}/info", f.fileInfo)
	mux.HandleFunc("GET /v1/files/{hash}", f.download)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRelayer) called(what string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == what {
			n++
		}
	}
	return n
}

func (f *fakeRelayer) put(data []byte) common.Hash {
	sum, err := datahash.Compute(bytes.NewReader(data), int64(len(data)), fakeChunk)
	if err != nil {
		panic(err)
	}
	h := common.Hash(sum.DataHash)
	f.mu.Lock()
	f.files[h] = bytes.Clone(data)
	f.mu.Unlock()
	return h
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, e relaywire.Error) { answer(w, status, e) }

var keyUnknownRefusal = relaywire.Error{Code: "Unauthenticated", Reason: "ACCOUNT", Message: "the account service does not know this key", AccountReason: "key_unknown"}

func (f *fakeRelayer) user(w http.ResponseWriter, r *http.Request, st func(uint64) relayauth.Statement) (common.Address, bool) {
	at, err := strconv.ParseUint(r.Header.Get("X-0G-Signed-At"), 10, 64)
	sig, herr := hex.DecodeString(strings.TrimPrefix(r.Header.Get("X-0G-Signature"), "0x"))
	var addr common.Address
	if err == nil && herr == nil {
		addr, err = relayauth.Recover(f.domain, st(at), sig)
	}
	if err != nil || herr != nil {
		refuse(w, 401, relaywire.Error{Code: "PermissionDenied", Reason: "AUTHORIZATION_INVALID", Message: "bad signature"})
		return common.Address{}, false
	}
	return addr, true
}

func (f *fakeRelayer) info(w http.ResponseWriter, _ *http.Request) {
	f.calls = append(f.calls, "info")
	answer(w, 200, relaywire.Info{ChunkSize: fakeChunk, MaxFileSize: 1 << 30, MaxChunksPerFile: 1 << 20,
		MaxPartBytes: 4 * fakeChunk, Replicas: 1, Domain: relaywire.DomainOf(f.domain)})
}

func (f *fakeRelayer) standing(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "standing")
	addr, ok := f.user(w, r, func(at uint64) relayauth.Statement {
		return relayauth.Statement{Kind: relayauth.Standing, SignedAt: at}
	})
	if !ok {
		return
	}
	switch {
	case f.standingRefuse != nil:
		refuse(w, 403, *f.standingRefuse)
	case !f.registered[addr] || f.staleStanding:
		refuse(w, 401, keyUnknownRefusal)
	default:
		answer(w, 200, relaywire.Standing{AccountID: "acct-1", PrincipalID: "sp-1", KeyID: "key-1", Verdict: "serve"})
	}
}

func (f *fakeRelayer) begin(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "begin")
	var b relaywire.BeginRequest
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.FileSize == nil {
		refuse(w, 400, relaywire.Error{Code: "InvalidArgument", Message: "bad begin"})
		return
	}
	hash := common.Hash(b.DataHash)
	addr, ok := f.user(w, r, func(at uint64) relayauth.Statement {
		return relayauth.Statement{Kind: relayauth.Upload, DataHash: hash, FileSize: uint64(*b.FileSize), SignedAt: at}
	})
	if !ok {
		return
	}
	if !f.registered[addr] {
		refuse(w, 401, keyUnknownRefusal)
		return
	}
	leaves, _ := datahash.Unpack(b.ChunkHashes)
	if _, ok := f.files[hash]; ok {
		answer(w, 200, relaywire.Begun{FileID: 1, ChunkSize: fakeChunk, Chunks: len(leaves), Dedup: true})
		return
	}
	id := uint64(len(f.uploads) + 1)
	f.uploads[id] = &fakeUpload{hash: hash, size: *b.FileSize, leaves: leaves, chunks: map[int][]byte{}}
	answer(w, 200, relaywire.Begun{FileID: relaywire.Decimal(id), ChunkSize: fakeChunk, Chunks: len(leaves),
		Capability: []byte("cap"), Missing: relaywire.ChunkRanges{{From: 0, To: len(leaves)}}})
}

func (f *fakeRelayer) pending(w http.ResponseWriter, r *http.Request) *fakeUpload {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	u := f.uploads[id]
	if u == nil {
		refuse(w, 404, relaywire.Error{Code: "NotFound", Message: "no such upload"})
		return nil
	}
	if _, ok := f.user(w, r, func(at uint64) relayauth.Statement {
		return relayauth.Statement{Kind: relayauth.Upload, DataHash: u.hash, FileSize: uint64(u.size), SignedAt: at}
	}); !ok {
		return nil
	}
	return u
}

func (f *fakeRelayer) part(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "part")
	u := f.pending(w, r)
	if u == nil {
		return
	}
	from, _ := strconv.Atoi(r.PathValue("from"))
	body, _ := io.ReadAll(r.Body)
	n := 0
	for off := 0; off < len(body); off += fakeChunk {
		u.chunks[from+n] = bytes.Clone(body[off:min(off+fakeChunk, len(body))])
		n++
	}
	answer(w, 200, relaywire.Written{Stored: relaywire.ChunkRanges{{From: from, To: from + n}}, Moved: relaywire.Moved{}})
}

func (f *fakeRelayer) complete(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "complete")
	u := f.pending(w, r)
	if u == nil {
		return
	}
	var data []byte
	for i := range u.leaves {
		data = append(data, u.chunks[i]...)
	}
	sum, err := datahash.Compute(bytes.NewReader(data), int64(len(data)), fakeChunk)
	if err != nil || common.Hash(sum.DataHash) != u.hash {
		refuse(w, 409, relaywire.Error{Code: "FailedPrecondition", Reason: "HASH_MISMATCH", Message: "other bytes"})
		return
	}
	f.files[u.hash] = data
	answer(w, 200, relaywire.Completed{DataHash: relaywire.Hash(u.hash)})
}

func (f *fakeRelayer) stored(w http.ResponseWriter, r *http.Request) []byte {
	h, err := relaywire.ParseHash(r.PathValue("hash"))
	data, ok := f.files[h]
	if err != nil || !ok {
		refuse(w, 404, relaywire.Error{Code: "NotFound", Message: "no such file"})
		return nil
	}
	return data
}

func (f *fakeRelayer) fileInfo(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "file info")
	if data := f.stored(w, r); data != nil {
		answer(w, 200, relaywire.FileInfo{FileSize: int64(len(data)), ChunkSize: fakeChunk, Chunks: int(datahash.NumChunks(int64(len(data)), fakeChunk))})
	}
}

func (f *fakeRelayer) download(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "download")
	if data := f.stored(w, r); data != nil {
		w.Header().Set("ETag", `"`+r.PathValue("hash")+`"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(200)
		_, _ = w.Write(data)
	}
}

const (
	fakeAccount   = "acct-1"
	fakePrincipal = "sp-1"
	fakeNonce     = "00112233445566778899aabbccddeeff"
)

type fakeAttestor struct {
	srv     *httptest.Server
	relayer *fakeRelayer

	mu          sync.Mutex
	config      string
	keyTaken    bool
	nonceStatus int
	nonceBody   string
	mapping     map[string]map[string]any
	calls       []string
	bodies      []map[string]string
}

func newFakeAttestor(t *testing.T, relayer *fakeRelayer) *fakeAttestor {
	t.Helper()
	a := &fakeAttestor{relayer: relayer, mapping: map[string]map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, _ *http.Request) {
		a.calls = append(a.calls, "config")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, a.config)
	})
	mux.HandleFunc("POST /storage/v2/nonce", a.nonce)
	mux.HandleFunc("POST /storage/v2/key", a.key)
	mux.HandleFunc("GET /storage/v2/map/{root}", func(w http.ResponseWriter, r *http.Request) {
		a.calls = append(a.calls, "map "+r.PathValue("root"))
		e, ok := a.mapping[r.PathValue("root")]
		if !ok {
			answer(w, 404, map[string]string{"error": "no such v1 root"})
			return
		}
		answer(w, 200, e)
	})
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(a.srv.Close)
	prev := attestorClient
	attestorClient = func(string) (*http.Client, error) { return a.srv.Client(), nil }
	t.Cleanup(func() { attestorClient = prev })
	return a
}

func (a *fakeAttestor) called(prefix string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (a *fakeAttestor) nonce(w http.ResponseWriter, r *http.Request) {
	a.calls = append(a.calls, "nonce")
	var b map[string]string
	_ = json.NewDecoder(r.Body).Decode(&b)
	a.bodies = append(a.bodies, b)
	if a.nonceStatus != 0 {
		w.WriteHeader(a.nonceStatus)
		_, _ = io.WriteString(w, a.nonceBody)
		return
	}
	answer(w, 200, map[string]string{"nonce": fakeNonce, "account": fakeAccount, "principal": fakePrincipal})
}

func (a *fakeAttestor) key(w http.ResponseWriter, r *http.Request) {
	a.calls = append(a.calls, "key")
	var b map[string]string
	_ = json.NewDecoder(r.Body).Decode(&b)
	a.bodies = append(a.bodies, b)
	signer, err := account.Signer(account.RegistrationMessage(fakeAccount, fakePrincipal, b["nonce"]), b["signature"])
	if err != nil || b["nonce"] != fakeNonce || "0x"+hex.EncodeToString(signer.Bytes()) != b["agent_seal"] {
		answer(w, 400, map[string]any{"error": map[string]string{"code": "bad_proof"}})
		return
	}
	if a.keyTaken {
		answer(w, 409, map[string]any{"error": map[string]string{"code": "key_taken", "message": "the address is registered"}})
		return
	}
	a.relayer.mu.Lock()
	a.relayer.registered[signer] = true
	a.relayer.mu.Unlock()
	answer(w, 201, map[string]string{"key_id": "key-1"})
}
