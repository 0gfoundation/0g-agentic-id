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

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/datahash"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/common"
)

const fakeChunk = 256

type fakeUpload struct {
	hash   common.Hash
	size   int64
	user   common.Address
	leaves []datahash.Hash
	chunks map[int][]byte
}

type fakeRelayer struct {
	srv    *httptest.Server
	domain relayauth.Domain

	mu          sync.Mutex
	accounts    map[common.Address]string
	beginRefuse *relaywire.Error
	files       map[common.Hash][]byte
	owners      map[common.Hash]string
	hotRefuse   *relaywire.Error
	hotStatus   int
	tickets     []common.Address
	uploads     map[uint64]*fakeUpload
	calls       []string
}

func newFakeRelayer(t *testing.T, d relayauth.Domain) *fakeRelayer {
	t.Helper()
	f := &fakeRelayer{domain: d, accounts: map[common.Address]string{}, files: map[common.Hash][]byte{}, owners: map[common.Hash]string{}, uploads: map[uint64]*fakeUpload{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", f.info)
	mux.HandleFunc("POST /v1/uploads", f.begin)
	mux.HandleFunc("PUT /v1/uploads/{id}/chunks/{from}", f.part)
	mux.HandleFunc("POST /v1/uploads/{id}/complete", f.complete)
	mux.HandleFunc("POST /v1/hot/{hash}", f.ticket)
	mux.HandleFunc("GET /node/v1/files/{hash}", f.download)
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

func (f *fakeRelayer) put(account string, data []byte) common.Hash {
	sum, err := datahash.Compute(bytes.NewReader(data), int64(len(data)), fakeChunk)
	if err != nil {
		panic(err)
	}
	h := common.Hash(sum.DataHash)
	f.mu.Lock()
	f.files[h], f.owners[h] = bytes.Clone(data), account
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
	if f.accounts[addr] == "" {
		refuse(w, 401, keyUnknownRefusal)
		return
	}
	if f.beginRefuse != nil {
		refuse(w, 402, *f.beginRefuse)
		return
	}
	leaves, _ := datahash.Unpack(b.ChunkHashes)
	if _, ok := f.files[hash]; ok && f.owners[hash] == f.accounts[addr] {
		answer(w, 200, relaywire.Begun{FileID: 1, ChunkSize: fakeChunk, Chunks: len(leaves), Dedup: true})
		return
	}
	id := uint64(len(f.uploads) + 1)
	f.uploads[id] = &fakeUpload{hash: hash, size: *b.FileSize, user: addr, leaves: leaves, chunks: map[int][]byte{}}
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
	f.owners[u.hash] = f.accounts[u.user]
	answer(w, 200, relaywire.Completed{DataHash: relaywire.Hash(u.hash)})
}

func (f *fakeRelayer) ticket(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "ticket")
	h, err := relaywire.ParseHash(r.PathValue("hash"))
	if err != nil {
		refuse(w, 400, relaywire.Error{Code: "InvalidArgument", Message: "bad hash"})
		return
	}
	var addr common.Address
	if r.Header.Get("X-0G-Signature") != "" {
		var ok bool
		if addr, ok = f.user(w, r, func(at uint64) relayauth.Statement {
			return relayauth.Statement{Kind: relayauth.HotDownload, DataHash: h, SignedAt: at}
		}); !ok {
			return
		}
		if f.accounts[addr] == "" {
			refuse(w, 401, keyUnknownRefusal)
			return
		}
	}
	f.tickets = append(f.tickets, addr)
	data, ok := f.files[h]
	switch {
	case f.hotRefuse != nil:
		refuse(w, f.hotStatus, *f.hotRefuse)
	case !ok || f.owners[h] != f.accounts[addr]:
		refuse(w, 404, relaywire.Error{Code: "NotFound", Message: "no such file"})
	default:
		answer(w, 200, relaywire.HotTicket{URL: f.srv.URL + "/node/v1/files/" + hex.EncodeToString(h[:]) + "?ticket=t", Ticket: "t",
			ProviderID: 7, FileSize: int64(len(data)), MaxBytes: 4 * int64(len(data)), ChunkSize: fakeChunk, ExpiresAt: 1 << 40})
	}
}

func (f *fakeRelayer) download(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, "download")
	h, err := relaywire.ParseHash(r.PathValue("hash"))
	data, ok := f.files[h]
	if err != nil || !ok || r.URL.Query().Get("ticket") != "t" {
		refuse(w, 401, relaywire.Error{Code: "PermissionDenied", Reason: "TICKET_INVALID"})
		return
	}
	w.Header().Set("ETag", `"`+r.PathValue("hash")+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(200)
	_, _ = w.Write(data)
}
