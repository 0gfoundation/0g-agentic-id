package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/datahash"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/layout"
	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/logger"
)

const (
	earlyAtOnce = 32
	earlyFiles  = 512
	earlyBytes  = 32 << 20
)

type NamedFile struct {
	Hash    [32]byte
	Size    int64
	Account string
}

func parseFiles(raw json.RawMessage) []NamedFile {
	var in []struct {
		Hash    string `json:"hash"`
		Size    int64  `json:"size"`
		Account string `json:"account"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &in) != nil {
		return nil
	}
	var out []NamedFile
	for _, f := range in {
		if hash, err := parseRoot(f.Hash); err == nil && f.Size >= 0 {
			out = append(out, NamedFile{Hash: hash, Size: f.Size, Account: f.Account})
		}
	}
	return out
}

type FileAhead struct {
	Hash    [32]byte
	Account string
	Chunk   int64
	Body    []byte
}

type Ahead func(ctx context.Context, take func(FileAhead)) error

var errNotAhead = errors.New("the attestor did not hand it over")

type earlyRead struct {
	hash    [32]byte
	account string
	begun   bool
	done    chan struct{}
	body    []byte
	err     error
}

var early struct {
	sync.Mutex
	reads map[[32]byte]*earlyRead
	end   context.CancelFunc
}

func ReadEarly(ahead Ahead) {
	v := ActiveV2()
	if v == nil || len(v.Files) == 0 {
		return
	}
	reads, order := map[[32]byte]*earlyRead{}, make([]*earlyRead, 0, len(v.Files))
	room := int64(earlyBytes)
	for _, f := range v.Files {
		if reads[f.Hash] != nil || f.Size > room || len(reads) == earlyFiles {
			continue
		}
		room -= f.Size
		r := &earlyRead{hash: f.Hash, account: f.Account, begun: ahead != nil, done: make(chan struct{})}
		reads[f.Hash] = r
		order = append(order, r)
	}
	DropEarly()
	ctx, end := context.WithCancel(context.Background())
	early.Lock()
	early.reads, early.end = reads, end
	early.Unlock()
	go func() {
		if ahead != nil {
			order = readAhead(ctx, *v, ahead, order)
		}
		readStored(ctx, *v, order)
	}()
}

func readAhead(ctx context.Context, v V2, ahead Ahead, reads []*earlyRead) []*earlyRead {
	open := make(map[[32]byte]*earlyRead, len(reads))
	for _, r := range reads {
		open[r.hash] = r
	}
	began := time.Now()
	err := ahead(ctx, func(f FileAhead) {
		r := open[f.Hash]
		if r == nil {
			return
		}
		if !isTheFile(v, f) {
			logger.Logf("storage: what the attestor handed over for %s is not that file", common.Hash(f.Hash).Hex())
			return
		}
		delete(open, f.Hash)
		if v.Write.Key != nil {
			remember(f.Hash, f.Account)
		}
		r.body = f.Body
		close(r.done)
	})
	why := ""
	if err != nil {
		why = ": " + oneLine(err)
	}
	logger.Logf("storage: the attestor handed over %d of %d files in %dms%s", len(reads)-len(open), len(reads), time.Since(began).Milliseconds(), why)
	early.Lock()
	defer early.Unlock()
	var rest []*earlyRead
	for _, r := range reads {
		switch {
		case open[r.hash] == nil:
		case early.reads[r.hash] == r:
			r.begun = false
			rest = append(rest, r)
		default:
			r.err = errNotAhead
			close(r.done)
		}
	}
	return rest
}

func isTheFile(v V2, f FileAhead) bool {
	if f.Chunk <= 0 || f.Chunk > layout.MaxChunkSize {
		return false
	}
	known := false
	for _, k := range v.keys() {
		known = known || k.Account == f.Account
	}
	sum, err := datahash.Compute(bytes.NewReader(f.Body), int64(len(f.Body)), f.Chunk)
	return known && err == nil && sum.DataHash == f.Hash
}

func readStored(ctx context.Context, v V2, reads []*earlyRead) {
	if len(reads) == 0 || ctx.Err() != nil {
		return
	}
	logger.Logf("storage: reading %d files while the boot goes on", len(reads))
	queue := make(chan *earlyRead, len(reads))
	for _, r := range reads {
		queue <- r
	}
	close(queue)
	v.greet(ctx)
	for range min(earlyAtOnce, len(reads)) {
		go func() {
			for r := range queue {
				if ctx.Err() == nil && r.begins() {
					r.body, r.err = v.read(ctx, keysFrom(v, r.account), r.hash)
					close(r.done)
				}
			}
		}()
	}
}

func keysFrom(v V2, account string) []StorageKey {
	keys := v.keys()
	if i := slices.IndexFunc(keys, func(k StorageKey) bool { return k.Account == account }); i > 0 {
		keys[0], keys[i] = keys[i], keys[0]
	}
	return keys
}

func (v V2) greet(ctx context.Context) {
	var all sync.WaitGroup
	for _, k := range v.keys() {
		if c, err := v.client(k.Key, readPurpose); err == nil {
			all.Go(func() { _, _ = c.Info(ctx) })
		}
	}
	all.Wait()
}

func DropEarly() {
	early.Lock()
	defer early.Unlock()
	if early.end != nil {
		early.end()
	}
	early.reads, early.end = nil, nil
}

func (r *earlyRead) begins() bool {
	early.Lock()
	defer early.Unlock()
	was := r.begun
	r.begun = true
	return !was
}

func takeEarly(ctx context.Context, hash [32]byte) ([]byte, bool) {
	early.Lock()
	r := early.reads[hash]
	delete(early.reads, hash)
	early.Unlock()
	if r == nil || r.begins() {
		return nil, false
	}
	select {
	case <-r.done:
		return r.body, r.err == nil
	case <-ctx.Done():
		return nil, false
	}
}
