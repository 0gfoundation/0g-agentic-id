package dataplane

import (
	"context"
	"encoding/json"
	"sync"

	"seal-verify/internal/logger"
)

const (
	earlyAtOnce = 32
	earlyFiles  = 512
	earlyBytes  = 32 << 20
)

type NamedFile struct {
	Hash [32]byte
	Size int64
}

func parseFiles(raw json.RawMessage) []NamedFile {
	var in []struct {
		Hash string `json:"hash"`
		Size int64  `json:"size"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &in) != nil {
		return nil
	}
	var out []NamedFile
	for _, f := range in {
		if hash, err := parseRoot(f.Hash); err == nil && f.Size >= 0 {
			out = append(out, NamedFile{Hash: hash, Size: f.Size})
		}
	}
	return out
}

type earlyRead struct {
	hash  [32]byte
	begun bool
	done  chan struct{}
	body  []byte
	err   error
}

var early struct {
	sync.Mutex
	reads map[[32]byte]*earlyRead
	end   context.CancelFunc
}

func ReadEarly() {
	v := ActiveV2()
	if v == nil || len(v.Files) == 0 {
		return
	}
	reads, queue := map[[32]byte]*earlyRead{}, make(chan *earlyRead, len(v.Files))
	room := int64(earlyBytes)
	for _, f := range v.Files {
		if reads[f.Hash] != nil || f.Size > room || len(reads) == earlyFiles {
			continue
		}
		room -= f.Size
		r := &earlyRead{hash: f.Hash, done: make(chan struct{})}
		reads[f.Hash] = r
		queue <- r
	}
	close(queue)
	DropEarly()
	ctx, end := context.WithCancel(context.Background())
	early.Lock()
	early.reads, early.end = reads, end
	workers := min(earlyAtOnce, len(reads))
	early.Unlock()
	logger.Logf("storage: reading %d files while the boot goes on", len(queue))
	go func() {
		v.greet(ctx)
		for range workers {
			go func() {
				for r := range queue {
					if ctx.Err() == nil && r.begins() {
						r.body, r.err = v.read(ctx, v.keys(), r.hash)
						close(r.done)
					}
				}
			}()
		}
	}()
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
