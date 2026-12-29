package main

import (
	"context"
	"sync"

	"golang.org/x/sync/semaphore"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/manifest"
)

const (
	filesAtOnceV2 = 16
	bytesAhead    = 32 << 20
)

func atOnce(at dataplane.Location) int {
	if at.V2 {
		return filesAtOnceV2
	}
	return filesAtOnce
}

type readAhead struct {
	ctx  context.Context
	end  context.CancelFunc
	most int
	room *semaphore.Weighted

	mu    sync.Mutex
	runs  map[string]*aheadRun
	queue []*aheadRun
	busy  int
	came  func()
}

type aheadRun struct {
	read func() ([]byte, error)
	size int64
	done chan struct{}
	got  []byte
	err  error
}

func newReadAhead(parent context.Context, most int, room int64) *readAhead {
	ctx, end := context.WithCancel(parent)
	return &readAhead{ctx: ctx, end: end, most: most, room: semaphore.NewWeighted(room), runs: map[string]*aheadRun{}}
}

type onDisk func(ctx context.Context, role string) map[string]string

func beginReads(parent context.Context, roles []framework.RoleSpec, keeps func(role string) bool, has onDisk, entries []decryptedEntry, rec syncedRecord) *readAhead {
	most := filesAtOnce
	for i := range entries {
		most = max(most, atOnce(entries[i].At))
	}
	a := newReadAhead(parent, most, bytesAhead)
	ctx := a.ctx
	for _, r := range roles {
		e := findEntry(entries, r.Name)
		if e == nil {
			continue
		}
		e.ahead = a
		at := e.At
		if keeps(r.Name) {
			if _, known := rec.contentOf(r.Name, e.root()); known {
				continue
			}
			_, at.Brief = rec.Roles[r.Name]
		}
		whole := r.Shape == framework.DirectoryManifest && !at.Brief
		a.start(e.root(), 0, func() ([]byte, error) {
			content, err := fetch(ctx, r.Name, e.root(), e.DataKey, at)
			if err == nil && whole {
				a.files(content, has(ctx, r.Name), e.DataKey, at)
			}
			return content, err
		})
	}
	return a
}

func readsFor(adapter framework.Framework, res *chainBootstrapResult, sealID string) *readAhead {
	var rec syncedRecord
	keeps := func(string) bool { return false }
	if keeper, ok := adapter.(framework.UncommittedKeeper); ok {
		keeps = keeper.KeepsUncommitted
		rec, _ = ownRecord(sealID, res.owner)
	}
	has := func(ctx context.Context, role string) map[string]string {
		disk, _, _ := diskContent(ctx, adapter, role)
		return hashesIn(disk)
	}
	return beginReads(context.Background(), adapter.Roles(), keeps, has, res.entries, rec)
}

func (a *readAhead) files(content []byte, had map[string]string, dataKey []byte, at dataplane.Location) {
	m, err := manifest.Unmarshal(content)
	if err != nil {
		return
	}
	for _, f := range m.Entries {
		if hash, ok := had[f.Path]; ok && hash == f.ContentHash {
			continue
		}
		size := max(int64(f.Size), int64(f.StoragePtr.Size), 1)
		if f.StoragePtr.RootHash == "" || !a.room.TryAcquire(size) {
			continue
		}
		a.start(f.StoragePtr.RootHash, size, func() ([]byte, error) { return fetch(a.ctx, f.Path, f.StoragePtr.RootHash, dataKey, at) })
	}
}

func (a *readAhead) start(root string, size int64, read func() ([]byte, error)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, twice := a.runs[root]; twice || a.runs == nil {
		a.room.Release(size)
		return
	}
	run := &aheadRun{read: read, size: size, done: make(chan struct{})}
	a.runs[root] = run
	a.queue = append(a.queue, run)
	if a.busy < a.most {
		a.busy++
		go a.work()
	}
}

func (a *readAhead) next() (run *aheadRun) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		for _, left := range a.queue {
			left.err = err
			close(left.done)
		}
		a.queue = nil
	}
	if len(a.queue) == 0 {
		a.busy--
		return nil
	}
	run, a.queue = a.queue[0], a.queue[1:]
	return run
}

func (a *readAhead) work() {
	for run := a.next(); run != nil; run = a.next() {
		run.got, run.err = run.read()
		close(run.done)
		if run.err == nil {
			a.tell()
		}
	}
}

func (a *readAhead) tell() {
	a.mu.Lock()
	came := a.came
	a.mu.Unlock()
	if came != nil {
		came()
	}
}

func (a *readAhead) tells(came func()) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.came = came
}

func (a *readAhead) take(ctx context.Context, root string) (content []byte, err error, was bool) {
	if a == nil {
		return nil, nil, false
	}
	a.mu.Lock()
	run := a.runs[root]
	delete(a.runs, root)
	a.mu.Unlock()
	if run == nil {
		return nil, nil, false
	}
	defer a.room.Release(run.size)
	select {
	case <-run.done:
		return run.got, run.err, run.err == nil || a.ctx.Err() == nil
	case <-ctx.Done():
		return nil, ctx.Err(), true
	}
}

func (a *readAhead) close() {
	a.end()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.runs = nil
}
