package uploader

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
)

const (
	blobExtra   = 12 + 16
	Full        = "full"
	looksAtOnce = 8
	lookEvery   = 6 * time.Hour
	readsWait   = 10 * time.Minute
	recordWait  = time.Hour
	heldWait    = 24 * time.Hour
	keptUnput   = 8 << 20
)

var (
	now           = time.Now
	recordTimeout = 30 * time.Second
)

type Home interface {
	Account() string
	Holds(ctx context.Context, hash [32]byte) (bool, error)
	Look(ctx context.Context, hash [32]byte) (bool, error)
	Served(hash [32]byte) (account string, ok bool)
	Lost(hash [32]byte)
	Forget()
	Doubts() int
}

type v2Home struct{ v2 dataplane.V2 }

func (h v2Home) Account() string { return h.v2.Write.Account }

func (h v2Home) Served(hash [32]byte) (string, bool) { return dataplane.AccountOf(hash) }

func (h v2Home) Holds(ctx context.Context, hash [32]byte) (bool, error) {
	return h.v2.Holds(ctx, hash)
}

func (h v2Home) Look(ctx context.Context, hash [32]byte) (bool, error) {
	return h.v2.Look(ctx, hash)
}

func (h v2Home) Lost(hash [32]byte) { dataplane.Lost(hash) }

func (h v2Home) Forget() { dataplane.ForgetOwn() }

func (h v2Home) Doubts() int { return dataplane.Doubts() }

type unreadable struct{ error }

func (e unreadable) Unwrap() error { return e.error }

type outOfReach struct{ error }

func (e outOfReach) Unwrap() error { return e.error }

type Waiting struct{ Err error }

func (w *Waiting) Error() string { return w.Err.Error() }

func (w *Waiting) Unwrap() error { return w.Err }

func pointerOf(desc string) dataplane.Pointer {
	var d onChainDescription
	if err := json.Unmarshal([]byte(desc), &d); err != nil {
		return dataplane.Pointer{}
	}
	return d.StoragePtr
}

func (u *Uploader) locationOf(e *chain.IntelligentData) dataplane.Location {
	at := pointerOf(e.DataDescription).Location(u.fallbackIndexer)
	at.Brief = u.home != nil
	return at
}

func (u *Uploader) onV1(e *chain.IntelligentData) bool {
	return e != nil && u.home != nil && !u.stuck[e.DataHash] && !pointerOf(e.DataDescription).V2()
}

func (u *Uploader) known(role string, e *chain.IntelligentData) bool {
	return e != nil && u.agent.ChainEntry(role).DataHash == rootHexOf(*e)
}

func (u *Uploader) keeps(role string) bool { return u.isDeclared(role) || role == UpstreamRole }

func (u *Uploader) replaceable(ctx context.Context, err error) bool {
	var files unreadable
	var refused *dataplane.Refused
	return ctx.Err() == nil && errors.As(err, &files) && !(errors.As(err, &refused) && !refused.Source)
}

func (u *Uploader) mayComeBack(what [32]byte, err error, patience time.Duration) bool {
	var storage outOfReach
	if !errors.As(err, &storage) || lostForGood(err) {
		return false
	}
	since, ok := u.missed[what]
	if !ok {
		since = now()
		u.missed[what] = since
	}
	return now().Sub(since) < patience
}

func lostForGood(err error) bool {
	var refused *dataplane.Refused
	return dataplane.NotThere(err) || errors.As(err, &refused)
}

func (u *Uploader) isHere(ctx context.Context, e *chain.IntelligentData) bool {
	ok, err := u.atHome(ctx, e.DataHash)
	return ok && err == nil
}

func (u *Uploader) atHome(ctx context.Context, hash [32]byte) (bool, error) {
	if u.home == nil {
		return true, nil
	}
	if account, ok := u.home.Served(hash); ok {
		return account == u.home.Account(), nil
	}
	if _, told := u.deleted[hash]; told {
		return false, nil
	}
	if !u.looking && u.trust == u.Doubts() {
		return true, nil
	}
	return u.home.Holds(ctx, hash)
}

func (u *Uploader) OnHome(f func(account string)) { u.onHome = f }

func (u *Uploader) EverythingWasIn(account string) {
	if u.home != nil && account == u.home.Account() {
		u.trust = u.Doubts()
	}
}

func (u *Uploader) allIsHere(doubts int) {
	if u.home == nil || u.Doubts() != doubts || u.trust == doubts && u.sure != doubts && !u.looking {
		return
	}
	u.sure, u.trust = doubts, -1
	u.noteHome(u.home.Account())
}

func (u *Uploader) noteHome(account string) {
	if u.onHome != nil {
		u.onHome(account)
	}
}

func (u *Uploader) whichAreHere(ctx context.Context, files []manifest.StoragePtr) (map[string]bool, error) {
	here := make(map[string]bool, len(files))
	var mu sync.Mutex
	looks, ctx := errgroup.WithContext(ctx)
	looks.SetLimit(looksAtOnce)
	asked := make(map[string]bool, len(files))
	for _, f := range files {
		hash, err := hashOf(f.RootHash)
		if err != nil || asked[f.RootHash] {
			continue
		}
		asked[f.RootHash] = true
		looks.Go(func() error {
			ok, err := u.atHome(ctx, hash)
			mu.Lock()
			defer mu.Unlock()
			here[f.RootHash] = ok
			return err
		})
	}
	return here, looks.Wait()
}

func (u *Uploader) here(ctx context.Context, e *chain.IntelligentData) (bool, error) {
	if m := u.manifests[e.DataHash]; m != nil {
		files := make([]manifest.StoragePtr, 0, len(m.Entries))
		for _, c := range m.Entries {
			files = append(files, c.StoragePtr)
		}
		there, err := u.whichAreHere(ctx, files)
		if err != nil {
			return false, err
		}
		for _, f := range files {
			if !there[f.RootHash] {
				return false, nil
			}
		}
	}
	return u.atHome(ctx, e.DataHash)
}

func (u *Uploader) childrenOf(ctx context.Context, e *chain.IntelligentData, sealedKey []byte) ([]manifest.StoragePtr, error) {
	role := roleOf(e.DataDescription)
	if role == UpstreamRole || u.shapeOf(role) != framework.DirectoryManifest {
		return nil, nil
	}
	m := u.manifests[e.DataHash]
	if list, ok := u.lists[rootHexOf(*e)]; ok && m == nil {
		return list, nil
	}
	if m == nil {
		dataKey, err := dataplane.OpenDataKey(sealedKey, u.agentSealPriv, u.agentKEM)
		if err != nil {
			return nil, err
		}
		if m, err = u.fetchOldManifest(ctx, e, dataKey); err != nil {
			return nil, err
		}
	}
	return filesNamedIn(m), nil
}

func filesNamedIn(m *manifest.Manifest) []manifest.StoragePtr {
	out := make([]manifest.StoragePtr, 0, len(m.Entries))
	for _, c := range m.Entries {
		if c.StoragePtr.RootHash != "" {
			out = append(out, c.StoragePtr)
		}
	}
	return out
}

func (u *Uploader) KeepListsIn(load func() ([]byte, error), save func([]byte) error) {
	u.saveLists = save
	b, err := load()
	if err == nil {
		err = json.Unmarshal(b, &u.lists)
	}
	if err != nil {
		u.lists = nil
	}
}

func (u *Uploader) keepLists(entries []chain.IntelligentData) {
	if u.saveLists == nil || u.home == nil {
		return
	}
	lists, same := map[string][]manifest.StoragePtr{}, true
	for i := range entries {
		of := rootHexOf(entries[i])
		if had, ok := u.lists[of]; ok {
			lists[of] = had
		} else if m := u.manifests[entries[i].DataHash]; m != nil {
			lists[of], same = filesNamedIn(m), false
		}
	}
	if same && len(lists) == len(u.lists) {
		return
	}
	u.lists = lists
	b, err := json.Marshal(lists)
	if err == nil {
		err = u.saveLists(b)
	}
	if err != nil {
		logger.Logf("uploader: keep the lists of stored files: %v", err)
	}
}

func (u *Uploader) missing(ctx context.Context, e *chain.IntelligentData, sealedKey []byte) ([]manifest.StoragePtr, error) {
	p := pointerOf(e.DataDescription)
	if u.home == nil || !p.V2() {
		return nil, nil
	}
	held, err := u.atHome(ctx, e.DataHash)
	if err != nil {
		return nil, err
	}
	if held && (u.Doubts() == u.sure || !u.looking && u.Doubts() == u.trust) {
		return nil, nil
	}
	children, err := u.childrenOf(ctx, e, sealedKey)
	if err != nil {
		return nil, unreadable{err}
	}
	there, err := u.whichAreHere(ctx, children)
	if err != nil {
		return nil, err
	}
	var out []manifest.StoragePtr
	for _, c := range children {
		if _, err := hashOf(c.RootHash); err != nil {
			return nil, unreadable{err}
		}
		if !there[c.RootHash] {
			out = append(out, c)
		}
	}
	if !held {
		out = append(out, manifest.StoragePtr{RootHash: rootHexOf(*e), Size: p.Size})
	}
	return out, nil
}

func (u *Uploader) bring(ctx context.Context, p *plan) (string, error) {
	for _, w := range p.works {
		for _, c := range w.copies {
			err := u.copyHere(ctx, w, c)
			if err == nil {
				continue
			}
			var files unreadable
			again := w.role == UpstreamRole && u.mayComeBack(w.entry.DataHash, err, recordWait)
			if ctx.Err() != nil || !errors.As(err, &files) || w.foreign && !dataplane.NotThere(err) || again {
				return "", fmt.Errorf("copy %s into the agent's own storage account: %w", w.role, err)
			}
			logger.Logf("uploader.Apply: a file of %s cannot be copied into the agent's own storage account: %v", w.role, err)
			return w.role, nil
		}
	}
	return "", nil
}

func (u *Uploader) copyHere(ctx context.Context, w *work, c manifest.StoragePtr) error {
	hash, err := hashOf(c.RootHash)
	if err != nil {
		return unreadable{err}
	}
	if held, err := u.home.Holds(ctx, hash); err != nil || held {
		return err
	}
	rctx := ctx
	if w.role == UpstreamRole {
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(ctx, recordTimeout)
		defer cancel()
	}
	ct := u.unput[hash]
	if ct == nil {
		if ct, err = u.storage.Download(rctx, hash, u.locationOf(w.entry)); err != nil {
			var refused *dataplane.Refused
			if errors.As(err, &refused) && !refused.Source {
				return err
			}
			return unreadable{outOfReach{err}}
		}
	}
	got, err := u.put(ctx, ct)
	u.unput = nil
	if err != nil {
		if len(ct) <= keptUnput {
			u.unput = map[[32]byte][]byte{hash: ct}
		}
		return err
	}
	if got != hash {
		return unreadable{fmt.Errorf("the copy of 0x%x is stored as 0x%x", hash, got)}
	}
	return nil
}

func (u *Uploader) put(ctx context.Context, ciphertext []byte) ([32]byte, error) {
	root, err := u.storage.Upload(ctx, ciphertext)
	if err == nil && u.home != nil {
		u.loose[root] = int64(len(ciphertext))
	}
	return root, err
}

type Room struct{ Held, Max int64 }

func (u *Uploader) fits(more int64) error {
	if u.home == nil || u.room.Max <= 0 || more == 0 {
		return nil
	}
	var loose int64
	for _, n := range u.loose {
		loose += n
	}
	if u.room.Held+loose+more <= u.room.Max {
		return nil
	}
	logger.Logf("uploader.Apply: this save adds %d bytes to the %d held, and the storage card pays for %d", more, u.room.Held+loose, u.room.Max)
	return &dataplane.Refused{Reason: Full}
}

func (u *Uploader) keepManifestsOf(entries []chain.IntelligentData) {
	kept := map[[32]byte]*manifest.Manifest{}
	for _, e := range entries {
		if m := u.manifests[e.DataHash]; m != nil {
			kept[e.DataHash] = m
		}
	}
	u.manifests = kept
}

func (u *Uploader) Behind(ctx context.Context) (string, error) {
	u.looking = true
	defer func() { u.looking = false }()
	over, err := u.earlierIsOver(ctx)
	if err != nil {
		return "", err
	}
	st, err := u.readChain(ctx)
	if err != nil {
		return "", err
	}
	u.catchUp(st.entries)
	if over {
		u.forgetEarlier()
	}
	if u.open != nil || u.earlier {
		return "it is not known whether the commit handed in before went through", nil
	}
	if err := u.look(ctx, st.entries); err != nil {
		return "", err
	}
	for _, r := range u.adapter.Roles() {
		if u.agent.ChainEntry(r.Name).DataHash != "" && findChainEntry(st.entries, r.Name) == nil {
			return r.Name + " is no longer on chain", nil
		}
	}
	doubts := u.Doubts()
	for i := range st.entries {
		e := &st.entries[i]
		role := roleOf(e.DataDescription)
		switch {
		case !u.keeps(role), u.isDeclared(role) && !u.known(role, e):
			continue
		case u.onV1(e):
			return role + " is still on the old storage", nil
		}
		sk, err := st.sealedKey(e)
		if err != nil {
			return "", err
		}
		missing, err := u.missing(ctx, e, sk)
		switch {
		case err != nil && !u.replaceable(ctx, err):
			return "", fmt.Errorf("where %s is stored: %w", role, err)
		case err != nil || len(missing) > 0:
			u.trust = -1
			u.noteHome("")
			return role + " is not in the agent's own storage account", nil
		}
	}
	u.allIsHere(doubts)
	u.keepLists(st.entries)
	if u.untold && u.committer != nil {
		return "the attestor has no list of what is in the agent's own storage account", nil
	}
	u.fetchRecord(ctx, st)
	return "", nil
}

func (u *Uploader) look(ctx context.Context, entries []chain.IntelligentData) error {
	if u.home == nil || now().Sub(u.looked) < lookEvery {
		return nil
	}
	for i := range entries {
		e := &entries[i]
		if account, ok := u.home.Served(e.DataHash); !u.keeps(roleOf(e.DataDescription)) || !ok || account != u.home.Account() {
			continue
		}
		held, err := u.home.Look(ctx, e.DataHash)
		if err != nil {
			return fmt.Errorf("where %s is stored: %w", roleOf(e.DataDescription), err)
		}
		if !held {
			logger.Logf("storage: %s is no longer in the agent's own storage account; everything is looked for again", roleOf(e.DataDescription))
			u.home.Forget()
			break
		}
	}
	u.looked = now()
	return nil
}
