package uploader

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
)

const (
	blobExtra     = 12 + 16
	Full          = "full"
	triesForLost  = 3
	lookEvery     = 6 * time.Hour
	recordTimeout = 30 * time.Second
)

var now = time.Now

type Home interface {
	Account() string
	Holds(ctx context.Context, hash [32]byte) (bool, error)
	Look(ctx context.Context, hash [32]byte) (bool, error)
	Served(hash [32]byte) (account string, ok bool)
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

func (h v2Home) Forget() { dataplane.ForgetOwn() }

func (h v2Home) Doubts() int { return dataplane.Doubts() }

type unreadable struct{ error }

func (e unreadable) Unwrap() error { return e.error }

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

func (u *Uploader) tryAgain(hash [32]byte) bool {
	u.missed[hash]++
	return u.missed[hash] < triesForLost
}

func (u *Uploader) atHome(ctx context.Context, hash [32]byte) (bool, error) {
	if u.home == nil {
		return true, nil
	}
	return u.home.Holds(ctx, hash)
}

func (u *Uploader) here(ctx context.Context, e *chain.IntelligentData) (bool, error) {
	if m := u.manifests[e.DataHash]; m != nil {
		for _, c := range m.Entries {
			hash, err := hashOf(c.StoragePtr.RootHash)
			if err != nil {
				return false, nil
			}
			if ok, err := u.atHome(ctx, hash); err != nil || !ok {
				return false, err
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
	if m == nil {
		dataKey, err := dataplane.OpenDataKey(sealedKey, u.agentSealPriv, u.agentKEM)
		if err != nil {
			return nil, err
		}
		if m, err = u.fetchOldManifest(ctx, e, dataKey); err != nil {
			return nil, err
		}
	}
	out := make([]manifest.StoragePtr, 0, len(m.Entries))
	for _, c := range m.Entries {
		if c.StoragePtr.RootHash != "" {
			out = append(out, c.StoragePtr)
		}
	}
	return out, nil
}

func (u *Uploader) missing(ctx context.Context, e *chain.IntelligentData, sealedKey []byte) ([]manifest.StoragePtr, error) {
	p := pointerOf(e.DataDescription)
	if u.home == nil || !p.V2() {
		return nil, nil
	}
	held, err := u.home.Holds(ctx, e.DataHash)
	if err != nil {
		return nil, err
	}
	if held && u.Doubts() == u.sure {
		return nil, nil
	}
	children, err := u.childrenOf(ctx, e, sealedKey)
	if err != nil {
		return nil, unreadable{err}
	}
	var out []manifest.StoragePtr
	for _, c := range children {
		hash, err := hashOf(c.RootHash)
		if err != nil {
			return nil, unreadable{err}
		}
		ok, err := u.home.Holds(ctx, hash)
		if err != nil {
			return nil, err
		}
		if !ok {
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
			again := w.role == UpstreamRole && !lostForGood(err) && u.tryAgain(w.entry.DataHash)
			if ctx.Err() != nil || !errors.As(err, &files) || w.foreign && !dataplane.NotThere(err) || again {
				return "", fmt.Errorf("copy %s into the agent's own storage account: %w", w.role, err)
			}
			logger.Logf("uploader.Apply: a file of %s cannot be copied into the agent's own storage account: %v", w.role, err)
			return w.role, nil
		}
	}
	return "", nil
}

func lostForGood(err error) bool {
	var refused *dataplane.Refused
	return dataplane.NotThere(err) || errors.As(err, &refused)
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
	ct, err := u.storage.Download(rctx, hash, u.locationOf(w.entry))
	if err != nil {
		var refused *dataplane.Refused
		if errors.As(err, &refused) && !refused.Source {
			return err
		}
		return unreadable{err}
	}
	got, err := u.put(ctx, ct)
	if err != nil {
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
	st, err := u.readChain(ctx)
	if err != nil {
		return "", err
	}
	u.catchUp(st.entries)
	if u.open != nil {
		return "it is not known whether the commit handed in before went through", nil
	}
	if err := u.look(ctx, st.entries); err != nil {
		return "", err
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
			return role + " is not in the agent's own storage account", nil
		}
	}
	if u.Doubts() == doubts {
		u.sure = doubts
	}
	if u.untold && u.committer != nil {
		return "the attestor has no list of what is in the agent's own storage account", nil
	}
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
