package uploader

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
)

type chainState struct {
	entries []chain.IntelligentData
	keys    map[[32]byte][]byte
}

func (st chainState) sealedKey(e *chain.IntelligentData) ([]byte, error) {
	sk, ok := st.keys[e.DataHash]
	if !ok {
		return nil, fmt.Errorf("role %q has iData but no sealedKey", roleOf(e.DataDescription))
	}
	return sk, nil
}

func (st chainState) whole() error {
	for i := range st.entries {
		if _, err := st.sealedKey(&st.entries[i]); err != nil {
			return err
		}
	}
	return nil
}

type plan struct {
	CommitPlan
	works  []*work
	copies int
	doubts int
}

type work struct {
	role    string
	hash    string
	records bool
	foreign bool
	onChain *chain.IntelligentData
	entry   *chain.IntelligentData
	sealed  []byte
	copies  []manifest.StoragePtr
	next    *manifest.Manifest
	build   *building
	up      *UpstreamCommit
	waits   error
}

type building struct {
	plaintext []byte
	dataKey   []byte
	oldKey    []byte
	basis     string
	kid       [32]byte
	ref       *upstreamRef
	files     *fileSet
}

type fileSet struct {
	seen    *manifest.Manifest
	at      dataplane.Location
	fresh   []int
	carried map[string]bool
	uploads int
	bytes   int64
}

func (w *work) unchanged() bool {
	return w.onChain != nil && w.entry != nil && w.entry.DataHash == w.onChain.DataHash
}

func (w *work) uploads() (int, int64) {
	switch {
	case w.build == nil:
		return 0, 0
	case w.build.files == nil:
		return 1, int64(len(w.build.plaintext)) + blobExtra
	default:
		return w.build.files.uploads, w.build.files.bytes
	}
}

func (w *work) outcome() outcome {
	o := outcome{role: w.role, contentHash: w.hash, onChain: w.hash}
	if w.entry != nil {
		o.dataHash = rootHexOf(*w.entry)
	}
	if w.next != nil {
		if stored, err := w.next.Marshal(); err == nil {
			if bare, err := manifest.StripStoragePtrs(stored); err == nil {
				o.onChain = sha256Hex(bare)
			}
		}
	}
	return o
}

func (u *Uploader) decide(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit, st chainState, mode applyMode, lost map[string]bool) (*plan, error) {
	p, err := u.decideAll(ctx, plaintexts, up, st, mode, lost)
	if err != nil || p.Entries > 0 || len(st.entries) == 0 {
		return p, err
	}
	mode.holder = u.holder()
	if p, err = u.decideAll(ctx, plaintexts, up, st, mode, lost); err == nil && p.Entries == 0 {
		err = fmt.Errorf("the chain takes no empty list, and %s cannot be read", mode.holder)
	}
	return p, err
}

func (u *Uploader) holder() string {
	roles := u.adapter.Roles()
	i := slices.IndexFunc(roles, func(r framework.RoleSpec) bool { return r.Shape == framework.DirectoryManifest })
	return roles[max(i, 0)].Name
}

func (u *Uploader) decideAll(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit, st chainState, mode applyMode, lost map[string]bool) (*plan, error) {
	p := &plan{doubts: u.Doubts()}
	for _, r := range u.adapter.Roles() {
		plaintext, read := plaintexts[r.Name]
		w, err := u.decideRole(ctx, r, plaintext, read, st, mode, lost[r.Name])
		if err != nil {
			return nil, err
		}
		if w != nil {
			p.works = append(p.works, w)
		}
	}
	w, err := u.decideUpstream(ctx, up, st, mode, lost[UpstreamRole])
	if err != nil {
		return nil, err
	}
	if w != nil {
		p.works = append(p.works, w)
	}
	p.count(st)
	return p, nil
}

func (p *plan) waits() error {
	var roles []string
	var why []error
	for _, w := range p.works {
		if w.waits != nil {
			roles, why = append(roles, w.role), append(why, w.waits)
		}
	}
	if len(why) == 0 {
		return nil
	}
	return fmt.Errorf("uploader.Apply: everything but %s is saved: %w", strings.Join(roles, ", "), errors.Join(why...))
}

func (p *plan) count(st chainState) {
	p.CommitPlan, p.copies = CommitPlan{}, 0
	held := map[string]bool{}
	for _, k := range st.keys {
		held[string(k)] = true
	}
	stays := 0
	copied := map[string]bool{}
	for _, w := range p.works {
		if w.onChain != nil {
			stays++
		}
		if w.entry == nil && w.build == nil {
			p.Send = p.Send || w.onChain != nil
			continue
		}
		p.Entries++
		p.Send = p.Send || !w.unchanged()
		if hybridkem.IsHybrid(w.sealed) {
			if held[string(w.sealed)] {
				p.Hybrid++
			} else {
				p.NewHybrid++
			}
		}
		n, bytes := w.uploads()
		p.Uploads += n
		p.Bytes += bytes
		for _, c := range w.copies {
			if !copied[c.RootHash] {
				copied[c.RootHash] = true
				p.copies++
				p.Bytes += int64(c.Size)
			}
		}
	}
	p.Send = p.Send || stays != len(st.entries)
}

func (p *plan) inTheOrderOf(entries []chain.IntelligentData) {
	at := map[string]int{}
	for i := range entries {
		at[roleOf(entries[i].DataDescription)] = i
	}
	slices.SortStableFunc(p.works, func(a, b *work) int { return at[a.role] - at[b.role] })
}

func (u *Uploader) decideRole(ctx context.Context, r framework.RoleSpec, plaintext []byte, read bool, st chainState, mode applyMode, lost bool) (*work, error) {
	onChain := findChainEntry(st.entries, r.Name)
	if !read {
		if onChain == nil {
			return nil, nil
		}
		w, err := u.keep(ctx, r.Name, onChain, st)
		if err == nil && lost {
			err = errors.New("nobody has its files")
		}
		if err != nil {
			return nil, fmt.Errorf("copy %s into the agent's own storage account: %w", r.Name, err)
		}
		return w, nil
	}
	hash := sha256Hex(plaintext)
	same := u.agent.ChainEntry(r.Name).ContentHash == hash
	known := u.known(r.Name, onChain)
	mode.rekey = mode.rekey && movable(onChain, st.keys) // LEGACY(ecies-data-key)
	if onChain != nil && !known && same && !lost {
		logger.Once("uploader.foreign:"+rootHexOf(*onChain), "uploader: %s on chain (%s) was not written or read by this container, which has changed nothing in it; it stays", r.Name, rootHexOf(*onChain))
		w, err := u.keep(ctx, r.Name, onChain, st)
		if err == nil {
			w.foreign = true
		}
		if err == nil || !dataplane.NotThere(err) {
			return w, err
		}
	}
	if hash == sha256Hex(u.adapter.Defaults(r.Name)) && r.Name != mode.holder {
		if onChain == nil && same && u.agent.ChainEntry(r.Name).DataHash == "" {
			return nil, nil
		}
		return &work{role: r.Name, hash: hash, records: true, onChain: onChain}, nil
	}
	if known && same && !mode.rekey && !lost && !u.onV1(onChain) {
		w, err := u.keep(ctx, r.Name, onChain, st)
		if err == nil || !u.replaceable(ctx, err) || !mode.last && u.isHere(ctx, onChain) && u.mayComeBack(onChain.DataHash, err, readsWait) {
			return w, err
		}
		logger.Logf("uploader.Apply: the files of %s cannot be told (%v); it is written anew", r.Name, err)
	}
	w, err := u.rebuild(ctx, r, plaintext, hash, onChain, st, mode)
	if err != nil {
		w = &work{role: r.Name, onChain: onChain}
		if err := u.staysAsItIs(w, st, err); err != nil {
			return nil, err
		}
	}
	return w, nil
}

func (u *Uploader) staysAsItIs(w *work, st chainState, why error) error {
	var waits *Waiting
	if !errors.As(why, &waits) {
		return why
	}
	if !u.onV1(w.onChain) {
		return waits.Err
	}
	sk, err := st.sealedKey(w.onChain)
	if err != nil {
		return err
	}
	logger.Logf("uploader.Apply: %s stays on the old storage for now: %v", w.role, why)
	*w = work{role: w.role, onChain: w.onChain, entry: w.onChain, sealed: sk, waits: why}
	return nil
}

func (u *Uploader) keep(ctx context.Context, role string, e *chain.IntelligentData, st chainState) (*work, error) {
	sk, err := st.sealedKey(e)
	if err != nil {
		return nil, err
	}
	missing, err := u.missing(ctx, e, sk)
	if err != nil {
		return nil, fmt.Errorf("where %s is stored: %w", role, err)
	}
	return &work{role: role, onChain: e, entry: e, sealed: sk, copies: missing}, nil
}

func (u *Uploader) rebuild(ctx context.Context, r framework.RoleSpec, plaintext []byte, hash string, onChain *chain.IntelligentData, st chainState, mode applyMode) (*work, error) {
	w := &work{role: r.Name, hash: hash, records: true, onChain: onChain}
	b := &building{plaintext: plaintext, basis: basisOf(onChain)}
	var err error
	if mode.rekey { // LEGACY(ecies-data-key)
		var k pendingKey
		k, b.oldKey, b.basis, err = u.rekeyOf(onChain, st.keys)
		b.dataKey, w.sealed = k.dataKey, k.sealedKey
	} else {
		b.dataKey, w.sealed, err = u.resolveKey(r.Name, onChain, st.keys)
	}
	if err != nil {
		return nil, err
	}
	b.kid = keyID(b.dataKey)
	if e, ok := u.pending.leaf(r.Name, b.basis, hash); ok {
		if ok, err = u.here(ctx, &e); err != nil {
			return nil, err
		}
		if ok {
			logger.Logf("uploader.Apply: %s reuses the blob an earlier attempt uploaded (0x%x)", r.Name, e.DataHash)
			w.entry = &e
			return w, nil
		}
	}
	if r.Shape == framework.DirectoryManifest {
		return w, u.sortFiles(ctx, w, b, mode.last)
	}
	if e, ok := u.uploaded.whole(r.Name, b.kid, hash); ok {
		if ok, err = u.here(ctx, &e); err != nil {
			return nil, err
		}
		if ok {
			logger.Logf("uploader.Apply: %s reuses the blob uploaded earlier for this content (0x%x)", r.Name, e.DataHash)
			w.entry = &e
			return w, nil
		}
	}
	w.build = b
	return w, nil
}

func (u *Uploader) sortFiles(ctx context.Context, w *work, b *building, last bool) error {
	next, err := manifest.Unmarshal(b.plaintext)
	if err != nil {
		return fmt.Errorf("parse new manifest for %s: %w", w.role, err)
	}
	seen, _ := manifest.Unmarshal(b.plaintext)
	w.next = next
	f := &fileSet{seen: seen, carried: map[string]bool{}}
	named := w.onChain != nil && b.oldKey == nil && !u.onV1(w.onChain)
	var old *manifest.Manifest
	if w.onChain != nil && (named || holdsBack(next)) {
		f.at = u.locationOf(w.onChain)
		openWith := b.dataKey
		if b.oldKey != nil {
			openWith = b.oldKey
		}
		if old, err = u.fetchOldManifest(ctx, w.onChain, openWith); err != nil {
			err = unreadable{fmt.Errorf("fetch prior manifest for %s: %w", w.role, err)}
			if u.home == nil || !u.replaceable(ctx, err) {
				return err
			}
			switch held := holdsBack(next); {
			case held && u.mayComeBack(w.onChain.DataHash, err, heldWait),
				!held && !last && u.isHere(ctx, w.onChain) && u.mayComeBack(w.onChain.DataHash, err, readsWait):
				return &Waiting{err}
			}
			logger.Logf("uploader.Apply: %v; every file of the role is written anew", err)
			old, named = nil, false
		}
	}
	held := resolveHeld(w.role, next, old)
	committed := map[string]manifest.StoragePtr{}
	if old != nil && named {
		for _, e := range old.Entries {
			if !e.IsHeld() {
				committed[e.ContentHash] = e.StoragePtr
				u.uploaded.keepEntry(w.role, b.kid, e.ContentHash, e.StoragePtr)
			}
		}
		if prior, err := old.Marshal(); err == nil {
			u.uploaded.keepWhole(w.role, b.kid, sha256Hex(prior), *w.onChain)
		}
	}

	known := make([][]manifest.StoragePtr, len(next.Entries))
	for i, e := range next.Entries {
		if named {
			if held[e.Path] {
				known[i] = append(known[i], e.StoragePtr)
			} else if o := old.EntryByPath(e.Path); o != nil && o.ContentHash == e.ContentHash {
				known[i] = append(known[i], o.StoragePtr)
			}
		}
		if p, ok := u.pending.blob(w.role, e.Path, b.basis, e.ContentHash); ok {
			known[i] = append(known[i], p)
		}
		if p, ok := committed[e.ContentHash]; ok {
			known[i] = append(known[i], p)
		}
		if p, ok := u.uploaded.entry(w.role, b.kid, e.ContentHash); ok {
			known[i] = append(known[i], p)
		}
	}
	there, err := u.whichAreHere(ctx, slices.Concat(known...))
	if err != nil {
		return err
	}
	counted := map[string]bool{}
	for i := range next.Entries {
		e := &next.Entries[i]
		if at := slices.IndexFunc(known[i], func(p manifest.StoragePtr) bool { return there[p.RootHash] }); at >= 0 {
			e.StoragePtr = known[i][at]
			continue
		}
		f.fresh = append(f.fresh, i)
		if held[e.Path] {
			f.carried[e.Path] = true
		} else {
			e.StoragePtr = manifest.StoragePtr{RootHash: "0x" + strings.Repeat("0", 64), Size: e.Size + blobExtra}
		}
		if !counted[e.ContentHash] {
			counted[e.ContentHash] = true
			f.uploads++
			f.bytes += int64(e.StoragePtr.Size)
		}
	}

	filled, err := next.Marshal()
	if err != nil {
		return fmt.Errorf("marshal filled manifest for %s: %w", w.role, err)
	}
	if len(f.fresh) == 0 {
		if old != nil && named {
			if prior, err := old.Marshal(); err == nil && bytes.Equal(prior, filled) {
				ok, err := u.atHome(ctx, w.onChain.DataHash)
				if err != nil {
					return err
				}
				if ok {
					w.entry = w.onChain
					return nil
				}
			}
		}
		if e, ok := u.uploaded.whole(w.role, b.kid, sha256Hex(filled)); ok {
			if ok, err = u.atHome(ctx, e.DataHash); err != nil {
				return err
			}
			if ok {
				u.manifests[e.DataHash] = next
				logger.Logf("uploader.Apply: %s reuses the manifest uploaded earlier for this content (%s)", w.role, rootHexOf(e))
				w.entry = &e
				return nil
			}
		}
	}
	f.uploads++
	f.bytes += int64(len(filled)) + blobExtra
	b.files, w.build = f, b
	return nil
}

func holdsBack(m *manifest.Manifest) bool {
	for _, e := range m.Entries {
		if e.IsHeld() {
			return true
		}
	}
	return false
}

func (u *Uploader) decideUpstream(ctx context.Context, up *UpstreamCommit, st chainState, mode applyMode, lost bool) (*work, error) {
	onChain := findChainEntry(st.entries, UpstreamRole)
	w := &work{role: UpstreamRole, onChain: onChain}
	if up != nil && names(onChain, up) {
		up = nil
	}
	b := &building{basis: basisOf(onChain)}
	var err error
	moves := mode.rekey && movable(onChain, st.keys)
	if moves { // LEGACY(ecies-data-key)
		k, oldKey, basis, err := u.rekeyOf(onChain, st.keys)
		if err == nil && up == nil {
			up, err = u.recordOnChain(ctx, onChain, oldKey)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			logger.Logf("uploader.Rekey: the upstream record keeps its data key: %v", err)
			moves = false
		} else {
			b.dataKey, w.sealed, b.basis = k.dataKey, k.sealedKey, basis
		}
	}
	if up == nil && onChain == nil {
		return nil, nil
	}
	if !moves {
		if b.dataKey, w.sealed, err = u.resolveKey(UpstreamRole, onChain, st.keys); err != nil {
			return nil, err
		}
	}
	if up == nil && u.onV1(onChain) {
		if up, err = u.recordOnChain(ctx, onChain, b.dataKey); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			logger.Logf("uploader.Apply: the upstream record 0x%x cannot be read (%v); it stays as it is on chain until the next start", onChain.DataHash, err)
			u.stuck[onChain.DataHash] = true
		}
	}
	if up == nil {
		missing, err := u.missing(ctx, onChain, w.sealed)
		if err != nil {
			return nil, fmt.Errorf("where %s is stored: %w", UpstreamRole, err)
		}
		if len(missing) == 0 || !lost && u.recordCopy(onChain) == nil {
			w.entry, w.copies = onChain, missing
			return w, nil
		}
		if up = u.recordCopy(onChain); up == nil {
			return &work{role: UpstreamRole, onChain: onChain}, nil
		}
	}
	w.up = up
	if len(up.Plaintext) == 0 || up.Source == "" || up.Digest == "" {
		return nil, errors.New("incomplete upstream record")
	}
	w.hash = sha256Hex(up.Plaintext)
	if e, ok := u.pending.leaf(UpstreamRole, b.basis, w.hash); ok {
		if ok, err = u.here(ctx, &e); err != nil {
			return nil, err
		}
		if ok {
			logger.Logf("uploader.Apply: %s reuses the blob an earlier attempt uploaded (0x%x)", UpstreamRole, e.DataHash)
			w.entry = &e
			return w, nil
		}
	}
	b.plaintext = up.Plaintext
	b.ref = &upstreamRef{Source: up.Source, Digest: up.Digest, Merge: up.Merge, Deferred: up.Deferred}
	w.build = b
	return w, nil
}

func (u *Uploader) push(ctx context.Context, w *work) error {
	b := w.build
	var e chain.IntelligentData
	var err error
	if b.files != nil {
		e, err = u.pushFiles(ctx, w)
	} else {
		e, err = u.pushLeaf(ctx, w.role, b.plaintext, b.dataKey, b.ref)
	}
	if err != nil {
		return err
	}
	u.pending.keepLeaf(w.role, b.basis, w.hash, e)
	if b.files == nil && b.ref == nil {
		u.uploaded.keepWhole(w.role, b.kid, w.hash, e)
	}
	w.entry = &e
	return nil
}

func hashOf(root string) ([32]byte, error) {
	raw, err := hex.DecodeString(trim0x(root))
	if err != nil || len(raw) != 32 {
		return [32]byte{}, fmt.Errorf("invalid storage_ptr.root_hash %q", root)
	}
	return [32]byte(raw), nil
}

func trim0x(s string) string {
	if len(s) >= 2 && s[:2] == "0x" {
		return s[2:]
	}
	return s
}
