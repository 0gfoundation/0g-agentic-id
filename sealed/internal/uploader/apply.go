package uploader

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/logger"
)

// Apply is the canonical "sync chain to disk" entry point. Called once per
// watcher tick. Wholesale-replacement semantics: constructs newDatas
// strictly from the adapter's declared roles' disk content, so any chain
// entry whose role is outside adapter.Roles() (legacy mint-only roles like
// `persona`, an old `framework` binding) gets dropped automatically. The one
// exception is sealed's own `upstream` record (upstream.go), carried
// verbatim with its sealed key.
//
// Per declared role, comparing the plaintext on disk to chainSnapshot:
//
//   - disk == sha256(Defaults(role)): omit from newDatas. §16.10
//     invariant: "plaintext = defaults ↔ no chain entry".
//   - disk == chain plaintext (cached chainSnapshot.ContentHash): reuse
//     the existing chain.IntelligentData verbatim — no encryption, no
//     0g-storage upload, no new sealedKey. Bandwidth + storage savings
//     compound to ~zero waste on every all-stable tick.
//   - disk != chain: encrypt with reused (or fresh) data_key, upload
//     ciphertext to 0g-storage, build fresh chain.IntelligentData.
//
// data_key reuse: if a role is already on chain we unseal the existing
// data_key (essential for manifest mode, where child blobs reference
// each other via storage_ptr encoded with the role-level key). New roles
// generate a fresh key.
//
// If the constructed newDatas array exactly equals current chainEntries
// (same set of role → DataHash bindings), the tx is skipped — saves gas
// when watcher polls find no actual change.
//
// Failure handling: any error (encrypt, 0g-storage upload, chain.Update)
// returns immediately without mutating the agent's state. The next tick will
// re-compute and retry — because chainSnapshot is unchanged on failure, the
// drift signal persists and Apply is naturally re-invoked. What the failed
// attempt already uploaded is kept (pending.go) and reused by the retry, so
// a blob is paid for once.
//
// plaintexts: caller (watcher tick) has already invoked adapter.EvolutionFor
// for every declared role this tick to seed currentSnapshot for /hello.
// It passes that same map in here so Apply doesn't re-read disk.
func (u *Uploader) Apply(ctx context.Context, plaintexts map[string][]byte) error {
	return u.ApplyWith(ctx, plaintexts, nil)
}

// ApplyWith is Apply that, when up is set, also replaces the upstream record
// with up in the same update transaction (an upstream merge commits the
// merged content and the record of what it merged together). The caller
// keeps it from running beside another Apply (watcher.Exclusive).
func (u *Uploader) ApplyWith(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit) error {
	return u.apply(ctx, plaintexts, up, applyMode{})
}

func (u *Uploader) HandInLast(ctx context.Context, plaintexts map[string][]byte) error {
	return u.apply(ctx, plaintexts, nil, applyMode{last: true})
}

func (u *Uploader) OnHandIn(f func(onChain map[string]string) (undo func())) { u.handingIn = f }

func (u *Uploader) OnLanded(f func(role, onChain string)) { u.onLanded = f }

// applyMode: last is the commit of a container told to stop; with rekey every
// role with an ECIES data key moves to a new one in the same update (rekey.go).
type applyMode struct{ last, rekey bool }

// outcome: contentHash is the role's content as the watcher reads it, onChain
// the content as the next boot reads it from the chain. They differ while a
// file is over its size limit: the chain then keeps its committed version.
type outcome struct {
	role        string
	contentHash string
	onChain     string
	dataHash    string // 0x... when on chain after this tx; "" when role was dropped
}

func (u *Uploader) readChain(ctx context.Context) (st chainState, err error) {
	for range 3 {
		if st.entries, err = u.chain.IntelligentDatasOf(ctx, u.tokenID); err != nil {
			return st, fmt.Errorf("read chain entries: %w", err)
		}
		if st.keys, err = u.chain.SealedKeysOf(ctx, u.tokenID); err != nil {
			return st, fmt.Errorf("read sealedKeysOf: %w", err)
		}
		if err = st.whole(); err == nil {
			return st, nil
		}
	}
	return st, err
}

const mostVersions = 64

func (u *Uploader) own(o outcome) {
	if o.dataHash == "" {
		return
	}
	list := u.versions[o.role]
	if i := slices.IndexFunc(list, func(v outcome) bool { return v.dataHash == o.dataHash }); i >= 0 {
		list[i] = o
		return
	}
	list = append(list, o)
	u.versions[o.role] = list[max(0, len(list)-mostVersions):]
}

func (u *Uploader) record(o outcome) {
	u.agent.RecordChainUpload(o.role, o.contentHash, o.dataHash)
	if u.onLanded != nil {
		u.onLanded(o.role, o.onChain)
	}
}

func (u *Uploader) catchUp(entries []chain.IntelligentData) {
	for _, r := range u.adapter.Roles() {
		had := u.agent.ChainEntry(r.Name)
		if len(u.versions[r.Name]) == 0 {
			u.own(outcome{role: r.Name, contentHash: had.ContentHash, onChain: had.ContentHash, dataHash: had.DataHash})
		}
		e := findChainEntry(entries, r.Name)
		if e == nil || rootHexOf(*e) == had.DataHash {
			continue
		}
		i := slices.IndexFunc(u.versions[r.Name], func(v outcome) bool { return v.dataHash == rootHexOf(*e) })
		if i < 0 {
			continue
		}
		logger.Logf("uploader: %s on chain is a version this container handed in earlier (%s); going on from there", r.Name, rootHexOf(*e))
		u.record(u.versions[r.Name][i])
	}
}

// apply is ApplyWith in one of these modes.
func (u *Uploader) apply(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit, mode applyMode) (err error) {
	// Lock every declared role for the duration so a concurrent Apply
	// (e.g. a future caller besides the watcher tick) can't race.
	for _, r := range u.adapter.Roles() {
		lock := u.lockFor(r.Name)
		lock.Lock()
		defer lock.Unlock()
	}
	defer func() {
		if err != nil && u.open != nil && !errors.Is(err, ErrUnsettled) {
			err = fmt.Errorf("%w; %w", err, ErrUnsettled)
		}
	}()
	if u.open != nil {
		if err := u.settle(ctx); err != nil {
			return err
		}
	}
	st, err := u.readChain(ctx)
	if err != nil {
		return fmt.Errorf("uploader.Apply: %w", err)
	}
	u.catchUp(st.entries)
	if up != nil {
		u.CarryUpstream(nil)
	} else if up = u.carried(findChainEntry(st.entries, UpstreamRole)); up != nil {
		logger.Logf("uploader.Apply: carrying the upstream record of merge %s, whose own commit has not been seen on chain", up.Merge)
	}
	p, err := u.prepare(ctx, plaintexts, up, st, mode)
	if err != nil {
		return err
	}
	tell := u.untold && u.committer != nil
	if !p.Send && !tell {
		u.nothingToSend(p)
		return nil
	}

	var outcomes []outcome
	newEntries := make([]chain.IntelligentData, 0, len(p.works))
	newSealedKeys := make([][]byte, 0, len(p.works))
	if !p.Send {
		p.inTheOrderOf(st.entries)
	}
	for _, w := range p.works {
		if w.build != nil {
			if err := u.push(ctx, w); err != nil {
				return err
			}
		}
		if w.entry != nil {
			newEntries = append(newEntries, *w.entry)
			newSealedKeys = append(newSealedKeys, w.sealed)
		}
		if w.records {
			o := w.outcome()
			outcomes = append(outcomes, o)
			u.own(o)
		}
	}

	// Any other chain entry whose role isn't declared in adapter.Roles() is
	// naturally absent from newEntries (the loop above never visits it).
	// Log the drops so the audit trail is legible.
	for _, e := range st.entries {
		if role := roleOf(e.DataDescription); !u.keeps(role) {
			logger.Logf("uploader.Apply: dropping legacy chain role %q", role)
		}
	}

	if u.commitGate != nil {
		if err := u.commitGate(); err != nil {
			// Commits stop here (the agent belongs to another owner, say):
			// nothing uploaded for them is to be reused.
			u.pending.reset()
			u.uploaded.reset()
			return fmt.Errorf("uploader.Apply: %w", err)
		}
	}
	u.keyGas = keyGasOf(newSealedKeys, st.keys)
	logger.Logf("uploader.Apply: submitting wholesale update tx (%d entries, %d state changes)",
		len(newEntries), len(outcomes))
	return u.handIn(ctx, &handedIn{
		commit:   Commit{AgentID: u.tokenID, Base: st.entries, Entries: newEntries, SealedKeys: newSealedKeys, Last: mode.last},
		outcomes: outcomes,
		doubts:   p.doubts,
	})
}

func (u *Uploader) prepare(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit, st chainState, mode applyMode) (*plan, error) {
	lost, asked := map[string]bool{}, false
	for {
		p, err := u.decide(ctx, plaintexts, up, st, mode, lost)
		if err != nil {
			return nil, fmt.Errorf("uploader.Apply: %w", err)
		}
		if !p.Send && p.copies == 0 && !(u.untold && u.committer != nil) {
			return p, nil
		}
		if u.committer != nil && !asked {
			if err := u.mayHandIn(ctx, mode.last); err != nil {
				return nil, err
			}
			asked = true
		}
		if err := u.fits(p.Bytes); err != nil {
			return nil, fmt.Errorf("uploader.Apply: %w", err)
		}
		role, err := u.bring(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("uploader.Apply: %w", err)
		}
		if role == "" {
			return p, nil
		}
		if lost[role] {
			return nil, fmt.Errorf("uploader.Apply: the files of %s cannot be brought into the agent's own storage account", role)
		}
		lost[role] = true
	}
}

// nothingToSend records that the chain is in sync. A role that drifted only
// in form (a manifest whose held entries resolve to exactly what is
// committed) is recorded too, so its new plaintext hash counts as in sync and
// the next tick does not resolve it again.
func (u *Uploader) nothingToSend(p *plan) {
	u.heldBack.Store(false)
	for _, w := range p.works {
		for _, c := range w.copies {
			if hash, err := hashOf(c.RootHash); err == nil {
				delete(u.loose, hash)
			}
		}
		if w.records {
			o := w.outcome()
			u.own(o)
			u.record(o)
		}
	}
	if u.Doubts() == p.doubts {
		u.sure = p.doubts
	}
}

// resolveKey decides whether to reuse the chain entry's existing data_key
// (essential for manifest mode child-blob continuity) or mint a fresh one.
// A key minted for a role with no chain entry is kept until the role is on
// chain, so a retry seals the key its earlier uploads were encrypted with.
// Returns (dataKey, sealedKey, err).
func (u *Uploader) resolveKey(
	role string,
	chainEntry *chain.IntelligentData,
	chainSealedKeys map[[32]byte][]byte,
) ([]byte, []byte, error) {
	if chainEntry != nil {
		sealedKey, ok := chainSealedKeys[chainEntry.DataHash]
		if !ok {
			return nil, nil, fmt.Errorf("chain inconsistency (no sealedKey for existing iData)")
		}
		dataKey, err := dataplane.OpenDataKey(sealedKey, u.agentSealPriv, u.agentKEM)
		if err != nil {
			return nil, nil, fmt.Errorf("unseal data_key: %w", err)
		}
		return dataKey, sealedKey, nil
	}
	k, err := u.newKey(role)
	return k.dataKey, k.sealedKey, err
}

// newKey returns the data key kept under name (a role, or a role's move to a
// new key: rekeyOf), minting and sealing it the first time.
func (u *Uploader) newKey(name string) (pendingKey, error) {
	if k, ok := u.pending.key(name); ok {
		return k, nil
	}
	dataKey, err := dataplane.NewDataKey()
	if err != nil {
		return pendingKey{}, fmt.Errorf("new data_key: %w", err)
	}
	var sealedKey []byte
	if u.sealsHybrid() {
		sealedKey, err = hybridkem.Seal(u.agentSealPub, u.agentKEM.Public(), hybridkem.ContextDataKey, dataKey)
	} else { // LEGACY(ecies-data-key)
		sealedKey, err = dataplane.SealDataKey(dataKey, u.agentSealPub)
	}
	if err != nil {
		return pendingKey{}, fmt.Errorf("seal data_key: %w", err)
	}
	k := pendingKey{dataKey: dataKey, sealedKey: sealedKey}
	u.pending.keepKey(name, k)
	return k, nil
}

// isDeclared returns true if role is one of adapter.Roles().
func (u *Uploader) isDeclared(role string) bool {
	for _, r := range u.adapter.Roles() {
		if r.Name == role {
			return true
		}
	}
	return false
}

// findChainEntry returns a pointer to the chainEntries element matching
// role, or nil. Linear scan; chain typically has <10 entries so this is
// cheap relative to chain RPC.
func findChainEntry(entries []chain.IntelligentData, role string) *chain.IntelligentData {
	for i := range entries {
		if roleOf(entries[i].DataDescription) == role {
			return &entries[i]
		}
	}
	return nil
}

// entriesEqual reports whether two iData arrays are pairwise identical in
// role + DataHash (order-insensitive). Used as the no-op short-circuit
// inside Apply to skip identical chain.Update txs.
func entriesEqual(a, b []chain.IntelligentData) bool {
	if len(a) != len(b) {
		return false
	}
	indexed := make(map[string][32]byte, len(a))
	for _, e := range a {
		indexed[roleOf(e.DataDescription)] = e.DataHash
	}
	for _, e := range b {
		bh, ok := indexed[roleOf(e.DataDescription)]
		if !ok || !bytes.Equal(bh[:], e.DataHash[:]) {
			return false
		}
	}
	return true
}
