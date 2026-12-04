package merge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
	"seal-verify/internal/uploader"
)

// roleRef is one role of one version: its blob, and the data key that opens
// it (nil: none).
type roleRef struct {
	Role     string
	DataHash [32]byte
	Key      []byte
	Indexer  string
}

// opened is a role's blob decrypted: the leaf's plaintext, or the manifest
// (with every entry's storage pointer), and its units, path → content hash.
type opened struct {
	ref   *roleRef
	leaf  []byte
	m     *manifest.Manifest
	units map[string]string
}

// theirsVersion is the source's current iData.
type theirsVersion struct {
	items  []MergedItem        // every entry, in order: the record's merged
	hashes [][32]byte          // the tracked roles' dataHashes, in order (Digest)
	refs   map[string]*roleRef // tracked roles
	block  uint64
}

// baseVersion is the version the three-way compares against.
type baseVersion struct {
	known    bool
	fromMint bool
	refs     map[string]*roleRef // tracked roles; a role missing was absent
	note     string
	// again are the units the last merge left for the owner, by role: each
	// is planned against its own base.
	again map[string][]DeferredUnit
}

// sameRefs reports whether two versions hold the same tracked roles with the
// same dataHashes.
func sameRefs(a, b map[string]*roleRef) bool {
	if len(a) != len(b) {
		return false
	}
	for role, r := range a {
		o, ok := b[role]
		if !ok || o.DataHash != r.DataHash {
			return false
		}
	}
	return true
}

func isTracked(role string) bool {
	for _, r := range TrackedRoles {
		if r == role {
			return true
		}
	}
	return false
}

// descriptionOf reads the role and indexer of an iData dataDescription.
func descriptionOf(desc, fallbackIndexer string) (role, indexer string) {
	var d struct {
		Role       string `json:"role"`
		StoragePtr struct {
			Indexer string `json:"indexer"`
		} `json:"storage_ptr"`
	}
	if err := json.Unmarshal([]byte(desc), &d); err != nil || d.Role == "" {
		return desc, fallbackIndexer
	}
	if d.StoragePtr.Indexer == "" {
		return d.Role, fallbackIndexer
	}
	return d.Role, d.StoragePtr.Indexer
}

// fetchTheirs reads the source's current iData: the entries and keys the
// attestor re-sealed to this clone, checked against the source's iData on
// chain at a block (which the record names). A source that commits between
// the two reads is read once more.
func (s *Service) fetchTheirs(ctx context.Context, source *big.Int) (*theirsVersion, error) {
	d := s.deps
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		ans, err := d.Attestor.MergeKeys(ctx)
		if err != nil {
			return nil, err
		}
		if ans.Source == nil || ans.Source.Cmp(source) != 0 {
			return nil, fmt.Errorf("the attestor answered for source %v, CloneGate names %s", ans.Source, source)
		}
		head, err := d.Chain.BlockNumber(ctx)
		if err != nil {
			return nil, fmt.Errorf("block number: %w", err)
		}
		block := head
		live, err := d.Chain.IntelligentDatasOfAt(ctx, source, new(big.Int).SetUint64(head))
		if err != nil {
			// A node behind the one that answered the block number: the
			// latest state, still read after it, at a block not known
			// (the record says 0).
			if live, err = d.Chain.IntelligentDatasOf(ctx, source); err != nil {
				return nil, fmt.Errorf("read source agent %s's iData: %w", source, err)
			}
			block = 0
		}
		sealedKeys, missing, ok := keysFor(ans.Entries, live)
		if !ok {
			lastErr = fmt.Errorf("source agent %s's iData changed while it was read; run merge again", source)
			if missing != "" {
				lastErr = fmt.Errorf("the attestor gave no key for source agent %s's %s (added since it answered, or not in the attestor's list of merged roles); run merge again", source, missing)
			}
			continue
		}
		tv := &theirsVersion{refs: map[string]*roleRef{}, block: block}
		for i, e := range live {
			role, indexer := descriptionOf(e.DataDescription, d.FallbackIndexer)
			tv.items = append(tv.items, MergedItem{Role: role, DataHash: hashHex(e.DataHash)})
			if !isTracked(role) {
				continue
			}
			tv.hashes = append(tv.hashes, e.DataHash)
			key, err := dataplane.UnsealDataKey(sealedKeys[i], d.SealPriv)
			if err != nil {
				return nil, fmt.Errorf("open the source's %s key: %w", role, err)
			}
			tv.refs[role] = &roleRef{Role: role, DataHash: e.DataHash, Key: key, Indexer: indexer}
		}
		return tv, nil
	}
	return nil, lastErr
}

// keysFor pairs the attestor's entries with the source's iData on chain:
// the sealed key of each entry it names, by that entry's index in live. The
// attestor hands out the tracked roles' keys only (one from before that
// hands out every role's). Every entry it names must be on chain with the
// same role and dataHash, and every tracked role on chain must come with
// its key; ok is false otherwise (the source committed between the reads).
// missing names a tracked role on chain the answer has no key for: the
// source added it between the reads, or the attestor's list of merged roles
// (attestor routes/merge.rs MERGED_ROLES) lacks a role TrackedRoles has.
func keysFor(ans []KeyEntry, live []chain.IntelligentData) (keys map[int][]byte, missing string, ok bool) {
	type entry struct {
		role string
		hash [32]byte
	}
	onChain := make(map[entry]int, len(live))
	for i, e := range live {
		role, _ := descriptionOf(e.DataDescription, "")
		onChain[entry{role, e.DataHash}] = i
	}
	keys = make(map[int][]byte, len(ans))
	for _, a := range ans {
		role, _ := descriptionOf(a.Description, "")
		i, found := onChain[entry{role, a.DataHash}]
		if !found {
			return nil, "", false
		}
		keys[i] = a.SealedKey
	}
	for i, e := range live {
		role, _ := descriptionOf(e.DataDescription, "")
		if _, has := keys[i]; isTracked(role) && !has {
			return nil, role, false
		}
	}
	return keys, "", true
}

// readRecord reads the clone's upstream record from chain: nil when there
// is none. One that decrypts but does not parse is reported in note and
// treated as none.
func (s *Service) readRecord(ctx context.Context) (rec *Record, note string, err error) {
	d := s.deps
	entries, err := d.Chain.IntelligentDatasOf(ctx, d.CloneID)
	if err != nil {
		return nil, "", fmt.Errorf("read the clone's iData: %w", err)
	}
	var entry *chain.IntelligentData
	var indexer string
	for i := range entries {
		if role, idx := descriptionOf(entries[i].DataDescription, d.FallbackIndexer); role == uploader.UpstreamRole {
			entry, indexer = &entries[i], idx
		}
	}
	if entry == nil {
		return nil, "", nil
	}
	keys, err := d.Chain.SealedKeysOf(ctx, d.CloneID)
	if err != nil {
		return nil, "", fmt.Errorf("read the clone's sealed keys: %w", err)
	}
	// A record that cannot be opened (its blob gone from storage, say) is
	// no reason never to merge again: the merge starts from the clone's
	// data at its mint, and its commit writes a new record.
	unreadable := func(err error) (*Record, string, error) {
		logger.Logf("merge: the clone's upstream record is unreadable: %v", err)
		return nil, fmt.Sprintf("The clone's upstream record is unreadable (%v), so the merge starts from the clone's data at its mint.", err), nil
	}
	sealed, ok := keys[entry.DataHash]
	if !ok {
		return unreadable(errors.New("it has no sealed key"))
	}
	key, err := dataplane.UnsealDataKey(sealed, d.SealPriv)
	if err != nil {
		return unreadable(fmt.Errorf("open its key: %w", err))
	}
	pt, err := s.download(ctx, &roleRef{Role: uploader.UpstreamRole, DataHash: entry.DataHash, Key: key, Indexer: indexer})
	if err != nil {
		return unreadable(err)
	}
	r, err := DecodeRecord(pt)
	if err != nil {
		return unreadable(err)
	}
	return &r, "", nil
}

// baseOf is the base version: the record's merged list (each role opened
// with the key of the same role in theirs: a role keeps its data key across
// versions) and the units it left for the owner, or — no record — the
// clone's own iData at its mint block,
// whose keys are sealed to the clone. Historical reads that fail leave no
// base, which note says.
func (s *Service) baseOf(ctx context.Context, rec *Record, tv *theirsVersion) baseVersion {
	d := s.deps
	if rec != nil {
		b := baseVersion{known: true, refs: map[string]*roleRef{}, again: map[string][]DeferredUnit{}}
		for _, du := range rec.Deferred {
			b.again[du.Role] = append(b.again[du.Role], du)
		}
		for _, m := range rec.Merged {
			if !isTracked(m.Role) {
				continue
			}
			h, _ := parseHash(m.DataHash) // validated by DecodeRecord
			ref := &roleRef{Role: m.Role, DataHash: h, Indexer: d.FallbackIndexer}
			if t := tv.refs[m.Role]; t != nil {
				ref.Key, ref.Indexer = t.Key, t.Indexer
			}
			b.refs[m.Role] = ref
		}
		return b
	}
	b, err := s.mintBase(ctx)
	if err != nil {
		return baseVersion{note: fmt.Sprintf("The clone's data at its mint could not be read (%v), so there is no base: every unit where the clone and the upstream differ is for the agent.", err)}
	}
	return b
}

func (s *Service) mintBase(ctx context.Context) (baseVersion, error) {
	d := s.deps
	head, err := d.Chain.BlockNumber(ctx)
	if err != nil {
		return baseVersion{}, fmt.Errorf("block number: %w", err)
	}
	mint, err := FindMintBlock(ctx, head, func(ctx context.Context, block uint64) (bool, error) {
		return d.Chain.TokenExistsAt(ctx, d.CloneID, block)
	})
	if err != nil {
		return baseVersion{}, fmt.Errorf("find the mint block: %w", err)
	}
	at := new(big.Int).SetUint64(mint)
	datas, err := d.Chain.IntelligentDatasOfAt(ctx, d.CloneID, at)
	if err != nil {
		return baseVersion{}, fmt.Errorf("intelligentDatasOf at block %d: %w", mint, err)
	}
	keys, err := d.Chain.SealedKeysListAt(ctx, d.CloneID, at)
	if err != nil {
		return baseVersion{}, fmt.Errorf("sealedKeysOf at block %d: %w", mint, err)
	}
	if len(keys) != len(datas) {
		return baseVersion{}, fmt.Errorf("at block %d: %d iData entries, %d sealed keys", mint, len(datas), len(keys))
	}
	b := baseVersion{known: true, fromMint: true, refs: map[string]*roleRef{}}
	for i, e := range datas {
		role, indexer := descriptionOf(e.DataDescription, d.FallbackIndexer)
		if !isTracked(role) {
			continue
		}
		ref := &roleRef{Role: role, DataHash: e.DataHash, Indexer: indexer}
		if key, err := dataplane.UnsealDataKey(keys[i], d.SealPriv); err == nil {
			ref.Key = key
		}
		b.refs[role] = ref
	}
	return b, nil
}

// download fetches and decrypts one role blob.
func (s *Service) download(ctx context.Context, ref *roleRef) ([]byte, error) {
	if ref.Key == nil {
		return nil, fmt.Errorf("no key for %s", ref.Role)
	}
	ct, err := s.deps.Blobs(ctx, ref.DataHash, ref.Indexer)
	if err != nil {
		return nil, fmt.Errorf("download %s %s: %w", ref.Role, hashHex(ref.DataHash), err)
	}
	pt, err := dataplane.Decrypt(ct, ref.Key)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s %s: %w", ref.Role, hashHex(ref.DataHash), err)
	}
	return pt, nil
}

// open downloads a role's blob and lists its units.
func (s *Service) open(ctx context.Context, ref *roleRef) (*opened, error) {
	pt, err := s.download(ctx, ref)
	if err != nil {
		return nil, err
	}
	o := &opened{ref: ref, units: map[string]string{}}
	if ref.Role == leafRole {
		o.leaf = pt
		if len(pt) > 0 {
			o.units[""] = manifest.HashHex(pt)
		}
		return o, nil
	}
	m, err := manifest.Unmarshal(pt)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", ref.Role, hashHex(ref.DataHash), err)
	}
	o.m = m
	for _, e := range m.Entries {
		if !e.IsHeld() {
			o.units[e.Path] = e.ContentHash
		}
	}
	return o, nil
}

// unitContent fetches one unit of an opened role: the leaf's plaintext, or
// the entry's blob, checked against the content hash its manifest names.
func (s *Service) unitContent(ctx context.Context, o *opened, path string) ([]byte, error) {
	if path == "" {
		return o.leaf, nil
	}
	e := o.m.EntryByPath(path)
	if e == nil {
		return nil, fmt.Errorf("%s has no entry %q", o.ref.Role, path)
	}
	root, err := parseHash(e.StoragePtr.RootHash)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", o.ref.Role, path, err)
	}
	pt, err := s.download(ctx, &roleRef{Role: o.ref.Role + path, DataHash: root, Key: o.ref.Key, Indexer: o.ref.Indexer})
	if err != nil {
		return nil, err
	}
	if manifest.HashHex(pt) != e.ContentHash {
		return nil, fmt.Errorf("%s %s does not match the content hash its manifest names", o.ref.Role, path)
	}
	return pt, nil
}

// errTooLargeRole marks a leaf role whose file is over its size limit.
var errTooLargeRole = errors.New("over its size limit")

// oursUnits lists the clone's units of role as the watcher would commit
// them; held are the manifest entries over their size limit.
func (s *Service) oursUnits(ctx context.Context, role string) (units map[string]string, held map[string]bool, err error) {
	pt, err := s.deps.Committed.EvolutionFor(ctx, role)
	if err != nil {
		if isTooLarge(err) {
			return nil, nil, errTooLargeRole
		}
		return nil, nil, err
	}
	units, held = map[string]string{}, map[string]bool{}
	if role == leafRole {
		if len(pt) > 0 {
			units[""] = manifest.HashHex(pt)
		}
		return units, held, nil
	}
	m, err := manifest.Unmarshal(pt)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range m.Entries {
		if e.IsHeld() {
			held[e.Path] = true
			continue
		}
		units[e.Path] = e.ContentHash
	}
	return units, held, nil
}

// oursContent reads one of the clone's units as the watcher commits it.
func (s *Service) oursContent(ctx context.Context, role, path string) ([]byte, error) {
	if path == "" {
		return s.deps.Committed.EvolutionFor(ctx, role)
	}
	return s.deps.Committed.LoadEntry(ctx, role, path)
}
