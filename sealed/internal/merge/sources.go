package merge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework/harness/legacy"
	"seal-verify/internal/hybridkem"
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
	At       dataplane.Location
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
	from   *dataplane.V2
	// hybrid: a tracked role's key came in the hybrid form, so the source
	// may have moved to new data keys (LEGACY(ecies-data-key)).
	hybrid bool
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

// descriptionOf reads the role and storage location of an iData
// dataDescription.
func descriptionOf(desc, fallbackIndexer string) (role string, at dataplane.Location) {
	var d struct {
		Role       string            `json:"role"`
		StoragePtr dataplane.Pointer `json:"storage_ptr"`
	}
	if err := json.Unmarshal([]byte(desc), &d); err != nil || d.Role == "" {
		return desc, dataplane.Location{Indexer: fallbackIndexer}
	}
	return d.Role, d.StoragePtr.Location(fallbackIndexer)
}

func storageOf(at dataplane.Location) string {
	if at.V2 {
		return dataplane.StorageV2
	}
	return ""
}

func (s *Service) olderBlob(storage string, tv *theirsVersion, near ...*roleRef) dataplane.Location {
	if storage == dataplane.StorageV2 {
		return dataplane.Location{V2: true, From: tv.from}
	}
	for _, r := range near {
		if r != nil && !r.At.V2 {
			return r.At
		}
	}
	return dataplane.Location{Indexer: s.deps.FallbackIndexer}
}

// fetchTheirs reads the source's current iData: the entries and keys the
// attestor re-sealed to this clone, checked against the source's iData on
// chain at a block (which the record names). A source that commits between
// the two reads is read once more.
func (s *Service) fetchTheirs(ctx context.Context, source *big.Int) (*theirsVersion, error) {
	d := s.deps
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		ans, err := d.Attestor.MergeKeys(ctx, 0)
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
		tv := &theirsVersion{refs: map[string]*roleRef{}, block: block, from: ans.Storage}
		for i, e := range live {
			role, at := descriptionOf(e.DataDescription, d.FallbackIndexer)
			tv.items = append(tv.items, MergedItem{Role: role, DataHash: hashHex(e.DataHash), Storage: storageOf(at)})
			if !isTracked(role) {
				continue
			}
			tv.hashes = append(tv.hashes, e.DataHash)
			if at.V2 {
				at.From = ans.Storage
			}
			key, err := dataplane.OpenDataKey(sealedKeys[i], d.SealPriv, d.AgentKEM)
			if err != nil {
				return nil, fmt.Errorf("open the source's %s key: %w", role, err)
			}
			tv.hybrid = tv.hybrid || hybridkem.IsHybrid(sealedKeys[i])
			tv.refs[role] = &roleRef{Role: role, DataHash: e.DataHash, Key: key, At: at}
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
func (s *Service) readRecord(ctx context.Context) (rec *Record, at [32]byte, note string, err error) {
	d := s.deps
	entries, err := d.Chain.IntelligentDatasOf(ctx, d.CloneID)
	if err != nil {
		return nil, at, "", fmt.Errorf("read the clone's iData: %w", err)
	}
	var entry *chain.IntelligentData
	var loc dataplane.Location
	for i := range entries {
		if role, l := descriptionOf(entries[i].DataDescription, d.FallbackIndexer); role == uploader.UpstreamRole {
			entry, loc = &entries[i], l
		}
	}
	if entry == nil {
		return nil, at, "", nil
	}
	at = entry.DataHash
	keys, err := d.Chain.SealedKeysOf(ctx, d.CloneID)
	if err != nil {
		return nil, at, "", fmt.Errorf("read the clone's sealed keys: %w", err)
	}
	// A record that cannot be opened (its blob gone from storage, say) is
	// no reason never to merge again: the merge starts from the clone's
	// data at its mint, and its commit writes a new record.
	unreadable := func(err error) (*Record, [32]byte, string, error) {
		logger.Logf("merge: the clone's upstream record is unreadable: %v", err)
		return nil, at, fmt.Sprintf("The clone's upstream record is unreadable (%v), so the merge starts from the clone's data at its mint.", err), nil
	}
	sealed, ok := keys[entry.DataHash]
	if !ok {
		return unreadable(errors.New("it has no sealed key"))
	}
	key, err := dataplane.OpenDataKey(sealed, d.SealPriv, d.AgentKEM)
	if err != nil {
		return unreadable(fmt.Errorf("open its key: %w", err))
	}
	pt, err := s.download(ctx, &roleRef{Role: uploader.UpstreamRole, DataHash: entry.DataHash, Key: key, At: loc})
	if err != nil {
		return unreadable(err)
	}
	r, err := DecodeRecord(pt)
	if err != nil {
		return unreadable(err)
	}
	return &r, at, "", nil
}

// baseOf is the base version: the record's merged list (each role opened
// with the key of the same role in theirs: a role keeps its data key across
// versions, but for the one move useOldKeys is for) and the units it left for the owner, or — no record — the
// clone's own iData at its mint block,
// whose keys are sealed to the clone. Historical reads that fail leave no
// base, which note says.
func (s *Service) baseOf(ctx context.Context, rec *Record, tv *theirsVersion, mint func() (*mintIData, error)) baseVersion {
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
			t := tv.refs[m.Role]
			ref := &roleRef{Role: m.Role, DataHash: h, At: s.olderBlob(m.Storage, tv, t)}
			if t != nil {
				ref.Key = t.Key
			}
			b.refs[m.Role] = ref
		}
		s.useOldKeys(ctx, rec, tv, b.refs)
		return b
	}
	m, err := mint()
	if err != nil {
		return baseVersion{note: fmt.Sprintf("The clone's data at its mint could not be read (%v), so there is no base: every unit where the clone and the upstream differ is for the agent.", err)}
	}
	return s.mintBase(m, tv)
}

// mintIData is the clone's iData at its mint block, with the sealed keys.
type mintIData struct {
	block uint64
	datas []chain.IntelligentData
	keys  [][]byte
}

// has reports whether the clone had the entry role with dataHash at its mint.
func (m *mintIData) has(role string, dataHash [32]byte) bool {
	for _, e := range m.datas {
		if r, _ := descriptionOf(e.DataDescription, ""); r == role && e.DataHash == dataHash {
			return true
		}
	}
	return false
}

// readMint reads the clone's iData at its mint block.
func (s *Service) readMint(ctx context.Context) (*mintIData, error) {
	d := s.deps
	head, err := d.Chain.BlockNumber(ctx)
	if err != nil {
		return nil, fmt.Errorf("block number: %w", err)
	}
	mint, err := FindMintBlock(ctx, head, func(ctx context.Context, block uint64) (bool, error) {
		return d.Chain.TokenExistsAt(ctx, d.CloneID, block)
	})
	if err != nil {
		return nil, fmt.Errorf("find the mint block: %w", err)
	}
	at := new(big.Int).SetUint64(mint)
	datas, err := d.Chain.IntelligentDatasOfAt(ctx, d.CloneID, at)
	if err != nil {
		return nil, fmt.Errorf("intelligentDatasOf at block %d: %w", mint, err)
	}
	keys, err := d.Chain.SealedKeysListAt(ctx, d.CloneID, at)
	if err != nil {
		return nil, fmt.Errorf("sealedKeysOf at block %d: %w", mint, err)
	}
	if len(keys) != len(datas) {
		return nil, fmt.Errorf("at block %d: %d iData entries, %d sealed keys", mint, len(datas), len(keys))
	}
	return &mintIData{block: mint, datas: datas, keys: keys}, nil
}

// mintBase is the base from the clone's iData at its mint. A clone minted
// on a retired framework (its roles at mint are openclaw's, hermes's or
// prime-agent's: legacy.FrameworkOf), converted to 0g-harness since, has no
// base there: its 0g-harness files did not exist at its mint, and an empty
// base would make the upstream's every file a take and every deletion of
// the clone's own a restore.
func (s *Service) mintBase(m *mintIData, tv *theirsVersion) baseVersion {
	d := s.deps
	names := make([]string, 0, len(m.datas))
	for _, e := range m.datas {
		role, _ := descriptionOf(e.DataDescription, "")
		names = append(names, role)
	}
	if fw, err := legacy.FrameworkOf(names); err != nil || fw != "" {
		on := fw
		if err != nil {
			on = "a retired framework"
		}
		return baseVersion{note: fmt.Sprintf("The clone was minted on %s and converted to 0g-harness since, so its data at its mint is no base for its files: every unit where the clone and the upstream differ is for the agent.", on)}
	}
	b := baseVersion{known: true, fromMint: true, refs: map[string]*roleRef{}}
	keys := m.keys
	for i, e := range m.datas {
		role, at := descriptionOf(e.DataDescription, d.FallbackIndexer)
		if !isTracked(role) {
			continue
		}
		if at.V2 {
			at.From = tv.from
		}
		ref := &roleRef{Role: role, DataHash: e.DataHash, At: at}
		if key, err := dataplane.OpenDataKey(keys[i], d.SealPriv, d.AgentKEM); err == nil {
			ref.Key = key
		}
		b.refs[role] = ref
	}
	return b
}

// download fetches and decrypts one role blob.
func (s *Service) download(ctx context.Context, ref *roleRef) ([]byte, error) {
	if ref.Key == nil {
		return nil, fmt.Errorf("no key for %s", ref.Role)
	}
	ct, err := s.deps.Blobs(ctx, ref.DataHash, ref.At)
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
	pt, err := s.download(ctx, &roleRef{Role: o.ref.Role + path, DataHash: root, Key: o.ref.Key, At: o.ref.At})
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
