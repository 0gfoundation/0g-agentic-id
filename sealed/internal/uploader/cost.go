package uploader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/chain"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/manifest"
)

// CommitPlan is what ApplyWith would send for a set of plaintexts: how many
// blobs it uploads (one storage submit each) and how many entries the update
// carries. Send is false when nothing differs from chain (no transaction).
type CommitPlan struct {
	Uploads int
	Entries int
	Send    bool
	Bytes   int64
	// Hybrid and NewHybrid count the entries whose data key goes hybrid: as
	// it is on chain already, and written there for the first time.
	Hybrid, NewHybrid int
}

// Gas a hybrid sealed key (about 1.2 KB) adds to an update, rounded up from
// the contract's storage code run on anvil (2026-12-22, 6 entries): 0.75M an
// entry when first written, 0.19M in every update after it, since an update
// clears and writes every sealed key again.
const (
	newHybridKeyGas  = 800_000
	heldHybridKeyGas = 200_000
)

func (p CommitPlan) keyGas() int64 {
	return heldHybridKeyGas*int64(p.Hybrid) + newHybridKeyGas*int64(p.NewHybrid)
}

// keyGasOf is keyGas of an update that writes sealedKeys over onChain's.
func keyGasOf(sealedKeys [][]byte, onChain map[[32]byte][]byte) int64 {
	held := map[string]bool{}
	for _, k := range onChain {
		held[string(k)] = true
	}
	var p CommitPlan
	for _, k := range sealedKeys {
		switch {
		case !hybridkem.IsHybrid(k):
		case held[string(k)]:
			p.Hybrid++
		default:
			p.NewHybrid++
		}
	}
	return p.keyGas()
}

// UpdateGasFor is the gas an AgenticID update carrying entries takes,
// rounded up from the largest measured on Galileo: merge commits on dev
// (2026-12-01) used 0.54M (4 entries), 0.80M and 1.46M (6 entries) gas, and
// the node asked a 1.29M gas limit of another 6-entry update. An update
// writes each new entry's description to storage, so it grows per entry.
func UpdateGasFor(entries int) int64 {
	return 300_000 + 200_000*int64(entries)
}

// PlanCommit is ApplyWith without uploading or sending: the decisions it
// would make for plaintexts and up, read against the chain and against what
// earlier attempts in this boot uploaded (pending.go, uploaded.go), so a
// retry is counted at what it would really upload. It changes nothing but
// may mint the data key of a role new on chain, which ApplyWith would mint
// the same way (resolveKey).
func (u *Uploader) PlanCommit(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit) (CommitPlan, error) {
	chainEntries, err := u.chain.IntelligentDatasOf(ctx, u.tokenID)
	if err != nil {
		return CommitPlan{}, fmt.Errorf("uploader.PlanCommit: read chain entries: %w", err)
	}
	chainSealedKeys, err := u.chain.SealedKeysOf(ctx, u.tokenID)
	if err != nil {
		return CommitPlan{}, fmt.Errorf("uploader.PlanCommit: read sealedKeysOf: %w", err)
	}
	return u.plan(ctx, plaintexts, up, chainEntries, chainSealedKeys, false)
}

func (u *Uploader) plan(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit, chainEntries []chain.IntelligentData, chainSealedKeys map[[32]byte][]byte, rekey bool) (CommitPlan, error) {
	var p CommitPlan
	countKey := func(onChain *chain.IntelligentData, moves bool) {
		switch {
		case moves, onChain == nil && u.sealsHybrid():
			p.NewHybrid++
		case onChain != nil && hybridkem.IsHybrid(chainSealedKeys[onChain.DataHash]):
			p.Hybrid++
		}
	}
	for _, r := range u.adapter.Roles() {
		chainEntry := findChainEntry(chainEntries, r.Name)
		plaintext, ok := plaintexts[r.Name]
		if !ok {
			if chainEntry != nil {
				p.Entries++
				countKey(chainEntry, false)
			}
			continue
		}
		contentSum := sha256.Sum256(plaintext)
		contentHashHex := hex.EncodeToString(contentSum[:])
		defaultSum := sha256.Sum256(u.adapter.Defaults(r.Name))
		isDefault := contentSum == defaultSum
		away := u.onV1(chainEntry)
		moves := rekey && movable(chainEntry, chainSealedKeys)
		switch {
		case isDefault:
			if chainEntry != nil {
				p.Send = true
			}
		case u.known(r.Name, chainEntry) && u.agent.ChainEntry(r.Name).ContentHash == contentHashHex && !away && !moves:
			p.Entries++
			countKey(chainEntry, false)
		default:
			p.Entries++
			countKey(chainEntry, moves)
			var dataKey, openKey []byte
			var err error
			basis := basisOf(chainEntry)
			if moves {
				var k pendingKey
				k, openKey, basis, err = u.rekeyOf(chainEntry, chainSealedKeys)
				dataKey = k.dataKey
			} else {
				dataKey, _, err = u.resolveKey(r.Name, chainEntry, chainSealedKeys)
				openKey = dataKey
			}
			if err != nil {
				return CommitPlan{}, err
			}
			kid := keyID(dataKey)
			leaf := u.shapeOf(r.Name) != framework.DirectoryManifest
			if _, reused := u.pending.leaf(r.Name, basis, contentHashHex); reused {
				p.Send = true
				continue
			}
			if leaf {
				p.Send = true
				if _, reused := u.uploaded.whole(r.Name, kid, contentHashHex); !reused {
					p.Uploads++
					p.Bytes += int64(len(plaintext)) + blobExtra
				}
				continue
			}
			n, bytes, same, err := u.planManifest(ctx, r.Name, plaintext, openKey, kid, chainEntry, basis, away || moves)
			if err != nil {
				return CommitPlan{}, err
			}
			p.Uploads += n
			p.Bytes += bytes
			if !same {
				p.Send = true
			}
		}
	}
	onChain := findChainEntry(chainEntries, UpstreamRole)
	switch {
	case up != nil:
		p.Entries++
		countKey(onChain, false)
		p.Send = true
		sum := sha256.Sum256(up.Plaintext)
		if _, reused := u.pending.leaf(UpstreamRole, basisOf(onChain), hex.EncodeToString(sum[:])); !reused {
			p.Uploads++
			p.Bytes += int64(len(up.Plaintext)) + blobExtra
		}
	case onChain != nil:
		p.Entries++
		moves := rekey && movable(onChain, chainSealedKeys)
		countKey(onChain, moves)
		if moves || u.onV1(onChain) {
			p.Send = true
			p.Uploads++
			p.Bytes += int64(pointerOf(onChain.DataDescription).Size)
		}
	}
	return p, nil
}

// planManifest is pushManifest without uploading: how many blobs it would
// upload (changed entries and the manifest), and same=true when it would
// keep the committed manifest blob as it is.
func (u *Uploader) planManifest(
	ctx context.Context,
	role string,
	plaintext []byte,
	openKey []byte,
	kid [32]byte,
	oldEntry *chain.IntelligentData,
	basis string,
	anew bool,
) (uploads int, bytesUp int64, same bool, err error) {
	newManifest, err := manifest.Unmarshal(plaintext)
	if err != nil {
		return 0, 0, false, fmt.Errorf("parse new manifest for %s: %w", role, err)
	}
	var oldManifest *manifest.Manifest
	if oldEntry != nil {
		if oldManifest, err = u.fetchOldManifest(ctx, oldEntry, openKey); err != nil {
			return 0, 0, false, fmt.Errorf("fetch prior manifest for %s: %w", role, err)
		}
	}
	held := resolveHeld(role, newManifest, oldManifest)
	committed := map[string]manifest.StoragePtr{}
	if oldManifest != nil && !anew {
		for _, e := range oldManifest.Entries {
			if !e.IsHeld() {
				committed[e.ContentHash] = e.StoragePtr
			}
		}
	}
	fresh := 0
	for i := range newManifest.Entries {
		e := &newManifest.Entries[i]
		if anew && held[e.Path] {
			if ptr, ok := u.pending.blob(role, e.Path, basis, e.ContentHash); ok {
				e.StoragePtr = ptr
			} else {
				fresh++
				bytesUp += int64(e.StoragePtr.Size)
			}
			continue
		}
		if oldManifest != nil && !anew {
			if oldE := oldManifest.EntryByPath(e.Path); oldE != nil && oldE.ContentHash == e.ContentHash {
				e.StoragePtr = oldE.StoragePtr
				continue
			}
		}
		if ptr, ok := u.pending.blob(role, e.Path, basis, e.ContentHash); ok {
			e.StoragePtr = ptr
			continue
		}
		if ptr, ok := committed[e.ContentHash]; ok {
			e.StoragePtr = ptr
			continue
		}
		if ptr, ok := u.uploaded.entry(role, kid, e.ContentHash); ok {
			e.StoragePtr = ptr
			continue
		}
		fresh++
		e.StoragePtr = manifest.StoragePtr{RootHash: "0x" + strings.Repeat("0", 64), Size: e.Size + blobExtra}
		bytesUp += int64(e.StoragePtr.Size)
	}
	filled, err := newManifest.Marshal()
	if err != nil {
		return 0, 0, false, fmt.Errorf("marshal filled manifest for %s: %w", role, err)
	}
	bytesUp += int64(len(filled)) + blobExtra
	if fresh > 0 {
		return fresh + 1, bytesUp, false, nil
	}
	if oldManifest != nil && !anew {
		if prior, err := oldManifest.Marshal(); err == nil && bytes.Equal(prior, filled) {
			return 0, 0, true, nil
		}
	}
	if _, ok := u.uploaded.whole(role, kid, sha256Hex(filled)); ok {
		return 0, 0, false, nil
	}
	return 1, bytesUp, false, nil
}

// CommitFunds is the seal wallet against a planned commit: its balance, and
// what the plan's storage submits (none under 0G Storage v2) and update take
// at the gas price now.
func (u *Uploader) CommitFunds(ctx context.Context, p CommitPlan) (WalletFunds, error) {
	r, ok := u.chain.(FundsReader)
	if !ok {
		return WalletFunds{}, errors.New("the chain client cannot read balances")
	}
	priv, err := crypto.ToECDSA(u.agentSealPriv)
	if err != nil {
		return WalletFunds{}, err
	}
	addr := crypto.PubkeyToAddress(priv.PublicKey)
	balance, price, err := r.BalanceAndGasPrice(ctx, addr)
	if err != nil {
		return WalletFunds{}, err
	}
	var gas int64
	if u.uploadsPayGas() {
		gas = int64(p.Uploads) * StorageSubmitGas
	}
	if p.Send && u.paysUpdate() {
		gas += UpdateGasFor(p.Entries) + p.keyGas()
	}
	return WalletFunds{Address: addr, Balance: balance, Need: new(big.Int).Mul(price, big.NewInt(gas))}, nil
}
