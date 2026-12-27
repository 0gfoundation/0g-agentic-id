// Package uploader syncs the agent's on-chain iData state to its on-disk
// state via a single wholesale-replacement primitive: Apply.
//
// Per-tick flow (watcher → Apply):
//
//  1. Caller (watcher) has already invoked adapter.EvolutionFor for every
//     declared role and passes the (role → plaintext) map to Apply.
//  2. Apply reads current chain entries + sealedKeys.
//  3. For each declared role:
//     - plaintext == sha256(Defaults): omit from newDatas. §16.10
//     "plaintext = defaults ↔ no chain entry".
//     - plaintext == chainSnapshot.ContentHash: reuse chain entry
//     verbatim (no re-encrypt, no upload).
//     - otherwise: encrypt + upload to 0g-storage, build fresh entry;
//     reuse data_key when chain has prior entry (so manifest child
//     blobs stay decipherable), mint fresh otherwise.
//  4. Anything on chain whose role is outside adapter.Roles() (e.g. mint-
//     only `persona` after bootstrap translation) is dropped — never
//     visited in the per-role loop, never written into newDatas — except
//     the clone's `upstream` record (upstream.go), which sealed owns: it is
//     carried as it is on chain, or replaced by the one an upstream merge
//     commits (ApplyWith).
//  5. If newDatas equals current chainEntries → skip the tx.
//  6. Otherwise chain.Update once with the full new arrays.
//  7. agent.RecordChainUpload for every role whose state changed.
//
// Failures: any error (encrypt, 0g-storage upload, chain.Update) returns
// without mutating the agent's state. The next watcher tick re-detects
// divergence (chainSnapshot stays stale, current still differs) and Apply
// re-runs, reusing what the failed attempt already uploaded (pending.go).
// Content that comes back to what an earlier commit of this boot held is
// committed by reference to the blobs uploaded then (uploaded.go).
package uploader

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/manifest"
	"seal-verify/internal/state"
)

// onChainDescription mirrors the JSON layout the attestor writes into
// IntelligentData.dataDescription at mint time (see attestor crate
// worker/src/jobs.rs build of `on_chain_description`). Sealed reads only
// role + storage_ptr; extra fields are kept verbatim so we don't lose
// metadata attestor may surface later. size is the ciphertext length in
// bytes; encryption is fixed to AES-GCM-256 to match attestor.
type onChainDescription struct {
	Role       string     `json:"role"`
	StoragePtr storagePtr `json:"storage_ptr"`
	Encryption string     `json:"encryption"`
	// Commitments is set for adapters that declare plaintext commitments
	// (commitments.go).
	Commitments *commitments `json:"commitments,omitempty"`
	// Upstream is set on the upstream record's entry only (upstream.go).
	Upstream *upstreamRef `json:"upstream,omitempty"`
}

type storagePtr = dataplane.Pointer

// roleOf returns the role tag inside a JSON-wrapped dataDescription.
// Falls back to the raw string if the description doesn't parse as JSON
// (e.g. legacy bare-role entries written by an older uploader build).
func roleOf(desc string) string {
	var d struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal([]byte(desc), &d); err == nil && d.Role != "" {
		return d.Role
	}
	return desc
}

// rootOf returns the 0g-storage root referenced by an iData entry's
// dataDescription. Used by manifest mode to download the prior manifest
// blob for incremental diffing.
func rootOf(desc string) ([32]byte, error) {
	var d onChainDescription
	if err := json.Unmarshal([]byte(desc), &d); err != nil {
		return [32]byte{}, fmt.Errorf("parse dataDescription: %w", err)
	}
	hexStr := d.StoragePtr.RootHash
	if len(hexStr) >= 2 && hexStr[:2] == "0x" {
		hexStr = hexStr[2:]
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 32 {
		return [32]byte{}, fmt.Errorf("invalid storage_ptr.root_hash %q", d.StoragePtr.RootHash)
	}
	var out [32]byte
	copy(out[:], b)
	return out, nil
}

// Uploader bundles the deps + identity material Apply needs. Constructed
// once at startAgent time after bootstrap has resolved agentID + the chain
// client is dialed; subsequent watcher ticks reuse it.
type Uploader struct {
	// carry is the upstream record commits carry until the chain names it
	// (CarryUpstream).
	carryMu sync.Mutex
	carry   *UpstreamCommit

	adapter       Adapter
	agent         *state.Agent
	chain         ChainClient
	storage       StorageClient
	tokenID       *big.Int
	agentSealPriv []byte
	agentSealPub  []byte // 33-byte compressed secp256k1 pubkey
	// agentKEM opens hybrid data keys (SetAgentKEM); nil without a
	// post-quantum root.
	agentKEM *hybridkem.Key
	// hybridDataKeys seals new data keys to agentSeal and agentKEM together
	// (SetHybridDataKeys).
	hybridDataKeys bool
	// keyGas is what the hybrid sealed keys add to the last update tried
	// (CommitPlan.keyGas), for FundsFor.
	keyGas int64

	indexerURL string // recorded into dataDescription.storage_ptr.indexer
	storageTag string

	fallbackIndexer string
	home            Home
	committer       Committer
	manifests       map[[32]byte]*manifest.Manifest
	versions        map[string][]outcome
	madeFrom        map[string]MadeFrom
	room            Room
	loose           map[[32]byte]int64
	stuck           map[[32]byte]bool
	missed          map[[32]byte]time.Time
	sure            int
	trust           int
	looking         bool
	onHome          func(account string)
	looked          time.Time
	untold          bool
	aside           bool
	earlier         bool
	left            string
	onOpen          func(open bool)
	handingIn       func(map[string]Version)
	onLanded        func(role string, v Version)
	kept            *keptRecord
	saveRecord      func([]byte) error
	saveCarried     func([]byte) error
	saveLists       func([]byte) error
	lists           map[string][]manifest.StoragePtr
	open            *handedIn
	unsettled       atomic.Bool
	heldBack        atomic.Bool

	// roleLocks serializes Apply's per-role work in case any future code
	// path invokes Apply outside the single watcher goroutine (today only
	// the watcher tick fires it, so contention is theoretical — the locks
	// are belt-and-braces).
	locksMu   sync.Mutex
	roleLocks map[string]*sync.Mutex

	// commitGate, when set, is asked right before the update transaction:
	// an error stops the commit (the agent no longer belongs to the owner
	// this container was started for, say). Set before the watcher starts.
	commitGate func() error

	// plaintextCommitments puts a salted plaintext commitment into every
	// entry this uploader writes (commitments.go).
	plaintextCommitments bool

	// pending keeps what an attempt that did not reach the chain already
	// uploaded, for the next attempt to reuse (pending.go).
	pending pendingUploads
	// uploaded keeps every blob this boot uploaded, by key and content, for
	// content that comes back (uploaded.go).
	uploaded uploadedBlobs
}

// SetCommitGate installs commitGate. Call it before the first Apply.
func (u *Uploader) SetCommitGate(f func() error) { u.commitGate = f }

// SetAgentKEM gives the uploader the agent's ML-KEM key, which opens the chain
// entries' hybrid data keys. A key read from chain goes back as it was, so a
// hybrid one is never re-sealed with ECIES. Call it before the first Apply.
func (u *Uploader) SetAgentKEM(k *hybridkem.Key) { u.agentKEM = k }

// SetHybridDataKeys has new data keys sealed to agentSeal and the agent's
// ML-KEM key together, once the attestor says every sealed that may start this
// agent opens them. Call it before the first Apply.
func (u *Uploader) SetHybridDataKeys(on bool) { u.hybridDataKeys = on }

func (u *Uploader) sealsHybrid() bool { return u.hybridDataKeys && u.agentKEM != nil }

// SetPlaintextCommitments turns plaintext commitments on, for an adapter
// that declares them (framework.PlaintextCommitter). Call it before the
// first Apply.
func (u *Uploader) SetPlaintextCommitments(on bool) { u.plaintextCommitments = on }

// New constructs a production Uploader wired to a concrete chain.Client
// and the dataplane storage backend. Returns an error if
// agent_seal_priv can't be parsed (would block every Push otherwise).
func New(
	adapter Adapter,
	agent *state.Agent,
	chainClient *chain.Client,
	tokenID *big.Int,
	agentSealPriv []byte,
	rpcURL, indexerURL string,
) (*Uploader, error) {
	priv, err := crypto.ToECDSA(agentSealPriv)
	if err != nil {
		return nil, fmt.Errorf("parse agent_seal_priv: %w", err)
	}
	pub := crypto.CompressPubkey(&priv.PublicKey)
	storage := &dataplaneStorage{
		indexerURL: indexerURL,
		rpcURL:     rpcURL,
		signer:     priv,
	}
	u := newWith(adapter, agent, chainClient, storage, tokenID, agentSealPriv, pub, indexerURL)
	if v2 := dataplane.ActiveV2(); v2 != nil {
		u.useV2(*v2)
	}
	return u, nil
}

func (u *Uploader) useV2(v dataplane.V2) {
	u.indexerURL = v.Relayer
	u.storageTag = dataplane.StorageV2
	u.home = v2Home{v2: v}
	u.untold = len(v.Read) > 0
	u.room = Room{Held: v.HeldBytes, Max: v.MaxBytes}
}

func (u *Uploader) uploadsPayGas() bool { return u.storageTag == "" }

func (u *Uploader) paysUpdate() bool { return u.committer == nil }

// newWith builds an Uploader from already-validated dependencies. Used by
// New (production path) and by tests that inject mock chain / storage.
// Not exported to keep the unit-test seam narrow.
func newWith(
	adapter Adapter,
	agent *state.Agent,
	chainClient ChainClient,
	storage StorageClient,
	tokenID *big.Int,
	agentSealPriv []byte,
	agentSealPub []byte,
	indexerURL string,
) *Uploader {
	return &Uploader{
		adapter:       adapter,
		agent:         agent,
		chain:         chainClient,
		storage:       storage,
		tokenID:       tokenID,
		agentSealPriv: agentSealPriv,
		agentSealPub:  agentSealPub,
		indexerURL:    indexerURL,
		roleLocks:     make(map[string]*sync.Mutex),

		fallbackIndexer: indexerURL,
		manifests:       map[[32]byte]*manifest.Manifest{},
		versions:        map[string][]outcome{},
		loose:           map[[32]byte]int64{},
		stuck:           map[[32]byte]bool{},
		missed:          map[[32]byte]time.Time{},
		sure:            -1,
		trust:           -1,
		looked:          now(),
	}
}

// lockFor returns the per-role mutex, lazily creating it on first use.
func (u *Uploader) lockFor(role string) *sync.Mutex {
	u.locksMu.Lock()
	defer u.locksMu.Unlock()
	m, ok := u.roleLocks[role]
	if !ok {
		m = &sync.Mutex{}
		u.roleLocks[role] = m
	}
	return m
}

// shapeOf returns the declared shape for a role, or Leaf as the fallback
// for unknown roles (so legacy labels coexisting with declared ones during
// migration behave like leaves).
func (u *Uploader) shapeOf(role string) framework.Shape {
	for _, r := range u.adapter.Roles() {
		if r.Name == role {
			return r.Shape
		}
	}
	return framework.Leaf
}
