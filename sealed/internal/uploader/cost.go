package uploader

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/hybridkem"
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
	st, err := u.readChain(ctx)
	if err != nil {
		return CommitPlan{}, fmt.Errorf("uploader.PlanCommit: %w", err)
	}
	p, err := u.decide(ctx, plaintexts, up, st, applyMode{}, nil)
	if err != nil {
		return CommitPlan{}, fmt.Errorf("uploader.PlanCommit: %w", err)
	}
	return p.CommitPlan, nil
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
