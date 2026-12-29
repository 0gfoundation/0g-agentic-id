package dataplane

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/relayclient"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

type StorageKey struct {
	Account string
	Key     *ecdsa.PrivateKey
}

type V2 struct {
	Relayer string
	ChainID uint64
	Payouts common.Address
	Write   StorageKey
	Read    []StorageKey
	Files   []NamedFile

	HeldBytes int64
	MaxBytes  int64
}

func (v V2) domain() relayauth.Domain {
	return relayauth.Domain{ChainID: v.ChainID, VerifyingContract: v.Payouts}
}

type storageKeyJSON struct {
	Account string `json:"account"`
	Key     string `json:"key"`
}

func (k storageKeyJSON) parse() (StorageKey, error) {
	if k.Account == "" {
		return StorageKey{}, errors.New("a key without an account")
	}
	priv, err := crypto.HexToECDSA(strings.TrimPrefix(k.Key, "0x"))
	if err != nil {
		return StorageKey{}, fmt.Errorf("the key of account %s is not a secp256k1 key", k.Account)
	}
	return StorageKey{Account: k.Account, Key: priv}, nil
}

func parseKeys(in []storageKeyJSON) ([]StorageKey, error) {
	out := make([]StorageKey, 0, len(in))
	for _, k := range in {
		parsed, err := k.parse()
		if err != nil {
			return nil, err
		}
		out = append(out, parsed)
	}
	return out, nil
}

func ParseStorage(raw []byte) (*V2, error) { return parseV2(raw, true) }

func ParseSource(raw []byte) (*V2, error) { return parseV2(raw, false) }

func parseV2(raw []byte, writes bool) (*V2, error) {
	var in struct {
		Version int    `json:"version"`
		Relayer string `json:"relayer"`
		ChainID uint64 `json:"chain_id"`
		Payouts string `json:"payouts"`
		Write   struct {
			storageKeyJSON
			HeldBytes int64 `json:"held_bytes"`
			MaxBytes  int64 `json:"max_bytes"`
		} `json:"write"`
		Read  []storageKeyJSON `json:"read"`
		Files json.RawMessage  `json:"files"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("storage: not the JSON object expected")
	}
	switch {
	case in.Version != 1:
		return nil, fmt.Errorf("storage: version %d, this sealed reads 1", in.Version)
	case in.ChainID == 0:
		return nil, errors.New("storage: no chain_id")
	case !common.IsHexAddress(in.Payouts) || common.HexToAddress(in.Payouts) == (common.Address{}):
		return nil, fmt.Errorf("storage: payouts %q is not an address", in.Payouts)
	}
	var write StorageKey
	if writes {
		w, err := in.Write.parse()
		if err != nil {
			return nil, fmt.Errorf("storage: write: %w", err)
		}
		write = w
	}
	read, err := parseKeys(in.Read)
	if err != nil {
		return nil, fmt.Errorf("storage: read: %w", err)
	}
	v := &V2{Relayer: in.Relayer, ChainID: in.ChainID, Payouts: common.HexToAddress(in.Payouts), Write: write, Read: read, Files: parseFiles(in.Files),
		HeldBytes: in.Write.HeldBytes, MaxBytes: in.Write.MaxBytes}
	if _, err := relayclient.New(v.Relayer, nil, v.domain(), relayclient.Options{}); err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	return v, nil
}

var active struct {
	sync.RWMutex
	v2     *V2
	where  map[[32]byte]string
	doubts int
}

func UseV2(v *V2) {
	active.Lock()
	defer active.Unlock()
	active.where, active.doubts = map[[32]byte]string{}, 0
	if v == nil {
		active.v2 = nil
		return
	}
	c := *v
	active.v2 = &c
}

func ActiveV2() *V2 {
	active.RLock()
	defer active.RUnlock()
	if active.v2 == nil {
		return nil
	}
	c := *active.v2
	return &c
}

func AccountOf(hash [32]byte) (string, bool) {
	active.RLock()
	defer active.RUnlock()
	a, ok := active.where[hash]
	return a, ok
}

func remember(hash [32]byte, account string) {
	active.Lock()
	defer active.Unlock()
	if active.where == nil {
		active.where = map[[32]byte]string{}
	}
	active.where[hash] = account
}

func Doubts() int {
	active.RLock()
	defer active.RUnlock()
	return active.doubts
}

func ForgetOwn() {
	active.Lock()
	defer active.Unlock()
	if active.v2 == nil {
		return
	}
	active.doubts++
	for hash, account := range active.where {
		if account == active.v2.Write.Account {
			delete(active.where, hash)
		}
	}
}

func Lost(hash [32]byte) {
	active.Lock()
	defer active.Unlock()
	delete(active.where, hash)
}

type Refused struct {
	Reason string
	Source bool
	err    error
}

func (r *Refused) Error() string {
	if r.Source {
		return "storage refused: " + r.Reason + " (the source's account)"
	}
	return "storage refused: " + r.Reason
}

func (r *Refused) Unwrap() error { return r.err }

func NotThere(err error) bool { return errors.Is(err, transfer.ErrNoSuchFile) }

func refusal(err error, account string) error {
	var e *relayclient.Error
	if !errors.As(err, &e) || e.AccountReason == "" || e.Transient() {
		return err
	}
	own := ActiveV2()
	source := own == nil || own.Write.Account != account
	if !source {
		ForgetOwn()
	}
	return &Refused{Reason: e.AccountReason, Source: source, err: err}
}
