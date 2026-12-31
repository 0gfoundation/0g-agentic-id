package dataplane

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/relayclient"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/logger"
)

const (
	refusedReads   = 2
	absentReads    = 3
	uploadBytes    = 256 << 10
	readPurpose    = "read"
	uploadPurpose  = "upload"
	maxReadBackoff = 60 * time.Second
)

var maxV2File int64 = 1 << 30

var (
	ReadBackoff = time.Second
	NoNodeWait  = 20 * time.Second
	busyWait    = 10 * time.Second
)

func options(purpose string) relayclient.Options {
	if purpose == readPurpose {
		return relayclient.Options{Timeout: time.Minute, Wait: busyWait, HotWait: NoNodeWait}
	}
	return relayclient.Options{}
}

var relayers = struct {
	sync.Mutex
	clients map[string]*relayclient.Client
}{clients: map[string]*relayclient.Client{}}

func (v V2) client(key *ecdsa.PrivateKey, purpose string) (*relayclient.Client, error) {
	id := fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s", v.Relayer, v.Payouts.Hex(), v.ChainID, crypto.PubkeyToAddress(key.PublicKey).Hex(), purpose)
	relayers.Lock()
	defer relayers.Unlock()
	if c := relayers.clients[id]; c != nil {
		return c, nil
	}
	c, err := relayclient.New(v.Relayer, key, v.domain(), options(purpose))
	if err != nil {
		return nil, err
	}
	relayers.clients[id] = c
	return c, nil
}

func (v V2) open(ctx context.Context, key *ecdsa.PrivateKey, hash [32]byte) (transfer.File, error) {
	c, err := v.client(key, readPurpose)
	if err != nil {
		return nil, err
	}
	return c.Hot().Open(ctx, hash[:])
}

func (v V2) readAs(ctx context.Context, key *ecdsa.PrivateKey, hash [32]byte) ([]byte, error) {
	f, err := v.open(ctx, key, hash)
	if err != nil {
		return nil, err
	}
	if f.Size() > maxV2File {
		return nil, fmt.Errorf("the file holds %d bytes, more than the %d taken", f.Size(), maxV2File)
	}
	var buf bytes.Buffer
	if err := f.ReadRange(ctx, 0, f.Size(), &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (v V2) read(ctx context.Context, keys []StorageKey, hash [32]byte) ([]byte, error) {
	err := errors.New("no storage key to read with")
	for _, k := range keys {
		var body []byte
		if body, err = v.readAs(ctx, k.Key, hash); err == nil {
			if v.Write.Key != nil {
				remember(hash, k.Account)
			}
			return body, nil
		}
		if !errors.Is(err, transfer.ErrNoSuchFile) {
			return nil, refusal(err, k.Account)
		}
	}
	return nil, err
}

func (v V2) keys() []StorageKey { return append([]StorageKey{v.Write}, v.Read...) }

func (v V2) Holds(ctx context.Context, hash [32]byte) (bool, error) {
	if account, ok := AccountOf(hash); ok {
		return account == v.Write.Account, nil
	}
	return v.Look(ctx, hash)
}

func (v V2) Look(ctx context.Context, hash [32]byte) (bool, error) {
	switch _, err := v.open(ctx, v.Write.Key, hash); {
	case err == nil:
		remember(hash, v.Write.Account)
		return true, nil
	case errors.Is(err, transfer.ErrNoSuchFile):
		return false, nil
	default:
		return false, refusal(err, v.Write.Account)
	}
}

func backoff(ctx context.Context, attempt int) error {
	delay := time.Duration(1<<uint(min(attempt, 6))) * ReadBackoff
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(min(delay, maxReadBackoff)):
		return nil
	}
}

func downloadV2(ctx context.Context, v V2, keys []StorageKey, hash [32]byte, attempts int, pause func(context.Context, int) error) ([]byte, error) {
	var lastErr error
	refused, absent := 0, 0
	for i := range attempts {
		if i > 0 {
			if err := pause(ctx, i); err != nil {
				return nil, err
			}
		}
		body, err := v.read(ctx, keys, hash)
		if err == nil {
			return body, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = fmt.Errorf("attempt %d: %w", i+1, flatError{err})
		logger.Logf("download attempt %d of %s (v2) failed: %s", i+1, common.Hash(hash).Hex(), oneLine(err))
		var r *Refused
		if errors.As(err, &r) {
			if refused++; refused == refusedReads {
				return nil, err
			}
		}
		if NotThere(err) {
			if absent++; absent == absentReads {
				return nil, lastErr
			}
		}
	}
	return nil, lastErr
}

func parseRoot(root string) ([32]byte, error) {
	h, err := relaywire.ParseHash(root)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(h), nil
}

func oneLine(err error) string { return strings.Join(strings.Fields(err.Error()), " ") }

func UploadV2(ctx context.Context, ciphertext []byte, v V2) ([32]byte, error) {
	c, err := v.client(v.Write.Key, uploadPurpose)
	if err != nil {
		return [32]byte{}, fmt.Errorf("0g-storage upload: %w", flatError{err})
	}
	uctx, cancel := context.WithTimeout(ctx, perUploadTimeout+time.Duration(len(ciphertext)/uploadBytes)*time.Second)
	defer cancel()
	_, m, err := c.UploadFile(uctx, bytes.NewReader(ciphertext), int64(len(ciphertext)))
	if err != nil {
		return [32]byte{}, fmt.Errorf("0g-storage upload: %w", flatError{refusal(err, v.Write.Account)})
	}
	h, err := parseRoot(m.DataHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("0g-storage upload: the relayer's manifest: %w", flatError{err})
	}
	remember(h, v.Write.Account)
	logger.Logf("0g-storage upload OK: data_hash=%s size=%dB (v2)", common.Hash(h).Hex(), len(ciphertext))
	return h, nil
}
