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

	"github.com/0gfoundation/0g-storage-client/core"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/relayclient"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/logger"
)

var active struct {
	sync.RWMutex
	v2 *V2
}

func UseV2(v *V2) {
	active.Lock()
	defer active.Unlock()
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

var (
	readOptions   = relayclient.Options{Timeout: time.Minute, Wait: 10 * time.Second}
	uploadOptions = relayclient.Options{}
)

var relayers = struct {
	sync.Mutex
	clients map[string]*relayclient.Client
}{clients: map[string]*relayclient.Client{}}

func relayerFor(url string, key *ecdsa.PrivateKey, d relayauth.Domain, opts relayclient.Options) (*relayclient.Client, error) {
	id := url + "\x00" + d.VerifyingContract.Hex() + "\x00" + fmt.Sprint(d.ChainID)
	if key != nil {
		id += "\x00" + crypto.PubkeyToAddress(key.PublicKey).Hex()
	}
	relayers.Lock()
	defer relayers.Unlock()
	if c := relayers.clients[id]; c != nil {
		return c, nil
	}
	c, err := relayclient.New(url, key, d, opts)
	if err != nil {
		return nil, err
	}
	relayers.clients[id] = c
	return c, nil
}

func readV2(ctx context.Context, relayer string, hash [32]byte) ([]byte, error) {
	c, err := relayerFor(relayer, nil, relayauth.Domain{}, readOptions)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := c.Download(ctx, hash[:], &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func v1Root(data []byte) ([32]byte, error) {
	d, err := core.NewDataInMemory(data)
	if err != nil {
		return [32]byte{}, err
	}
	tree, err := core.MerkleTree(d)
	if err != nil {
		return [32]byte{}, err
	}
	return tree.Root(), nil
}

type reads struct {
	v2     func(ctx context.Context, relayer string, hash [32]byte) ([]byte, error)
	v1     func(ctx context.Context, root, indexer string) ([]byte, error)
	mapped func(ctx context.Context, root [32]byte) (mapEntry, error)
	pause  func(ctx context.Context, attempt int) error
}

func readsFor(v *V2) reads {
	r := reads{
		v2: readV2,
		v1: func(ctx context.Context, root, indexer string) ([]byte, error) {
			return downloadV1(ctx, root, indexer, 1)
		},
		pause: backoff,
	}
	if v != nil {
		r.mapped = v.mapped
	}
	return r
}

func backoff(ctx context.Context, attempt int) error {
	delay := 1 << uint(attempt)
	if delay > 60 {
		delay = 60
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Duration(delay) * time.Second):
		return nil
	}
}

func parseRoot(root string) ([32]byte, error) {
	h, err := relaywire.ParseHash(root)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(h), nil
}

func (r reads) download(ctx context.Context, root, relayer, indexer string) ([]byte, error) {
	hash, err := parseRoot(root)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for i := 0; i < downloadAttempts; i++ {
		if i > 0 {
			if err := r.pause(ctx, i); err != nil {
				return nil, err
			}
		}
		body, err := r.round(ctx, root, hash, relayer, indexer)
		if err == nil {
			return body, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = fmt.Errorf("attempt %d: %w", i+1, err)
		logger.Logf("download attempt %d (v2, v1, map) failed: %v", i+1, err)
	}
	return nil, lastErr
}

func (r reads) round(ctx context.Context, root string, hash [32]byte, relayer, indexer string) ([]byte, error) {
	var failed []string
	body, err := r.v2(ctx, relayer, hash)
	if err == nil {
		return body, nil
	}
	if errors.Is(err, transfer.ErrNoSuchFile) {
		failed = append(failed, "v2: not stored")
	} else {
		failed = append(failed, "v2: "+oneLine(err))
	}
	if indexer == "" {
		failed = append(failed, "v1: no indexer")
	} else if body, err := r.v1(ctx, root, indexer); err == nil {
		return body, nil
	} else {
		failed = append(failed, "v1: "+oneLine(err))
	}
	if r.mapped != nil {
		body, err := r.fromMap(ctx, relayer, hash)
		if err == nil {
			return body, nil
		}
		failed = append(failed, "map: "+oneLine(err))
	}
	return nil, errors.New(strings.Join(failed, "; "))
}

func (r reads) fromMap(ctx context.Context, relayer string, root [32]byte) ([]byte, error) {
	e, err := r.mapped(ctx, root)
	if err != nil {
		return nil, err
	}
	body, err := r.v2(ctx, relayer, e.DataHash)
	if err != nil {
		return nil, fmt.Errorf("v2 file 0x%x: %w", e.DataHash, err)
	}
	if int64(len(body)) != e.Size {
		return nil, fmt.Errorf("v2 file 0x%x holds %d bytes, the map says %d", e.DataHash, len(body), e.Size)
	}
	got, err := v1Root(body)
	if err != nil {
		return nil, fmt.Errorf("v2 file 0x%x: v1 root: %w", e.DataHash, err)
	}
	if got != root {
		return nil, fmt.Errorf("refused: v2 file 0x%x has v1 root 0x%x, not 0x%x", e.DataHash, got, root)
	}
	return body, nil
}

func oneLine(err error) string { return strings.Join(strings.Fields(err.Error()), " ") }

func UploadV2(ctx context.Context, ciphertext []byte, v V2, signer *ecdsa.PrivateKey) ([32]byte, error) {
	if signer == nil {
		return [32]byte{}, errors.New("0g-storage upload: no signing key")
	}
	c, err := relayerFor(v.Relayer, signer, v.domain(), uploadOptions)
	if err != nil {
		return [32]byte{}, fmt.Errorf("0g-storage upload: %w", flatError{err})
	}
	if err := ensureKey(ctx, c, v, signer); err != nil {
		return [32]byte{}, fmt.Errorf("0g-storage upload: storage key: %w", flatError{err})
	}
	uctx, cancel := context.WithTimeout(ctx, perUploadTimeout)
	defer cancel()
	_, m, err := c.UploadFile(uctx, bytes.NewReader(ciphertext), int64(len(ciphertext)))
	if err != nil {
		return [32]byte{}, fmt.Errorf("0g-storage upload: %w", flatError{err})
	}
	h, err := relaywire.ParseHash(m.DataHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("0g-storage upload: the relayer's manifest: %w", flatError{err})
	}
	logger.Logf("0g-storage upload OK: data_hash=%s size=%dB (v2)", common.Hash(h).Hex(), len(ciphertext))
	return [32]byte(h), nil
}
