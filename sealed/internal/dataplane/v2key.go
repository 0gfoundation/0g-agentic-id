package dataplane

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/relayclient"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/account"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/logger"
)

var keyTimeout = time.Minute

type standing interface {
	Standing(ctx context.Context) (transfer.Standing, error)
}

var knownKeys = struct {
	sync.Mutex
	known map[string]bool
}{known: map[string]bool{}}

func keyUnknown(err error) bool {
	var e *relayclient.Error
	return errors.As(err, &e) && e.Status == http.StatusUnauthorized && e.AccountReason == "key_unknown"
}

func ensureKey(ctx context.Context, c standing, v V2, signer *ecdsa.PrivateKey) error {
	addr := crypto.PubkeyToAddress(signer.PublicKey)
	id := v.Relayer + "\x00" + addr.Hex()
	knownKeys.Lock()
	defer knownKeys.Unlock()
	if knownKeys.known[id] {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, keyTimeout)
	defer cancel()
	_, err := c.Standing(ctx)
	switch {
	case err == nil:
	case keyUnknown(err):
		reg, err := v.keyNonce(ctx, addr)
		if err != nil {
			return fmt.Errorf("register: %w", err)
		}
		sig, err := account.Sign(signer, account.RegistrationMessage(reg.Account, reg.Principal, reg.Nonce))
		if err != nil {
			return fmt.Errorf("register: %w", err)
		}
		if err := v.registerKey(ctx, addr, reg.Nonce, sig); err != nil {
			return fmt.Errorf("register: %w", err)
		}
		logger.Logf("0g-storage: registered the agentSeal %s as a storage key (account %s)", addr.Hex(), reg.Account)
	default:
		return fmt.Errorf("standing: %w", err)
	}
	knownKeys.known[id] = true
	return nil
}
