// Package dataplane provides the encryption + 0g-storage primitives used by
// the bootstrap pipeline. Read path:
//
//  1. Download(root, indexer) -> ciphertext bytes
//  2. OpenDataKey(sealedKey, agentSealPriv, agentKEM) -> data_key
//  3. Decrypt(ciphertext, data_key) -> plaintext
//
// The uploader reuses SealDataKey, Encrypt and Upload (UploadV2 under 0G
// Storage v2) for the symmetric outbound flow. A v1 Download runs the
// `0g-storage-client` CLI (no key involved); Upload runs in-process through
// the same client's Go SDK (upload.go) and UploadV2 through the v2 SDK's
// relayer client (v2.go), so the signing key never leaves sealed.
package dataplane

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	eciesgo "github.com/ecies/go/v2"

	"seal-verify/internal/hybridkem"
	"seal-verify/internal/logger"
	"seal-verify/internal/privsep"
)

const (
	downloadAttempts = 10
	briefAttempts    = 3
)

func (l Location) attempts() int {
	if l.Brief {
		return briefAttempts
	}
	return downloadAttempts
}

// Decrypt opens an AES-GCM-256 ciphertext laid out as
// nonce(12) || ciphertext+tag(16 trailing bytes).
//
// The auth tag is verified internally; on failure (wrong key, tampered
// ciphertext) returns an error with no plaintext leaked.
func Decrypt(ciphertext, dataKey []byte) ([]byte, error) {
	if len(ciphertext) < 12+16 {
		return nil, fmt.Errorf("ciphertext too short (%d bytes; need >= 28)", len(ciphertext))
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, fmt.Errorf("aes new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}
	plaintext, err := gcm.Open(nil, ciphertext[:12], ciphertext[12:], nil)
	if err != nil {
		return nil, fmt.Errorf("gcm open: %w", err)
	}
	return plaintext, nil
}

// Encrypt wraps plaintext with AES-GCM-256 using a freshly generated random
// nonce. Output layout: nonce(12) || ciphertext+tag(16 trailing bytes).
//
// Callers MUST use a fresh data_key per invocation; nonce reuse with the
// same key is catastrophic for AES-GCM.
func Encrypt(plaintext, dataKey []byte) ([]byte, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("read nonce: %w", err)
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, fmt.Errorf("aes new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return append(nonce, ct...), nil
}

// OpenDataKey opens an on-chain sealedKey in either of its forms, told apart
// by their first bytes: hybrid (internal/hybridkem), sealed to the agent's
// agentSeal key and its ML-KEM key together, or ECIES to agentSeal alone.
// agentKEM is nil when the attestor handed this boot no post-quantum root; a
// hybrid key then does not open.
func OpenDataKey(sealedKey, agentSealPriv []byte, agentKEM *hybridkem.Key) ([]byte, error) {
	if hybridkem.IsHybrid(sealedKey) {
		return hybridkem.Open(agentSealPriv, agentKEM, hybridkem.ContextDataKey, sealedKey)
	}
	return UnsealDataKey(sealedKey, agentSealPriv) // LEGACY(ecies-data-key)
}

// UnsealDataKey decrypts an ECIES-sealed data_key with the agent's seal priv
// key. Readers of on-chain keys use OpenDataKey, which takes both forms.
func UnsealDataKey(sealedKey, agentSealPriv []byte) ([]byte, error) {
	priv := eciesgo.NewPrivateKeyFromBytes(agentSealPriv)
	plaintext, err := eciesgo.Decrypt(priv, sealedKey)
	if err != nil {
		return nil, fmt.Errorf("ecies decrypt: %w", err)
	}
	return plaintext, nil
}

// LEGACY(ecies-data-key): new keys are sealed hybrid once the attestor says so
// (uploader.SetHybridDataKeys).
//
// SealDataKey wraps a data_key for delivery to the agent. agentSealPubkey
// must be the secp256k1 compressed public key bytes corresponding to the
// agent_seal address bound on chain.
func SealDataKey(dataKey, agentSealPubkey []byte) ([]byte, error) {
	pub, err := eciesgo.NewPublicKeyFromBytes(agentSealPubkey)
	if err != nil {
		return nil, fmt.Errorf("parse pubkey: %w", err)
	}
	ct, err := eciesgo.Encrypt(pub, dataKey)
	if err != nil {
		return nil, fmt.Errorf("ecies encrypt: %w", err)
	}
	return ct, nil
}

// NewDataKey returns 32 random bytes suitable for use as an AES-GCM-256 key.
func NewDataKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

func Download(ctx context.Context, root string, at Location) ([]byte, error) {
	if !at.V2 {
		return downloadV1(ctx, root, at.Indexer, at.attempts())
	}
	hash, err := parseRoot(root)
	if err != nil {
		return nil, err
	}
	if at.From != nil {
		return downloadV2(ctx, *at.From, at.From.Read, hash, at.attempts(), backoff)
	}
	v2 := ActiveV2()
	if v2 == nil {
		return nil, fmt.Errorf("%s is on 0G Storage v2, and the attestor gave this boot no storage key", root)
	}
	return downloadV2(ctx, *v2, v2.keys(), hash, at.attempts(), backoff)
}

// downloadV1 runs the CLI download. The CLI writes to a path (and a
// "<path>.download" partial next to it), so the blob is staged in a fresh
// root-only scratch directory (privsep.TempDir) — no other uid can create,
// replace or read a name in it while the CLI runs — read back without
// following links, and the directory removed.
func downloadV1(ctx context.Context, root, indexer string, attempts int) ([]byte, error) {
	dir, err := privsep.TempDir("download-")
	if err != nil {
		return nil, fmt.Errorf("download scratch dir: %w", err)
	}
	defer removeScratch(dir)
	outPath := filepath.Join(dir, "blob.bin")
	if err := downloadTo(ctx, root, indexer, outPath, attempts); err != nil {
		return nil, err
	}
	f, err := privsep.Open(outPath)
	if err != nil {
		return nil, fmt.Errorf("read downloaded blob: %w", err)
	}
	defer f.Close()
	body, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read downloaded blob: %w", err)
	}
	return body, nil
}

// removeScratch removes a scratch directory made by privsep.TempDir.
func removeScratch(dir string) {
	if err := privsep.RemoveAll(dir); err != nil {
		logger.Logf("dataplane: removing scratch %s: %v", dir, err)
	}
}

// downloadTo runs the CLI download into outPath with exponential backoff
// (1s, 2s, 4s, ..., capped 60s) for up to attempts attempts (10 for a v1
// read; one per v2 read attempt, which has its own backoff).
//
// The 0g-storage-client CLI is what sealed runs for v1 downloads only (no
// key involved; uploads run in-process, upload.go and v2.go). The image
// (images/harness) installs it at /usr/local/bin, root-owned, at the SDK
// version pinned in sealed/go.mod. It runs through
// privsep.RootCommand, which resolves it only in root-only PATH directories
// and gives it a fixed environment.
//
// The 0g-storage-client binary refuses to overwrite existing files, so any
// leftover at outPath from a previous failed attempt is removed first.
func downloadTo(ctx context.Context, root, indexer, outPath string, attempts int) error {
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			delay := 1 << uint(i)
			if delay > 60 {
				delay = 60
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(delay) * time.Second):
			}
		}
		_ = privsep.Remove(outPath)
		cmd, err := privsep.RootCommand(ctx, "0g-storage-client", "download",
			"--root", root, "--file", outPath, "--indexer", indexer)
		if err != nil {
			return fmt.Errorf("download cmd: %w", err)
		}
		out, err := cmd.CombinedOutput()
		if err == nil {
			return nil
		}
		lastErr = fmt.Errorf("attempt %d: %v: %s", i+1, err, strings.TrimSpace(string(out)))
		logger.Logf("download attempt %d failed: %v", i+1, err)
	}
	return lastErr
}
