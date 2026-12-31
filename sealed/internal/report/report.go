// Package report sends post-bootstrap status updates back to the attestor.
//
// Canonical: "StatusReport.v2:<seal_id_0x>:<status>:<error_detail>:<receipt_sha256>:<settings_sha256>"
// hashed with raw keccak256 (NOT EIP-191), V=27/28. Signed by agent_seal_priv.
// The receipt is the boot's status token from /provision; a report without
// one is never sent.
//
// Services declarations are NOT shipped here — /hello carries them
// instead (proxy.handleHello builds the array from sealed's service
// registry and embeds it in the signed envelope). The Service wire type
// lives in services.go so the /hello path can reuse it.
package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/logger"
)

// Binding is root-process-only receipt material, never a subprocess env value.
type Binding struct {
	mu     sync.RWMutex
	token  string
	digest string
}

func NewBinding(token string) *Binding { return &Binding{token: token} }
func (b *Binding) AdoptSettings(raw []byte) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.digest = ""
	if len(raw) > 0 {
		sum := sha256.Sum256(raw)
		b.digest = hex.EncodeToString(sum[:])
	}
}
func (b *Binding) Token() string {
	token, _ := b.snapshot()
	return token
}

func (b *Binding) snapshot() (string, string) {
	if b == nil {
		return "", ""
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.token, b.digest
}

func statusMessage(sealID, status, detail, token, digest string) string {
	h := sha256.Sum256([]byte(token))
	return fmt.Sprintf("StatusReport.v2:0x%s:%s:%s:%x:%s", sealID, status, detail, h, digest)
}

// statusMessageV3 appends the number of credential requests waiting for the
// owner, which the attestor shows the owner across agents.
func statusMessageV3(sealID, status, detail, token, digest string, pending int) string {
	h := sha256.Sum256([]byte(token))
	return fmt.Sprintf("StatusReport.v3:0x%s:%s:%s:%x:%s:%d", sealID, status, detail, h, digest, pending)
}

// SealSignature signs msg with agentSealPriv the way every agentSeal request
// to the attestor is signed: over the raw keccak256 of msg (no EIP-191
// prefix), V as 27/28. It returns the 65 bytes as 0x-prefixed hex.
func SealSignature(agentSealPriv []byte, msg string) (string, error) {
	priv, err := crypto.ToECDSA(agentSealPriv)
	if err != nil {
		return "", fmt.Errorf("parse agent priv: %w", err)
	}
	sig, err := crypto.Sign(crypto.Keccak256([]byte(msg)), priv)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	sig[64] += 27
	return "0x" + hex.EncodeToString(sig), nil
}

var credentialsPending atomic.Pointer[func() int]

// SetCredentialsPending makes every later report carry the pending
// credential-request count f returns (StatusReport.v3).
func SetCredentialsPending(f func() int) { credentialsPending.Store(&f) }

// Status posts a status report (running / error / warning / starting / stopping)
// for a sealId under this boot's receipt. Failures are logged; this is a
// best-effort notification.
func Status(attestorURL string, agentSealPriv []byte, sealID, status, errorDetail string, binding *Binding) (heard bool) {
	token, digest := binding.snapshot()
	if token == "" {
		logger.Logf("FAIL status: no status receipt from /provision")
		return false
	}
	msg := statusMessage(sealID, status, errorDetail, token, digest)
	pending := -1
	if f := credentialsPending.Load(); f != nil {
		pending = (*f)()
		msg = statusMessageV3(sealID, status, errorDetail, token, digest, pending)
	}
	sig, err := SealSignature(agentSealPriv, msg)
	if err != nil {
		logger.Logf("FAIL status: %v", err)
		return false
	}

	body := map[string]any{
		"seal_id":              "0x" + sealID,
		"status":               status,
		"error_detail":         errorDetail,
		"status_binding":       token,
		"agent_seal_signature": sig,
	}
	if digest != "" {
		body["settings_digest"] = "0x" + digest
	}
	if pending >= 0 {
		body["credentials_pending"] = pending
	}
	reqBody, _ := json.Marshal(body)

	client, err := attestorhttp.Client(attestorURL)
	if err != nil {
		logger.Logf("FAIL status: attestor client: %v", err)
		return false
	}
	resp, err := client.Post(attestorURL+"/status", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		logger.Logf("FAIL status: POST error: %v", err)
		return false
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		logger.Logf("FAIL status: response body: %v", err)
		return false
	}
	if resp.StatusCode != http.StatusOK {
		logger.Logf("FAIL status: HTTP %d: %s", resp.StatusCode, attestorhttp.Excerpt(respBody))
		return resp.StatusCode < http.StatusInternalServerError
	}
	logger.Logf("OK   status reported: %s", status)
	return true
}

// SeedSettings hands attestor a configuration document recovered from a
// pre-settings-channel chain role, so it survives the container being
// recreated.
//
// This exists only for the migration. Before the settings channel, an agent's
// model pin lived in a chain-tracked config role; that role is gone, and the
// adapter recovers the pin from the old chain entry once, on the first boot of
// the new image (bootstrap Phase C → HandleLegacy). Without this call the pin
// would live only in the running container and vanish the next time the
// sandbox was recreated — 0g-harness hard-fails startup without one, so that
// agent would come up offline.
//
// It is signed with the agentSeal, not the owner key, because no owner is
// present at boot. attestor must therefore treat it as strictly weaker than an
// owner write: SEED ONLY. A row that already has settings must reject it. The
// container can recover a lost document; it must never be able to change one
// the owner authored.
//
// Best-effort by design: a failure here is logged, not fatal. The agent runs
// on the recovered pin either way, and the next boot retries.
func SeedSettings(attestorURL string, agentSealPriv []byte, sealID string, doc []byte) {
	if len(doc) == 0 {
		return
	}
	sum := sha256.Sum256(doc)
	msg := fmt.Sprintf("SettingsSeed:0x%s:%s", sealID, hex.EncodeToString(sum[:]))
	sig, err := SealSignature(agentSealPriv, msg)
	if err != nil {
		logger.Logf("FAIL settings seed: %v", err)
		return
	}

	reqBody, _ := json.Marshal(map[string]any{
		"seal_id":              "0x" + sealID,
		"settings":             json.RawMessage(doc),
		"agent_seal_signature": sig,
	})

	client, err := attestorhttp.Client(attestorURL)
	if err != nil {
		logger.Logf("warn: settings seed: attestor client: %v", err)
		return
	}
	resp, err := client.Post(attestorURL+"/settings/seed", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		logger.Logf("warn: settings seed: POST error: %v", err)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		logger.Logf("warn: settings seed: response body: %v", err)
		return
	}
	if resp.StatusCode != http.StatusOK {
		logger.Logf("warn: settings seed: HTTP %d: %s", resp.StatusCode, attestorhttp.Excerpt(body))
		return
	}
	logger.Logf("OK   seeded recovered settings to attestor (%d bytes)", len(doc))
}
