package merge

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/report"
)

// Attestor is what a merge asks the attestor.
type Attestor interface {
	// CloneGate is the CloneGate address the attestor's GET /config names.
	CloneGate(ctx context.Context) (common.Address, error)
	// MergeKeys is POST /merge/keys: the source's current iData entries
	// with their data keys sealed to this clone's agentSeal.
	// LEGACY(ecies-data-key): block is 0 for the current ones, or the block
	// to read them at (an attestor from before it answers the current ones).
	MergeKeys(ctx context.Context, block uint64) (*KeysAnswer, error)
}

// KeysAnswer is the attestor's POST /merge/keys answer.
type KeysAnswer struct {
	Source  *big.Int
	Entries []KeyEntry
	Storage *dataplane.V2
}

// KeyEntry is one of the source's current iData entries.
type KeyEntry struct {
	Description string
	DataHash    [32]byte
	SealedKey   []byte
}

// HTTPAttestor is the attestor at URL (ATTESTOR_URL), reached through the
// pinned client every attestor call uses (attestorhttp), signing as the
// clone's agentSeal.
type HTTPAttestor struct {
	URL    string
	SealID string // hex, no 0x
	Priv   []byte // agent_seal_priv
	Token  func() string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// maxAttestorAnswer bounds an attestor answer read by a merge.
const maxAttestorAnswer = 4 << 20

// CloneGate reads clone_gate_addr from GET /config.
func (a HTTPAttestor) CloneGate(ctx context.Context) (common.Address, error) {
	raw, err := a.call(ctx, http.MethodGet, "/config", nil)
	if err != nil {
		return common.Address{}, err
	}
	var cfg struct {
		CloneGate *string `json:"clone_gate_addr"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return common.Address{}, fmt.Errorf("attestor /config: %w", err)
	}
	if cfg.CloneGate == nil || !common.IsHexAddress(*cfg.CloneGate) || common.HexToAddress(*cfg.CloneGate) == (common.Address{}) {
		return common.Address{}, errors.New("the attestor names no CloneGate (GET /config clone_gate_addr)")
	}
	return common.HexToAddress(*cfg.CloneGate), nil
}

// mergeKeysMessage is what the clone's agentSeal signs for POST /merge/keys
// (raw keccak256, the attestor's auth::merge canonical_message).
func mergeKeysMessage(sealID string, ts int64) string {
	return fmt.Sprintf("MergeKeys.v1:0x%s:%d", strings.ToLower(strings.TrimPrefix(sealID, "0x")), ts)
}

// MergeKeys calls POST /merge/keys.
func (a HTTPAttestor) MergeKeys(ctx context.Context, block uint64) (*KeysAnswer, error) {
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	ts := now().Unix()
	sig, err := report.SealSignature(a.Priv, mergeKeysMessage(a.SealID, ts))
	if err != nil {
		return nil, fmt.Errorf("merge keys: %w", err)
	}
	req := map[string]any{
		"seal_id":              "0x" + strings.ToLower(strings.TrimPrefix(a.SealID, "0x")),
		"timestamp":            ts,
		"agent_seal_signature": sig,
	}
	if block > 0 {
		req["block"] = block
	}
	if a.Token != nil {
		if token := a.Token(); token != "" {
			req["status_binding"] = token
		}
	}
	body, _ := json.Marshal(req)
	raw, err := a.call(ctx, http.MethodPost, "/merge/keys", body)
	if err != nil {
		return nil, err
	}
	return parseKeysAnswer(raw, a.Priv)
}

func (a HTTPAttestor) call(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	client, err := attestorhttp.Client(a.URL)
	if err != nil {
		return nil, fmt.Errorf("attestor client: %w", err)
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.URL, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("attestor %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestorAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("attestor %s %s: %w", method, path, err)
	}
	if len(raw) > maxAttestorAnswer {
		return nil, fmt.Errorf("attestor %s %s: answer over %d bytes", method, path, maxAttestorAnswer)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("attestor %s %s: HTTP %d: %s", method, path, resp.StatusCode, attestorhttp.Excerpt(raw))
	}
	return raw, nil
}

// parseKeysAnswer reads the attestor's MergeKeysResponse: source_agent_id as
// the attestor serializes a U256 (0x-prefixed hex; a decimal string or a
// JSON number is accepted too), each entry's data_hash and sealed_key as
// 0x-prefixed hex.
func parseKeysAnswer(raw, priv []byte) (*KeysAnswer, error) {
	var resp struct {
		Source  json.RawMessage `json:"source_agent_id"`
		Entries []struct {
			Description string `json:"data_description"`
			DataHash    string `json:"data_hash"`
			SealedKey   string `json:"sealed_key"`
		} `json:"entries"`
		Read string `json:"encrypted_read"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("merge keys answer: %w", err)
	}
	source, err := parseU256(resp.Source)
	if err != nil {
		return nil, fmt.Errorf("merge keys answer: source_agent_id: %w", err)
	}
	out := &KeysAnswer{Source: source}
	for i, e := range resp.Entries {
		h, err := parseHash(e.DataHash)
		if err != nil {
			return nil, fmt.Errorf("merge keys answer: entries[%d]: %w", i, err)
		}
		key, err := hex.DecodeString(strings.TrimPrefix(e.SealedKey, "0x"))
		if err != nil || !strings.HasPrefix(e.SealedKey, "0x") || len(key) == 0 {
			return nil, fmt.Errorf("merge keys answer: entries[%d]: sealed_key is not 0x-prefixed hex", i)
		}
		out.Entries = append(out.Entries, KeyEntry{Description: e.Description, DataHash: h, SealedKey: key})
	}
	if resp.Read != "" {
		ct, err := hex.DecodeString(strings.TrimPrefix(resp.Read, "0x"))
		if err != nil {
			return nil, errors.New("merge keys answer: encrypted_read is not hex")
		}
		opened, err := dataplane.UnsealDataKey(ct, priv)
		if err != nil {
			return nil, fmt.Errorf("merge keys answer: encrypted_read: %w", err)
		}
		if out.Storage, err = dataplane.ParseSource(opened); err != nil {
			return nil, fmt.Errorf("merge keys answer: encrypted_read: %w", err)
		}
	}
	return out, nil
}

// parseU256 reads a uint256 given as "0x…" hex, a decimal string or a JSON
// number.
func parseU256(raw json.RawMessage) (*big.Int, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return nil, errors.New("missing")
	}
	if strings.HasPrefix(s, `"`) {
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
	}
	n := new(big.Int)
	ok := false
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		_, ok = n.SetString(s[2:], 16)
	} else {
		_, ok = n.SetString(s, 10)
	}
	if !ok || n.Sign() < 0 || n.BitLen() > 256 {
		return nil, fmt.Errorf("%s is not a uint256", quote(s))
	}
	return n, nil
}
