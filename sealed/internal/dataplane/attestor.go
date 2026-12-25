package dataplane

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/relayclient"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/attestorhttp"
)

type V2 struct {
	Relayer  string
	ChainID  uint64
	Payouts  common.Address
	Attestor string
}

func (v V2) domain() relayauth.Domain {
	return relayauth.Domain{ChainID: v.ChainID, VerifyingContract: v.Payouts}
}

var attestorClient = attestorhttp.Client

const maxAttestorAnswer = 1 << 20

func attestorCall(ctx context.Context, base, method, path string, body any) (int, []byte, error) {
	client, err := attestorClient(base)
	if err != nil {
		return 0, nil, fmt.Errorf("attestor client: %w", err)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("attestor %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestorAnswer+1))
	if err != nil {
		return 0, nil, fmt.Errorf("attestor %s %s: %w", method, path, err)
	}
	if len(raw) > maxAttestorAnswer {
		return 0, nil, fmt.Errorf("attestor %s %s: answer over %d bytes", method, path, maxAttestorAnswer)
	}
	return resp.StatusCode, raw, nil
}

func attestorRefused(method, path string, status int, raw []byte) error {
	return fmt.Errorf("attestor %s %s: HTTP %d: %s", method, path, status, attestorhttp.Excerpt(raw))
}

func AdvertisedV2(ctx context.Context, attestorURL string) (*V2, error) {
	status, raw, err := attestorCall(ctx, attestorURL, http.MethodGet, "/config", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, attestorRefused(http.MethodGet, "/config", status, raw)
	}
	var cfg struct {
		StorageV2 *struct {
			Relayer string `json:"relayer"`
			ChainID uint64 `json:"chain_id"`
			Payouts string `json:"payouts"`
		} `json:"storage_v2"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("attestor /config: %w", err)
	}
	s := cfg.StorageV2
	if s == nil {
		return nil, nil
	}
	switch {
	case s.ChainID == 0:
		return nil, errors.New("attestor /config storage_v2: no chain_id")
	case !common.IsHexAddress(s.Payouts) || common.HexToAddress(s.Payouts) == (common.Address{}):
		return nil, fmt.Errorf("attestor /config storage_v2: payouts %q is not an address", s.Payouts)
	}
	v := &V2{Relayer: s.Relayer, ChainID: s.ChainID, Payouts: common.HexToAddress(s.Payouts), Attestor: attestorURL}
	if _, err := relayclient.New(v.Relayer, nil, v.domain(), relayclient.Options{}); err != nil {
		return nil, fmt.Errorf("attestor /config storage_v2: %w", err)
	}
	return v, nil
}

type registration struct {
	Nonce     string `json:"nonce"`
	Account   string `json:"account"`
	Principal string `json:"principal"`
}

var nonceForm = regexp.MustCompile(`^[0-9a-f]{32}$`)

func sealAddr(addr common.Address) string {
	return "0x" + hex.EncodeToString(addr.Bytes())
}

func (v V2) keyNonce(ctx context.Context, addr common.Address) (registration, error) {
	const path = "/storage/v2/nonce"
	status, raw, err := attestorCall(ctx, v.Attestor, http.MethodPost, path, map[string]string{"agent_seal": sealAddr(addr)})
	if err != nil {
		return registration{}, err
	}
	if status != http.StatusOK {
		return registration{}, attestorRefused(http.MethodPost, path, status, raw)
	}
	var r registration
	if err := json.Unmarshal(raw, &r); err != nil {
		return registration{}, fmt.Errorf("attestor POST %s: %w", path, err)
	}
	switch {
	case !nonceForm.MatchString(r.Nonce):
		return registration{}, fmt.Errorf("attestor POST %s: the nonce is not 32 lowercase hex", path)
	case r.Account == "" || r.Principal == "":
		return registration{}, fmt.Errorf("attestor POST %s: no account or principal", path)
	}
	return r, nil
}

func (v V2) registerKey(ctx context.Context, addr common.Address, nonce, signature string) error {
	const path = "/storage/v2/key"
	status, raw, err := attestorCall(ctx, v.Attestor, http.MethodPost, path,
		map[string]string{"agent_seal": sealAddr(addr), "nonce": nonce, "signature": signature})
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusOK || status == http.StatusCreated:
		return nil
	case status == http.StatusConflict && bytes.Contains(raw, []byte("key_taken")):
		return nil
	default:
		return attestorRefused(http.MethodPost, path, status, raw)
	}
}

type mapEntry struct {
	DataHash [32]byte
	Size     int64
}

var errNotMapped = errors.New("not in the attestor's v1-to-v2 map")

func (v V2) mapped(ctx context.Context, root [32]byte) (mapEntry, error) {
	path := "/storage/v2/map/0x" + hex.EncodeToString(root[:])
	status, raw, err := attestorCall(ctx, v.Attestor, http.MethodGet, path, nil)
	if err != nil {
		return mapEntry{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return mapEntry{}, errNotMapped
	default:
		return mapEntry{}, attestorRefused(http.MethodGet, path, status, raw)
	}
	var a struct {
		DataHash string `json:"data_hash"`
		Size     *int64 `json:"size"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return mapEntry{}, fmt.Errorf("attestor GET %s: %w", path, err)
	}
	h, err := hex.DecodeString(strings.TrimPrefix(a.DataHash, "0x"))
	if err != nil || len(h) != 32 {
		return mapEntry{}, fmt.Errorf("attestor GET %s: data_hash %q is not 64 hex digits", path, a.DataHash)
	}
	if a.Size == nil || *a.Size <= 0 {
		return mapEntry{}, fmt.Errorf("attestor GET %s: no size", path)
	}
	return mapEntry{DataHash: [32]byte(h), Size: *a.Size}, nil
}
