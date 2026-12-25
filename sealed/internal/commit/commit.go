package commit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
	"seal-verify/internal/report"
	"seal-verify/internal/uploader"
)

const (
	path        = "/agent/commit"
	postTimeout = 2 * time.Minute
	maxAnswer   = 64 << 10
	watchFor    = 2 * time.Minute
	watchEvery  = 3 * time.Second
	minLater    = 5 * time.Second
	maxLater    = time.Hour
)

var ErrStale = errors.New("stale_commit: the chain moved on since it was read")

type Reader interface {
	IntelligentDatasOf(ctx context.Context, agentID *big.Int) ([]chain.IntelligentData, error)
}

type Attestor struct {
	URL    string
	SealID string
	Priv   []byte
	Token  func() string
	Chain  Reader

	watchFor, watchEvery time.Duration
}

type entry struct {
	Description string `json:"description"`
	Hash        string `json:"hash"`
}

type payload struct {
	V          int             `json:"v"`
	SealID     string          `json:"seal_id"`
	AgentID    string          `json:"agent_id"`
	Base       string          `json:"base"`
	Entries    []entry         `json:"entries"`
	SealedKeys []string        `json:"sealed_keys"`
	Files      []uploader.File `json:"files"`
	Last       bool            `json:"last,omitempty"`
}

func Digest(entries []chain.IntelligentData) string {
	all := make([]byte, 0, 32*len(entries))
	for _, e := range entries {
		all = append(all, e.DataHash[:]...)
	}
	return "0x" + hex.EncodeToString(crypto.Keccak256(all))
}

func Message(sealID, token string, body []byte) string {
	t, b := sha256.Sum256([]byte(token)), sha256.Sum256(body)
	return fmt.Sprintf("AgentCommit.v1:%s:%x:%x", sealID, t, b)
}

func (a *Attestor) body(c uploader.Commit) ([]byte, error) {
	seal := "0x" + strings.ToLower(strings.TrimPrefix(a.SealID, "0x"))
	p := payload{V: 1, SealID: seal, AgentID: c.AgentID.String(), Base: Digest(c.Base),
		Entries: make([]entry, 0, len(c.Entries)), SealedKeys: make([]string, 0, len(c.SealedKeys)), Files: c.Files, Last: c.Last}
	for _, e := range c.Entries {
		p.Entries = append(p.Entries, entry{Description: e.DataDescription, Hash: "0x" + hex.EncodeToString(e.DataHash[:])})
	}
	for _, k := range c.SealedKeys {
		p.SealedKeys = append(p.SealedKeys, "0x"+hex.EncodeToString(k))
	}
	if p.Files == nil {
		p.Files = []uploader.File{}
	}
	inner, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	token := a.Token()
	if token == "" {
		return nil, errors.New("this boot has no status token")
	}
	sig, err := report.SealSignature(a.Priv, Message(seal, token, inner))
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"payload": string(inner), "status_binding": token, "agent_seal_signature": sig})
}

func (a *Attestor) Commit(ctx context.Context, c uploader.Commit) (uploader.Room, error) {
	body, err := a.body(c)
	if err != nil {
		return uploader.Room{}, err
	}
	status, header, raw, err := a.post(ctx, body)
	if err != nil {
		if a.landed(ctx, c) {
			return uploader.Room{}, nil
		}
		return uploader.Room{}, fmt.Errorf("%w: %v", uploader.ErrUnsettled, err)
	}
	var ans struct {
		Commit int64  `json:"commit"`
		TxHash string `json:"tx_hash"`
		Held   int64  `json:"held_bytes"`
		Max    int64  `json:"max_bytes"`
		Error  struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &ans)
	code, room := ans.Error.Code, uploader.Room{Held: ans.Held, Max: ans.Max}
	switch {
	case (status == http.StatusOK || status == http.StatusAccepted) && ans.Commit == 0:
		return room, fmt.Errorf("%w: attestor POST %s: HTTP %d names no commit: %s", uploader.ErrUnsettled, path, status, attestorhttp.Excerpt(raw))
	case status == http.StatusOK && ans.TxHash == "":
		logger.Logf("commit %d is taken; the chain did not have to change", ans.Commit)
		return room, nil
	case status == http.StatusOK:
		logger.Logf("commit %d is on chain: tx=%s", ans.Commit, ans.TxHash)
		return room, nil
	case status == http.StatusAccepted && c.Last:
		logger.Logf("commit %d is taken by the attestor, which carries it out", ans.Commit)
		return room, nil
	case status == http.StatusAccepted:
		logger.Logf("commit %d is taken by the attestor; waiting for it on chain", ans.Commit)
		return room, a.wait(ctx, c, ans.Commit)
	case status == http.StatusRequestEntityTooLarge && code == "storage_full":
		return room, &dataplane.Refused{Reason: uploader.Full}
	case status == http.StatusConflict && code == "stale_commit":
		return room, ErrStale
	case status == http.StatusTooManyRequests, status == http.StatusConflict && code == "commit_running":
		return room, &uploader.Later{After: retryAfter(header), Why: code}
	case status >= http.StatusInternalServerError:
		return room, fmt.Errorf("%w: attestor POST %s: HTTP %d: %s", uploader.ErrUnsettled, path, status, attestorhttp.Excerpt(raw))
	default:
		return room, fmt.Errorf("attestor POST %s: HTTP %d: %s", path, status, attestorhttp.Excerpt(raw))
	}
}

func retryAfter(h http.Header) time.Duration {
	n, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil {
		return time.Minute
	}
	return min(max(time.Duration(n)*time.Second, minLater), maxLater)
}

func (a *Attestor) post(ctx context.Context, body []byte) (int, http.Header, []byte, error) {
	client, err := attestorhttp.Client(a.URL)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("attestor client: %w", err)
	}
	long := *client
	long.Timeout = postTimeout
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := long.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("attestor POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("attestor POST %s: %w", path, err)
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func (a *Attestor) landed(ctx context.Context, c uploader.Commit) bool {
	now, err := a.Chain.IntelligentDatasOf(ctx, c.AgentID)
	return err == nil && Digest(now) == Digest(c.Entries)
}

func (a *Attestor) wait(ctx context.Context, c uploader.Commit, n int64) error {
	limit, every := a.watchFor, a.watchEvery
	if limit == 0 {
		limit, every = watchFor, watchEvery
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		if a.landed(ctx, c) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: commit %d is not on chain after %s", uploader.ErrUnsettled, n, limit)
		case <-time.After(every):
		}
	}
}
