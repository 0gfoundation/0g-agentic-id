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
	"unicode/utf8"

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
	maxAnswer   = 4 << 20
	watchFor    = 2 * time.Minute
	watchEvery  = 3 * time.Second
	minLater    = 5 * time.Second
	maxLater    = time.Hour
	maxLeft     = 300
)

type Reader interface {
	IntelligentDatasOf(ctx context.Context, agentID *big.Int) ([]chain.IntelligentData, error)
	NotBefore(block uint64)
}

type Attestor struct {
	URL    string
	SealID string
	Priv   []byte
	Token  func() string
	Chain  Reader
	Hurry  <-chan struct{}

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
	Block      uint64          `json:"block,omitempty"`
	Entries    []entry         `json:"entries"`
	SealedKeys []string        `json:"sealed_keys"`
	Files      []uploader.File `json:"files"`
	Loose      []uploader.File `json:"loose,omitempty"`
	Again      []uploader.Mark `json:"again,omitempty"`
	Last       bool            `json:"last,omitempty"`
}

type question struct {
	V       int    `json:"v"`
	SealID  string `json:"seal_id"`
	AgentID string `json:"agent_id"`
	Ask     bool   `json:"ask"`
	Last    bool   `json:"last,omitempty"`
	Left    string `json:"left,omitempty"`

	Over *uploader.LastWord `json:"over,omitempty"`
}

func Digest(entries []chain.IntelligentData) string { return uploader.VersionOf(entries) }

func Message(sealID, token string, body []byte) string {
	t, b := sha256.Sum256([]byte(token)), sha256.Sum256(body)
	return fmt.Sprintf("AgentCommit.v1:%s:%x:%x", sealID, t, b)
}

func (a *Attestor) seal() string {
	return "0x" + strings.ToLower(strings.TrimPrefix(a.SealID, "0x"))
}

func (a *Attestor) body(c uploader.Commit) ([]byte, error) {
	p := payload{V: 1, SealID: a.seal(), AgentID: c.AgentID.String(), Base: Digest(c.Base), Block: c.Block,
		Entries: make([]entry, 0, len(c.Entries)), SealedKeys: make([]string, 0, len(c.SealedKeys)), Files: c.Files, Loose: c.Loose, Again: c.Again, Last: c.Last}
	for _, e := range c.Entries {
		p.Entries = append(p.Entries, entry{Description: e.DataDescription, Hash: "0x" + hex.EncodeToString(e.DataHash[:])})
	}
	for _, k := range c.SealedKeys {
		p.SealedKeys = append(p.SealedKeys, "0x"+hex.EncodeToString(k))
	}
	if p.Files == nil {
		p.Files = []uploader.File{}
	}
	return a.signed(p)
}

func (a *Attestor) signed(payload any) ([]byte, error) {
	inner, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	token := a.Token()
	if token == "" {
		return nil, errors.New("this boot has no status token")
	}
	sig, err := report.SealSignature(a.Priv, Message(a.seal(), token, inner))
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"payload": string(inner), "status_binding": token, "agent_seal_signature": sig})
}

type answer struct {
	status int
	raw    []byte
	after  time.Duration

	Commit int64           `json:"commit"`
	TxHash string          `json:"tx_hash"`
	Block  uint64          `json:"block"`
	NextIn int64           `json:"next_in"`
	Open   bool            `json:"open"`
	Held   int64           `json:"held_bytes"`
	Max    int64           `json:"max_bytes"`
	Gone   []uploader.Mark `json:"gone"`
	Going  []string        `json:"going"`
	Error  struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (a answer) room() uploader.Room { return uploader.Room{Held: a.Held, Max: a.Max} }

func (a answer) text() string {
	return fmt.Sprintf("attestor POST %s: HTTP %d: %s", path, a.status, attestorhttp.Excerpt(a.raw))
}

func (a answer) refusal() error {
	code := a.Error.Code
	switch {
	case a.status == http.StatusRequestEntityTooLarge && code == "storage_full":
		return &uploader.Answered{Err: &dataplane.Refused{Reason: uploader.Full}, Over: true}
	case a.status == http.StatusConflict && code == "stale_commit":
		return &uploader.Answered{Err: uploader.ErrStale, Over: true, Taken: true}
	case a.status == http.StatusConflict && code == "files_gone":
		return &uploader.Answered{Err: &uploader.Deleted{Gone: a.Gone, Going: a.Going}, Over: true}
	case a.status == http.StatusTooManyRequests, a.status == http.StatusConflict && code == uploader.Running:
		return &uploader.Answered{Err: &uploader.Later{After: a.after, Why: code}, Over: true}
	case a.status == http.StatusConflict && code == "commits_off", a.status == http.StatusForbidden && code == "not_the_current_boot":
		return &uploader.Answered{Err: &uploader.Closed{Code: code, Text: code + ": " + a.Error.Message}}
	case a.status == http.StatusConflict && code == "commit_failed":
		return &uploader.Answered{Err: errors.New(a.text()), Over: true, Taken: true}
	default:
		never := a.status == http.StatusBadRequest || a.status == http.StatusNotFound || a.status == http.StatusRequestEntityTooLarge
		return &uploader.Answered{Err: errors.New(a.text()), Over: never && code != ""}
	}
}

func (a *Attestor) Ask(ctx context.Context, agentID *big.Int, last bool, left string) (uploader.Standing, error) {
	return a.ask(ctx, question{AgentID: agentID.String(), Last: last, Left: short(left)})
}

func (a *Attestor) NoMore(ctx context.Context, agentID *big.Int, word uploader.LastWord, left string) error {
	_, err := a.ask(ctx, question{AgentID: agentID.String(), Last: true, Over: &word, Left: short(left)})
	return err
}

func short(s string) string {
	for len(s) > maxLeft {
		s = s[:maxLeft]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

func (a *Attestor) ask(ctx context.Context, q question) (uploader.Standing, error) {
	q.V, q.SealID, q.Ask = 1, a.seal(), true
	body, err := a.signed(q)
	if err != nil {
		return uploader.Standing{}, err
	}
	ans, err := a.post(ctx, body)
	if err != nil {
		return uploader.Standing{}, err
	}
	standing := uploader.Standing{Room: ans.room(), Wait: time.Duration(ans.NextIn) * time.Second, Open: ans.Open}
	switch {
	case ans.status == http.StatusOK:
		a.Chain.NotBefore(ans.Block)
		return standing, nil
	case ans.status >= http.StatusInternalServerError:
		return standing, errors.New(ans.text())
	default:
		return standing, ans.refusal()
	}
}

func (a *Attestor) Commit(ctx context.Context, c uploader.Commit) (uploader.Room, error) {
	body, err := a.body(c)
	if err != nil {
		return uploader.Room{}, err
	}
	ans, err := a.post(ctx, body)
	if err != nil {
		if a.landed(ctx, c) {
			return uploader.Room{}, nil
		}
		return uploader.Room{}, fmt.Errorf("%w: %v", uploader.ErrUnsettled, err)
	}
	room := ans.room()
	switch {
	case ans.status >= http.StatusInternalServerError, (ans.status == http.StatusOK || ans.status == http.StatusAccepted) && ans.Commit == 0:
		return room, fmt.Errorf("%w: %s", uploader.ErrUnsettled, ans.text())
	case ans.status == http.StatusOK:
		a.Chain.NotBefore(ans.Block)
		if ans.TxHash == "" {
			logger.Logf("commit %d is taken; the chain did not have to change", ans.Commit)
		} else {
			logger.Logf("commit %d is on chain: tx=%s", ans.Commit, ans.TxHash)
		}
		return room, nil
	case ans.status == http.StatusAccepted:
		logger.Logf("commit %d is taken by the attestor, and not on chain yet", ans.Commit)
		return room, a.wait(ctx, c, ans.Commit)
	default:
		return room, ans.refusal()
	}
}

func retryAfter(h http.Header) time.Duration {
	n, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil {
		return time.Minute
	}
	return min(max(time.Duration(n)*time.Second, minLater), maxLater)
}

func (a *Attestor) post(ctx context.Context, body []byte) (answer, error) {
	client, err := attestorhttp.Client(a.URL)
	if err != nil {
		return answer{}, fmt.Errorf("attestor client: %w", err)
	}
	long := *client
	long.Timeout = postTimeout
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := long.Do(req)
	if err != nil {
		return answer{}, fmt.Errorf("attestor POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return answer{}, fmt.Errorf("attestor POST %s: %w", path, err)
	}
	ans := answer{status: resp.StatusCode, raw: raw, after: retryAfter(resp.Header)}
	_ = json.Unmarshal(raw, &ans)
	return ans, nil
}

func (a *Attestor) landed(ctx context.Context, c uploader.Commit) bool {
	if Digest(c.Entries) == Digest(c.Base) {
		return false
	}
	now, err := a.Chain.IntelligentDatasOf(ctx, c.AgentID)
	return err == nil && Digest(now) == Digest(c.Entries)
}

func (a *Attestor) wait(ctx context.Context, c uploader.Commit, n int64) error {
	limit, every := a.watchFor, a.watchEvery
	if limit == 0 {
		limit, every = watchFor, watchEvery
	}
	if c.Last || Digest(c.Entries) == Digest(c.Base) {
		limit = 0
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		if a.landed(ctx, c) {
			return nil
		}
		select {
		case <-a.Hurry:
		case <-ctx.Done():
		case <-time.After(every):
			continue
		}
		return fmt.Errorf("%w (%w): commit %d is not on chain yet", uploader.ErrUnsettled, uploader.ErrTaken, n)
	}
}
