package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/delegation"
	"seal-verify/internal/logger"
	"seal-verify/internal/privsep"
)

const delegationRevocationAnswer = 1 << 20

const revocationsMaxAge = 5 * time.Minute

const revocationOverlap = 60

const stalePullEvery = 30 * time.Second

var delegationPullTimeout = 20 * time.Second

type revocationState struct {
	mu     sync.Mutex
	ids    map[string]bool
	cutoff int64
	op     int64
	since  int64
	file   string
	lastOK time.Time
}

func (rs *revocationState) pulled(at time.Time) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.lastOK = at
}

func newRevocationState(file string) *revocationState {
	rs := &revocationState{ids: map[string]bool{}, file: file}
	raw, err := privsep.ReadFile(file, privsep.LimitConfig)
	if err != nil {
		return rs
	}
	var doc struct {
		RevokedIDs     []string `json:"revoked_ids"`
		SessionCutoff  int64    `json:"session_cutoff"`
		OperatorCutoff int64    `json:"operator_cutoff"`
		FetchedAt      int64    `json:"fetched_at"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		logger.Logf("revocations: stored state does not parse (%v); starting empty", err)
		return rs
	}
	for _, id := range doc.RevokedIDs {
		rs.ids[normalizeRevokedID(id)] = true
	}
	rs.cutoff = doc.SessionCutoff
	rs.op = doc.OperatorCutoff
	rs.since = doc.FetchedAt
	return rs
}

func normalizeRevokedID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if !strings.HasPrefix(id, "0x") {
		id = "0x" + id
	}
	return id
}

func (rs *revocationState) merge(ids []string, sessionCutoff, operatorCutoff, nextSince int64) error {
	if rs == nil {
		return nil
	}
	rs.mu.Lock()
	for _, id := range ids {
		rs.ids[normalizeRevokedID(id)] = true
	}
	if sessionCutoff > rs.cutoff {
		rs.cutoff = sessionCutoff
	}
	if operatorCutoff > rs.op {
		rs.op = operatorCutoff
	}
	rs.since = nextSince
	out := rs.snapshotLocked()
	rs.mu.Unlock()
	return rs.persist(out)
}

func (rs *revocationState) stale(now time.Time) bool {
	if rs == nil {
		return true
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.lastOK.IsZero() || now.Sub(rs.lastOK) > revocationsMaxAge
}

type revocationDoc struct {
	RevokedIDs     []string `json:"revoked_ids"`
	SessionCutoff  int64    `json:"session_cutoff"`
	OperatorCutoff int64    `json:"operator_cutoff"`
	FetchedAt      int64    `json:"fetched_at"`
}

func (rs *revocationState) snapshotLocked() revocationDoc {
	doc := revocationDoc{RevokedIDs: make([]string, 0, len(rs.ids)), SessionCutoff: rs.cutoff, OperatorCutoff: rs.op, FetchedAt: rs.since}
	for id := range rs.ids {
		doc.RevokedIDs = append(doc.RevokedIDs, id)
	}
	sort.Strings(doc.RevokedIDs)
	return doc
}

func (rs *revocationState) persist(doc revocationDoc) error {
	if rs.file == "" {
		return nil
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := privsep.MkdirAll(filepath.Dir(rs.file), 0o700); err != nil {
		return err
	}
	tmp := rs.file + ".tmp"
	if err := privsep.WriteFileSync(tmp, raw, 0o600); err != nil {
		return err
	}
	return privsep.Rename(tmp, rs.file)
}

func (rs *revocationState) blocked(id, kind string, issuedAt int64) bool {
	if rs == nil {
		return false
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.ids[normalizeRevokedID(id)] {
		return true
	}
	if kind == delegation.KindSession && rs.cutoff != 0 && issuedAt < rs.cutoff {
		return true
	}
	return kind == delegation.KindOperator && rs.op != 0 && issuedAt < rs.op
}

func (rs *revocationState) lastFetch() int64 {
	if rs == nil {
		return 0
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.since
}

func (s *Server) SetDelegationState(file string) {
	rs := newRevocationState(file)
	s.mu.Lock()
	s.revocations = rs
	s.mu.Unlock()
}

func (s *Server) SetDelegationAttestor(url string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delegationAttestor = url
}

func (s *Server) pullDelegationsForStaleRequest() {
	now := time.Now()
	s.mu.Lock()
	if s.delegationAttestor == "" || now.Before(s.nextStalePull) {
		s.mu.Unlock()
		return
	}
	s.nextStalePull = now.Add(stalePullEvery)
	attestor := s.delegationAttestor
	s.mu.Unlock()
	go s.RefreshDelegationState(context.Background(), attestor)
}

func (s *Server) RefreshDelegationState(ctx context.Context, attestorURL string) {
	if !s.delegationPullMu.TryLock() {
		return
	}
	defer s.delegationPullMu.Unlock()
	rs := s.revocationsForDelegation()
	if rs == nil {
		return
	}
	_, _, sealID, cached, _ := s.agent.Snapshot()
	owner, known := s.resolveOwner(ctx, cached)
	if !known {
		return
	}
	since := rs.lastFetch()
	started := time.Now()
	url := fmt.Sprintf("%s/delegations/revoked?owner=%s&seal=0x%s&since=%d", strings.TrimRight(attestorURL, "/"), owner, sealID, since)
	ctx, cancel := context.WithTimeout(ctx, delegationPullTimeout)
	defer cancel()
	raw, err := attestorGet(ctx, attestorURL, url, delegationRevocationAnswer)
	if err != nil {
		logger.Logf("revocations: fetch failed: %v", err)
		return
	}
	var answer struct {
		RevokedIDs     []string `json:"revoked"`
		SessionCutoff  int64    `json:"session_cutoff"`
		OperatorCutoff int64    `json:"operator_cutoff"`
		OwnerSince     *int64   `json:"owner_since"`
		AsOf           *int64   `json:"as_of"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		logger.Logf("revocations: answer does not parse: %v", err)
		return
	}
	asOf := started.Unix()
	if answer.AsOf != nil && *answer.AsOf < asOf {
		asOf = *answer.AsOf
	}
	next := max(asOf-revocationOverlap, 0)
	if err := rs.merge(answer.RevokedIDs, answer.SessionCutoff, answer.OperatorCutoff, next); err != nil {
		logger.Logf("revocations: persist failed: %v", err)
	}
	if answer.OwnerSince != nil {
		s.SetOwnerSince(*answer.OwnerSince, true)
	} else {
		s.SetOwnerSince(0, false)
	}
	rs.pulled(time.Now())
	s.endDelegationHolds()
	logger.Logf("revocations: %d revoked id(s), session cutoff %d, operator cutoff %d, owner since %s, next pull since %d",
		len(answer.RevokedIDs), answer.SessionCutoff, answer.OperatorCutoff, ownerSinceShape(answer.OwnerSince), next)
}

func ownerSinceShape(since *int64) string {
	if since == nil {
		return "unknown"
	}
	return strconv.FormatInt(*since, 10)
}

func (s *Server) delegationsStale() bool {
	return s.revocationsForDelegation().stale(time.Now())
}

func (s *Server) refuseStaleDelegations(w http.ResponseWriter) bool {
	if !s.delegationsStale() {
		return false
	}
	s.pullDelegationsForStaleRequest()
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "revocations_stale"})
	return true
}

func (s *Server) revocationsForDelegation() *revocationState {
	s.mu.RLock()
	rs := s.revocations
	s.mu.RUnlock()
	return rs
}

func attestorGet(ctx context.Context, attestorURL, url string, limit int64) ([]byte, error) {
	client, err := attestorhttp.Client(attestorURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit || resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, attestorhttp.Excerpt(raw))
	}
	return raw, nil
}
