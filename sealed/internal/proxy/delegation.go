package proxy

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/delegation"
	"seal-verify/internal/eip712"
	"seal-verify/internal/logger"
)

const (
	DelegationRecordHeader    = "X-Delegation-Record"
	DelegationSignatureHeader = "X-Delegation-Signature"

	maxDelegationRecord = 8 << 10

	delegationLogEvery = time.Hour

	maxDelegationBearersPerRecord = 8
	maxDelegationBearers          = 4096
)

func (s *Server) delegationDomain() delegation.Domain {
	chainID, contract, _ := s.agent.ProofDomain()
	cid, err := strconv.ParseUint(chainID, 10, 64)
	if err != nil {
		return delegation.Domain{}
	}
	addr := common.HexToAddress(contract)
	if addr == (common.Address{}) {
		return delegation.Domain{}
	}
	return delegation.Domain{ChainID: cid, Contract: addr}
}

func (s *Server) agentSealAddress() common.Address {
	priv, _, _, _, _ := s.agent.Snapshot()
	key, err := crypto.ToECDSA(priv)
	if err != nil {
		return common.Address{}
	}
	return crypto.PubkeyToAddress(key.PublicKey)
}

func (s *Server) delegationRevoked(r *delegation.Record) bool {
	rs := s.revocationsForDelegation()
	return rs.blocked(r.ID.Hex(), r.Kind, r.IssuedAt)
}
func (s *Server) verifyDelegation(w http.ResponseWriter, r *http.Request, tag, sealID, owner string, signer common.Address, now int64) (signedBy, bool) {
	permission, delegable := delegation.TagPermission(tag)
	if !delegable {
		http.Error(w, "this route does not accept a delegation record", http.StatusForbidden)
		return signedBy{}, false
	}
	rawRec := r.Header.Get(DelegationRecordHeader)
	sigHex := r.Header.Get(DelegationSignatureHeader)
	if len(rawRec) > maxDelegationRecord {
		http.Error(w, "delegation record too large", http.StatusBadRequest)
		return signedBy{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(rawRec)
	if err != nil || len(raw) == 0 {
		http.Error(w, "X-Delegation-Record must be base64 of the record's JSON", http.StatusBadRequest)
		return signedBy{}, false
	}
	record, err := delegation.Parse(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return signedBy{}, false
	}
	sig, err := eip712.DecodeSignature(sigHex)
	if err != nil {
		http.Error(w, "X-Delegation-Signature must be 0x + 65-byte hex with recovery id 27/28 or 0/1", http.StatusBadRequest)
		return signedBy{}, false
	}
	domain := s.delegationDomain()
	if domain.Contract == (common.Address{}) {
		http.Error(w, "delegation domain unknown: agent not bootstrapped on chain", http.StatusServiceUnavailable)
		return signedBy{}, false
	}
	revoked := func(id string) bool {
		return s.delegationRevoked(record)
	}
	if verdict := delegation.VerifySignature(record, sig, domain); verdict != delegation.VerdictAllow {
		http.Error(w, "delegation refused: "+verdict.String(), http.StatusUnauthorized)
		return signedBy{}, false
	}
	if s.refuseStaleDelegations(w) {
		return signedBy{}, false
	}
	verdict := delegation.CheckRules(
		record, signer, "0x"+sealID, s.agentSealAddress(),
		common.HexToAddress(owner), s.ownerSinceAtBoot(), permission, time.Unix(now, 0), revoked,
	)
	if verdict != delegation.VerdictAllow {
		http.Error(w, "delegation refused: "+verdict.String(), http.StatusUnauthorized)
		return signedBy{}, false
	}
	logger.AtMostEvery(record.ID.Hex(), delegationLogEvery, "proxy: %s served under a %s delegation record", tag, record.Kind)
	return signedBy{now: now, owner: owner, signer: signer.Hex(), delegation: record}, true
}

type delegationBearer struct {
	recordID   common.Hash
	kind       string
	owner      string
	issuedAt   int64
	expiresAt  int64
	ownerSince int64
	minted     uint64
}

func (s *Server) delegationBearerLive(now int64, b delegationBearer) bool {
	if b.expiresAt != 0 && b.expiresAt <= now {
		return false
	}
	if b.issuedAt < b.ownerSince {
		return false
	}
	return !s.delegationRevoked(&delegation.Record{ID: b.recordID, Kind: b.kind, IssuedAt: b.issuedAt, ExpiresAt: b.expiresAt})
}

func (s *Server) mintDelegationBearer(record *delegation.Record, owner string, now int64) string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	token := hex.EncodeToString(raw)
	s.delegationBearerMu.Lock()
	defer s.delegationBearerMu.Unlock()
	if s.delegationBearers == nil {
		s.delegationBearers = map[string]delegationBearer{}
	}
	s.delegationBearerSeq++
	for t, b := range s.delegationBearers {
		if !s.delegationBearerLive(now, b) {
			delete(s.delegationBearers, t)
		}
	}
	for s.countDelegationBearersLocked(record.ID) >= maxDelegationBearersPerRecord {
		s.dropOldestDelegationBearerLocked(&record.ID)
	}
	for len(s.delegationBearers) >= maxDelegationBearers {
		s.dropOldestDelegationBearerLocked(nil)
	}
	s.delegationBearers[token] = delegationBearer{
		recordID:   record.ID,
		kind:       record.Kind,
		owner:      owner,
		issuedAt:   record.IssuedAt,
		expiresAt:  record.ExpiresAt,
		ownerSince: s.ownerSinceAtBoot(),
		minted:     s.delegationBearerSeq,
	}
	return token
}

func (s *Server) countDelegationBearersLocked(id common.Hash) int {
	n := 0
	for _, b := range s.delegationBearers {
		if b.recordID == id {
			n++
		}
	}
	return n
}

func (s *Server) dropOldestDelegationBearerLocked(under *common.Hash) {
	var oldest string
	var oldestAt uint64
	found := false
	for t, b := range s.delegationBearers {
		if under != nil && b.recordID != *under {
			continue
		}
		if !found || b.minted < oldestAt {
			oldest, oldestAt, found = t, b.minted, true
		}
	}
	if found {
		delete(s.delegationBearers, oldest)
	}
}

func (s *Server) delegationBearerHeld(token string) bool {
	s.delegationBearerMu.Lock()
	defer s.delegationBearerMu.Unlock()
	_, ok := s.delegationBearers[token]
	return ok
}

func (s *Server) delegationBearerRecord(ctx context.Context, token string) *delegation.Record {
	s.delegationBearerMu.Lock()
	b, ok := s.delegationBearers[token]
	s.delegationBearerMu.Unlock()
	if !ok {
		return nil
	}
	now := time.Now().Unix()
	if !s.delegationBearerLive(now, b) {
		return nil
	}
	owner, ok := s.resolveOwner(ctx, b.owner)
	if !ok || !strings.EqualFold(owner, b.owner) {
		return nil
	}
	return &delegation.Record{ID: b.recordID, Kind: b.kind, IssuedAt: b.issuedAt, ExpiresAt: b.expiresAt}
}

func (s *Server) adapterOwnerToken(ctx context.Context) string {
	payload, err := s.getAdapter().AuthResponse(ctx)
	if err != nil {
		return ""
	}
	m, ok := payload.(map[string]any)
	if !ok {
		return ""
	}
	token, _ := m["token"].(string)
	return token
}
