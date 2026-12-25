package main

// What this container last had in sync with the chain, per role, kept on its
// own disk (framework.StateDir: root-only, never handed to the agent). It
// lets the next boot of the same container tell an edit the agent made after
// its last commit, which a stop or a crash cut off before the watcher
// committed it, from a change on chain: bootstrap keeps the first and
// restores the second (framework.UncommittedKeeper, startAgent Phase A).
//
// The record is rewritten after every boot's restore and after every
// confirmed commit (state.Agent.SetChainUploadHook); a role the boot restores
// from chain leaves it before the restore begins (forgetSynced). A reset
// starts a new container without it, so its boot restores the chain version
// as before.

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
)

// syncedStateFile is the record's file name under framework.StateDir.
const syncedStateFile = "synced.json"

// syncedRecord is the record. SealID and Owner say whose state it describes:
// a record written for another agent, or for the owner before a transfer,
// keeps nothing.
type syncedRecord struct {
	SealID string `json:"seal_id"`
	Owner  string `json:"owner"`
	// Roles maps a role to the content hash (state.DimEntry.ContentHash)
	// the container last had in sync with the chain.
	Roles  map[string]string   `json:"roles"`
	Handed map[string][]string `json:"handed,omitempty"`
	Block  uint64              `json:"block,omitempty"`
}

const mostHanded = 200

// loadSynced reads the record. ok is false when there is none or it cannot
// be read; the boot then restores the chain version of every role.
func loadSynced() (rec syncedRecord, ok bool) {
	b, err := framework.ReadState(syncedStateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return syncedRecord{}, false
	}
	if err != nil {
		logger.Logf("synced: read the record: %v; every role is restored from chain", err)
		return syncedRecord{}, false
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		logger.Logf("synced: parse the record: %v; every role is restored from chain", err)
		return syncedRecord{}, false
	}
	return rec, true
}

// keepsUncommitted reports whether bootstrap leaves a role's disk content in
// place instead of restoring the chain version over it: the record is this
// agent's under the same owner, the role's chain version is still the one
// the container last had in sync or handed in, and the disk differs from it. diskHash ""
// means the disk could not be read, and the chain version is restored.
func keepsUncommitted(rec syncedRecord, ok bool, sealID, owner, role, chainHash, diskHash string) bool {
	if !ok || owner == "" || !strings.EqualFold(rec.SealID, sealID) || !strings.EqualFold(rec.Owner, owner) {
		return false
	}
	synced, has := rec.Roles[role]
	ours := has && synced == chainHash || slices.Contains(rec.Handed[role], chainHash)
	return ours && diskHash != "" && diskHash != chainHash
}

// forgetSynced writes rec without roles. A boot drops each role it restores
// from chain before it restores it, so a boot that dies part-way through a
// restore leaves the next one no record that would keep the partial copy:
// that boot restores the role again.
func forgetSynced(rec syncedRecord, roles []string) {
	changed := false
	for _, role := range roles {
		_, synced := rec.Roles[role]
		_, handed := rec.Handed[role]
		if synced || handed {
			delete(rec.Roles, role)
			delete(rec.Handed, role)
			changed = true
		}
	}
	if !changed {
		return
	}
	b, err := json.Marshal(&rec)
	if err == nil {
		err = framework.WriteState(syncedStateFile, b)
	}
	if err != nil {
		logger.Logf("synced: write the record: %v", err)
	}
}

// diskContentHash is the content hash the watcher would compute for role
// from the disk now, or "" when the disk cannot be read for it.
func diskContentHash(ctx context.Context, idata framework.Framework, role string) string {
	b, err := idata.EvolutionFor(ctx, role)
	if err != nil {
		logger.Logf("synced: EvolutionFor[%s]: %v; the role is restored from chain", role, err)
		return ""
	}
	return sha256Hex(b)
}

// shortHex is the first 8 hex digits of h, as the watcher's tick lines show
// a content hash; "(none)" for "".
func shortHex(h string) string {
	if h == "" {
		return "(none)"
	}
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// syncedStore is the record in memory, written through on every change. block
// is the oldest block this container still reads the chain at.
type syncedStore struct {
	mu    sync.Mutex
	rec   syncedRecord
	block func() uint64
}

// newSyncedStore starts a record for this agent and owner.
func newSyncedStore(sealID, owner string, block func() uint64) *syncedStore {
	return &syncedStore{rec: syncedRecord{SealID: sealID, Owner: owner, Roles: map[string]string{}, Handed: map[string][]string{}}, block: block}
}

// set records role's content hash as the one in sync with the chain and
// writes the record. A failed write leaves the previous file; its entries
// then match the chain no more, so the next boot restores from chain.
func (s *syncedStore) set(role, contentHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChainLocked(role, contentHash)
	s.saveLocked()
}

func (s *syncedStore) onChainLocked(role, contentHash string) {
	s.rec.Roles[role] = contentHash
	if i := slices.Index(s.rec.Handed[role], contentHash); i >= 0 {
		if s.rec.Handed[role] = s.rec.Handed[role][i+1:]; len(s.rec.Handed[role]) == 0 {
			delete(s.rec.Handed, role)
		}
	}
}

func (s *syncedStore) handIn(contentHashes map[string]string) (undo func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	added := map[string]string{}
	for role, h := range contentHashes {
		list := s.rec.Handed[role]
		if len(list) > 0 && list[len(list)-1] == h {
			continue
		}
		added[role] = h
		list = append(list, h)
		s.rec.Handed[role] = list[max(0, len(list)-mostHanded):]
	}
	s.saveLocked()
	return func() { s.takeBack(added) }
}

func (s *syncedStore) takeBack(contentHashes map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for role, h := range contentHashes {
		list := s.rec.Handed[role]
		for i := len(list) - 1; i >= 0; i-- {
			if list[i] == h {
				list = slices.Delete(list, i, i+1)
				break
			}
		}
		if s.rec.Handed[role] = list; len(list) == 0 {
			delete(s.rec.Handed, role)
		}
	}
	s.saveLocked()
}

func (s *syncedStore) stillHanded(rec syncedRecord, roles []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, role := range roles {
		if list := rec.Handed[role]; len(list) > 0 {
			s.rec.Handed[role] = slices.Clone(list)
		}
	}
}

// setAll records every role at once (after a boot's restore) and writes the
// record.
func (s *syncedStore) setAll(roles map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for role, h := range roles {
		s.onChainLocked(role, h)
	}
	s.saveLocked()
}

func (s *syncedStore) saveLocked() {
	if s.block != nil {
		s.rec.Block = s.block()
	}
	b, err := json.Marshal(&s.rec)
	if err == nil {
		err = framework.WriteState(syncedStateFile, b)
	}
	if err != nil {
		logger.Logf("synced: write the record: %v", err)
	}
}
