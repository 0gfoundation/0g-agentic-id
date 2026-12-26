package main

// What this container last had in sync with the chain, per role, kept on its
// own disk (framework.StateDir: root-only, never handed to the agent). It
// lets the next boot of the same container tell an edit the agent made after
// its last commit, which a stop or a crash cut off before the watcher
// committed it, from a change on chain: bootstrap keeps the first and
// restores the second (framework.UncommittedKeeper, restoreRoles).
//
// Versions names every version of a role the disk has taken in (read from
// the chain, or handed in from this disk) by its data hash: a boot that finds
// one of them on chain leaves the disk alone and reads nothing. The record is
// written before a commit is handed in, after every confirmed one and after
// every boot's restore; a role the boot restores from chain leaves it before
// the restore begins (forgetSynced). A reset starts a new container without
// it, so its boot restores the chain version.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"

	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/uploader"
)

// syncedStateFile is the record's file name under framework.StateDir.
const syncedStateFile = "synced.json"

const (
	recordBlock  = 64 << 10
	mostHandedIn = 4
)

// syncedRecord is the record. SealID and Owner say whose state it describes:
// a record written for another agent, or for the owner before a transfer,
// keeps nothing.
type syncedRecord struct {
	SealID string `json:"seal_id"`
	Owner  string `json:"owner"`
	// Roles maps a role to the content hash (state.DimEntry.ContentHash)
	// the container last had in sync with the chain.
	Roles    map[string]string             `json:"roles"`
	Versions map[string][]uploader.Version `json:"versions,omitempty"`
	Block    uint64                        `json:"block,omitempty"`
	Open     bool                          `json:"open,omitempty"`
	HandedIn []uploader.HandedIn           `json:"handed_in,omitempty"`
	Home     string                        `json:"home,omitempty"`
}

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

func ownRecord(sealID, owner string) (rec syncedRecord, ok bool) {
	rec, ok = loadSynced()
	if !ok || owner == "" || !strings.EqualFold(rec.SealID, sealID) || !strings.EqualFold(rec.Owner, owner) {
		return syncedRecord{}, false
	}
	return rec, true
}

func (rec syncedRecord) contentOf(role, dataHash string) (content string, ok bool) {
	i := slices.IndexFunc(rec.Versions[role], func(v uploader.Version) bool { return v.Data == dataHash })
	if i < 0 {
		return "", false
	}
	return rec.Versions[role][i].Content, true
}

// forgetSynced writes rec without roles. A boot drops each role it restores
// from chain before it restores it, so a boot that dies part-way through a
// restore leaves the next one no record that would keep the partial copy:
// that boot restores the role again.
func forgetSynced(rec syncedRecord, roles []string) {
	changed := false
	for _, role := range roles {
		_, synced := rec.Roles[role]
		_, known := rec.Versions[role]
		if synced || known {
			delete(rec.Roles, role)
			delete(rec.Versions, role)
			changed = true
		}
	}
	if !changed {
		return
	}
	if err := writeRecord(rec); err != nil {
		logger.Logf("synced: write the record: %v", err)
	}
}

var writeState = framework.WriteStateSync

func writeRecord(rec syncedRecord) error {
	b, err := json.Marshal(&rec)
	if err != nil {
		return err
	}
	err = writeState(syncedStateFile, append(b, bytes.Repeat([]byte{' '}, recordBlock-len(b)%recordBlock)...))
	if err == nil {
		return nil
	}
	if again := framework.OverwriteState(syncedStateFile, b, ' '); again != nil {
		return fmt.Errorf("%w; in place: %v", err, again)
	}
	return nil
}

// diskContent is the plaintext the watcher would hash for role from the disk
// now, and its content hash.
func diskContent(ctx context.Context, idata framework.Framework, role string) (plaintext []byte, hash string, err error) {
	if plaintext, err = idata.EvolutionFor(ctx, role); err != nil {
		return nil, "", err
	}
	return plaintext, sha256Hex(plaintext), nil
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
	mu     sync.Mutex
	rec    syncedRecord
	block  func() uint64
	failed error
}

// newSyncedStore starts a record for this agent and owner, with what an
// earlier boot of this container knew.
func newSyncedStore(sealID, owner string, known syncedRecord, block func() uint64) *syncedStore {
	versions := map[string][]uploader.Version{}
	for role, list := range known.Versions {
		versions[role] = slices.Clone(list)
	}
	return &syncedStore{rec: syncedRecord{SealID: sealID, Owner: owner, Roles: map[string]string{}, Versions: versions, Open: known.Open, HandedIn: known.HandedIn, Home: known.Home}, block: block}
}

// inSync records role's version as the one in sync with the chain and writes
// the record.
func (s *syncedStore) inSync(role string, v uploader.Version) {
	s.allInSync(map[string]uploader.Version{role: v})
}

// allInSync records every role at once (after a boot's restore) and writes
// the record.
func (s *syncedStore) allInSync(roles map[string]uploader.Version) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for role, v := range roles {
		s.rec.Roles[role] = v.Content
		s.knowLocked(role, v)
	}
	s.saveLocked()
}

func (s *syncedStore) handIn(h uploader.HandedIn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for role, v := range h.Changes {
		s.knowLocked(role, v)
	}
	s.openLocked(true, append(slices.Clone(s.rec.HandedIn), h))
	s.saveLocked()
}

func (s *syncedStore) setOpen(open bool, may []uploader.HandedIn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	was, had := s.rec.Open, s.rec.HandedIn
	s.openLocked(open, may)
	same := func(a, b uploader.HandedIn) bool { return a.Version == b.Version }
	if was != open || !slices.EqualFunc(had, s.rec.HandedIn, same) {
		s.saveLocked()
	}
}

func (s *syncedStore) openLocked(open bool, may []uploader.HandedIn) {
	s.rec.Open, s.rec.HandedIn = open, may[max(0, len(may)-mostHandedIn):]
}

func (s *syncedStore) isOpen() (open bool, may []uploader.HandedIn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Open, s.rec.HandedIn
}

func (s *syncedStore) setHome(account string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rec.Home != account {
		s.rec.Home = account
		s.saveLocked()
	}
}

func (s *syncedStore) home() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Home
}

func (s *syncedStore) knowLocked(role string, v uploader.Version) {
	if v.Data == "" {
		return
	}
	list := slices.DeleteFunc(s.rec.Versions[role], func(had uploader.Version) bool { return had.Data == v.Data })
	list = append(list, v)
	s.rec.Versions[role] = list[max(0, len(list)-uploader.MostVersions):]
}

func (s *syncedStore) versions() map[string][]uploader.Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := maps.Clone(s.rec.Versions)
	for role, list := range out {
		out[role] = slices.Clone(list)
	}
	return out
}

func (s *syncedStore) saveLocked() {
	if s.block != nil {
		s.rec.Block = s.block()
	}
	err := writeRecord(s.rec)
	if err != nil && s.failed == nil {
		logger.Logf("synced: write the record: %v", err)
	}
	s.failed = err
}

func (s *syncedStore) trouble() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		s.saveLocked()
	}
	return s.failed
}
