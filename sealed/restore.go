package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
	"seal-verify/internal/privsep"
	"seal-verify/internal/state"
)

const (
	filesAtOnce = 8
	bytesAtOnce = 64 << 20
	notOnChain  = ""
)

var (
	restoreIdle  = 5 * time.Minute
	trialRestore = 17 * time.Minute
)

func trialEnds(trial bool, started time.Time) (context.Context, context.CancelFunc) {
	if !trial {
		return context.WithCancel(context.Background())
	}
	return context.WithDeadlineCause(context.Background(), started.Add(trialRestore),
		errors.New("the agent's data did not come within the time a new version of sealed has to start; the next try goes on from here"))
}

// decryptedEntry is one iData chain entry: role tag, dataHash, the role-level
// data_key and where its blob is. The blob is downloaded and decrypted by
// read, when the boot needs it.
//
// DataKey + At are retained because manifest-shape roles need them
// to fetch child entry blobs from 0g-storage with the same crypto key
// the parent manifest was sealed under.
type decryptedEntry struct {
	Role      string
	DataHash  [32]byte
	Plaintext []byte
	DataKey   []byte
	At        dataplane.Location
	unread    bool
	ahead     *readAhead
}

// storageDescription is the JSON wrapper inside dataDescription that points
// to the encrypted blob in 0g-storage and tags this entry's role.
type storageDescription struct {
	Role       string            `json:"role"`
	StoragePtr dataplane.Pointer `json:"storage_ptr"`
}

// openEntry resolves dataDescription -> indexer + role and opens the data_key
// (dataplane.OpenDataKey).
func openEntry(idx int, d chain.IntelligentData, sealedKey, agentSealPriv []byte, agentKEM *hybridkem.Key, fallbackIndexer string) (decryptedEntry, error) {
	var desc storageDescription
	if err := json.Unmarshal([]byte(d.DataDescription), &desc); err != nil {
		return decryptedEntry{}, fmt.Errorf("parse dataDescription: %w", err)
	}
	at := desc.StoragePtr.Location(fallbackIndexer)
	if at.Indexer == "" && !at.V2 {
		return decryptedEntry{}, errors.New("no indexer (description.storage_ptr.indexer empty and no fallback)")
	}
	where := "indexer=" + at.Indexer
	if at.V2 {
		where = "storage=" + desc.StoragePtr.Storage
	}
	logger.Logf("bootstrap[%d] data=0x%x role=%q %s", idx, d.DataHash, desc.Role, where)
	dataKey, err := dataplane.OpenDataKey(sealedKey, agentSealPriv, agentKEM)
	if err != nil {
		return decryptedEntry{}, fmt.Errorf("open sealedKey: %w", err)
	}
	return decryptedEntry{Role: desc.Role, DataHash: d.DataHash, DataKey: dataKey, At: at, unread: true}, nil
}

func (e *decryptedEntry) root() string { return "0x" + hex.EncodeToString(e.DataHash[:]) }

func (e *decryptedEntry) read(ctx context.Context) error {
	if !e.unread {
		return nil
	}
	plaintext, err := e.fetch(ctx, e.Role, e.root())
	if err != nil {
		return err
	}
	logger.Logf("OK   role %q read (%d bytes)", e.Role, len(plaintext))
	e.Plaintext, e.unread = plaintext, false
	return nil
}

func (e *decryptedEntry) fetch(ctx context.Context, what, root string) ([]byte, error) {
	if content, err, was := e.ahead.take(ctx, root); was {
		return content, err
	}
	return fetch(ctx, what, root, e.DataKey, e.At)
}

func fetch(ctx context.Context, what, root string, dataKey []byte, at dataplane.Location) ([]byte, error) {
	blob, err := dataplane.Download(ctx, root, at)
	if err != nil {
		// Storage is outside this sealed version (layered.go).
		if dataplane.NotThere(err) {
			return nil, transient(fmt.Errorf("%s is gone from the storage: %w", what, err))
		}
		return nil, transient(fmt.Errorf("download %s: %w", what, err))
	}
	plaintext, err := dataplane.Decrypt(blob, dataKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", what, err)
	}
	return plaintext, nil
}

// contentHash is the content hash the watcher computes for the entry's
// content. A manifest from 0g-storage carries filled StoragePtr fields, but
// EvolutionFor produces the empty-ptr form (push_manifest.go), so it is
// hashed without them.
func (e *decryptedEntry) contentHash(shape framework.Shape) (string, error) {
	if shape != framework.DirectoryManifest || len(e.Plaintext) == 0 {
		return sha256Hex(e.Plaintext), nil
	}
	stripped, err := manifest.StripStoragePtrs(e.Plaintext)
	if err != nil {
		return "", fmt.Errorf("normalize manifest contentHash for %s: %w", e.Role, err)
	}
	return sha256Hex(stripped), nil
}

// findEntry returns the entry with the matching role, or nil if absent.
// Caller is expected to have validated presence beforehand.
func findEntry(entries []decryptedEntry, role string) *decryptedEntry {
	for i := range entries {
		if entries[i].Role == role {
			return &entries[i]
		}
	}
	return nil
}

func untilIdle(parent context.Context, limit time.Duration) (ctx context.Context, goesOn, rests, stop func()) {
	ctx, end := context.WithCancelCause(parent)
	t := time.AfterFunc(limit, func() {
		end(fmt.Errorf("nothing has come from the storage for %s", limit))
	})
	return ctx, func() { t.Reset(limit) }, func() { t.Stop() }, func() {
		t.Stop()
		end(nil)
	}
}

// restoreRoles is Phase A and B of startAgent: it brings the disk to what the
// chain has of every declared role and seeds agent's chain snapshot. A role
// whose version on chain this container's disk has taken in before
// (synced.go) is left as it is on the disk, unread; so is one whose disk is
// what the chain has. It returns this container's own record, without the
// roles it restored; own says whether there is one.
func restoreRoles(ctx context.Context, adapter framework.Framework, idata framework.Framework, agent *state.Agent, res *chainBootstrapResult, sealID string) (rec syncedRecord, own bool, err error) {
	ctx, goesOn, rests, stop := untilIdle(ctx, restoreIdle)
	defer stop()
	for i := range res.entries {
		reads := res.entries[i].ahead
		reads.tells(goesOn)
		defer reads.tells(nil)
	}
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = transient(fmt.Errorf("%w (%w)", context.Cause(ctx), err))
		}
	}()
	keeper, _ := any(adapter).(framework.UncommittedKeeper)
	if keeper != nil {
		rec, own = ownRecord(sealID, res.owner)
	}
	roles := adapter.Roles()

	// Phase A
	type restore struct {
		role  framework.RoleSpec
		entry *decryptedEntry
		disk  []byte
	}
	var restores []restore
	for _, r := range roles {
		entry := findEntry(res.entries, r.Name)
		if entry == nil {
			continue
		}
		if keeper == nil || !keeper.KeepsUncommitted(r.Name) {
			restores = append(restores, restore{role: r, entry: entry})
			continue
		}
		rests()
		disk, onDisk, derr := diskContent(ctx, idata, r.Name)
		goesOn()
		if derr != nil {
			logger.Logf("iData %s: read the disk: %v", r.Name, derr)
		}
		content, known := rec.contentOf(r.Name, entry.root())
		if !known {
			synced, had := rec.Roles[r.Name]
			had = had && onDisk != ""
			entry.At.Brief = had
			err := entry.read(ctx)
			switch {
			case err == nil:
				if content, err = entry.contentHash(r.Shape); err != nil {
					return rec, own, err
				}
				known = had && synced == content
			case had && ctx.Err() == nil && (dataplane.NotThere(err) || !entry.At.V2):
				logger.Logf("iData %s: what the chain has cannot be read any more (%v); this container has the role, and its disk stays", r.Name, err)
				known = true
			default:
				return rec, own, err
			}
			goesOn()
		}
		legible := onDisk != "" || errors.Is(derr, privsep.ErrTooLarge) || errors.Is(derr, privsep.ErrBusy)
		if known && legible || onDisk != "" && onDisk == content {
			if r.Shape == framework.DirectoryManifest {
				if err := adapter.Restore(ctx, r.Name, nil); err != nil {
					return rec, own, fmt.Errorf("restore %s: %w", r.Name, err)
				}
			}
			if onDisk == content {
				logger.Logf("iData %s: the disk is what the chain has (%s); it stays", r.Name, shortHex(content))
			} else {
				logger.Logf("iData %s: keeping the agent's edits made after its last commit (disk %s, chain %s); the watcher commits them", r.Name, shortHex(onDisk), shortHex(content))
			}
			agent.SeedChainSnapshot(r.Name, content, entry.root())
			continue
		}
		restores = append(restores, restore{role: r, entry: entry, disk: disk})
	}
	// What is restored from chain leaves the record first (synced.go).
	if own && len(restores) > 0 {
		_ = framework.RemoveState(upstreamNextFile)
		names := make([]string, len(restores))
		for i, x := range restores {
			names[i] = x.role.Name
		}
		forgetSynced(rec, names)
	}
	for _, x := range restores {
		r, entry := x.role, x.entry
		if err := entry.read(ctx); err != nil {
			return rec, own, err
		}
		content, err := entry.contentHash(r.Shape)
		if err != nil {
			return rec, own, err
		}
		if err := adapter.Restore(ctx, r.Name, entry.Plaintext); err != nil {
			return rec, own, fmt.Errorf("restore %s: %w", r.Name, err)
		}
		if r.Shape == framework.DirectoryManifest && len(entry.Plaintext) > 0 {
			if err := restoreManifestEntries(ctx, adapter, entry, x.disk, goesOn); err != nil {
				return rec, own, fmt.Errorf("restore manifest entries for %s: %w", r.Name, err)
			}
		}
		agent.SeedChainSnapshot(r.Name, content, entry.root())
	}

	// Phase B
	for _, r := range roles {
		if findEntry(res.entries, r.Name) != nil {
			continue
		}
		if err := adapter.Restore(ctx, r.Name, nil); err != nil {
			return rec, own, fmt.Errorf("restore %s (defaults): %w", r.Name, err)
		}
		content := sha256Hex(adapter.Defaults(r.Name))
		if synced, had := rec.Roles[r.Name]; had && synced == notOnChain {
			content = notOnChain
		}
		agent.SeedChainSnapshot(r.Name, content, "")
		logger.Logf("iData entry %q absent on chain — Restored to defaults; will appear on chain when disk diverges", r.Name)
	}
	return rec, own, nil
}

// restoreManifestEntries fetches each child blob a manifest role's plaintext
// references, several at once, and feeds it to adapter.RestoreEntry, one at a
// time. An entry the disk has already (disk: the role as the watcher reads
// it) is left alone, so a boot that did not get to the end goes on where the
// one before it stopped.
//
// All child blobs share the parent role's data_key (manifest mode reuses
// one key across the role's blob set). The location is the one resolved
// for the parent entry — manifest child entries don't carry per-entry
// indexer overrides.
func restoreManifestEntries(ctx context.Context, adapter framework.Framework, role *decryptedEntry, disk []byte, goesOn func()) error {
	m, err := manifest.Unmarshal(role.Plaintext)
	if err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	have := hashesIn(disk)
	room := semaphore.NewWeighted(bytesAtOnce)
	files, reading := errgroup.WithContext(ctx)
	files.SetLimit(atOnce(role.At))
	var writing sync.Mutex
	for _, entry := range m.Entries {
		if hash, ok := have[entry.Path]; ok && hash == entry.ContentHash {
			continue
		}
		size := min(max(int64(entry.Size), int64(entry.StoragePtr.Size), 1), bytesAtOnce)
		if room.Acquire(reading, size) != nil {
			break
		}
		files.Go(func() error {
			defer room.Release(size)
			pt, err := loadManifestEntry(reading, entry, role)
			if err != nil {
				return err
			}
			writing.Lock()
			defer writing.Unlock()
			if err := adapter.RestoreEntry(reading, role.Role, entry.Path, pt); err != nil {
				return fmt.Errorf("RestoreEntry %q: %w", entry.Path, err)
			}
			goesOn()
			return nil
		})
	}
	if err := files.Wait(); err != nil {
		return err
	}
	return ctx.Err()
}

func hashesIn(disk []byte) map[string]string {
	hashes := map[string]string{}
	if m, err := manifest.Unmarshal(disk); err == nil {
		for _, e := range m.Entries {
			hashes[e.Path] = e.ContentHash
		}
	}
	return hashes
}

func loadManifestEntry(ctx context.Context, entry manifest.Entry, role *decryptedEntry) ([]byte, error) {
	if entry.StoragePtr.RootHash == "" {
		return nil, fmt.Errorf("entry %q has empty storage_ptr.root_hash", entry.Path)
	}
	return role.fetch(ctx, fmt.Sprintf("entry %q", entry.Path), entry.StoragePtr.RootHash)
}
