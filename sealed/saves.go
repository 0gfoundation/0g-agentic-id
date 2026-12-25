package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"seal-verify/internal/chain"
	"seal-verify/internal/commit"
	"seal-verify/internal/config"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

const (
	commitsByAttestor = "attestor"
	floorTimeout      = 2 * time.Minute
	stopBeforeSave    = 4 * time.Second
)

type saves struct {
	upload *uploader.Uploader
	watch  *watcher.Watcher
	commit func(ctx context.Context, plaintexts map[string][]byte)
	sold   func() bool

	once  sync.Once
	hurry chan struct{}
}

func newSaves(cfg *config.Bootstrap, idata framework.Framework, commitments bool, agent *state.Agent, res *chainBootstrapResult, agentSealPriv []byte, commits string, record *syncedStore, sold func() bool) (*saves, error) {
	upload, err := uploader.New(idata, agent, res.client, res.agentID,
		agentSealPriv, cfg.ChainRPC, cfg.FallbackIndexer)
	if err != nil {
		return nil, fmt.Errorf("init uploader: %w", err)
	}
	s := &saves{upload: upload, sold: sold, hurry: make(chan struct{})}
	if record != nil {
		upload.OnHandIn(record.handIn)
		upload.OnLanded(record.set)
	}
	if commits == commitsByAttestor {
		upload.SetCommitter(&commit.Attestor{URL: cfg.AttestorURL, SealID: cfg.Attestation.SealID, Priv: agentSealPriv,
			Token: cfg.StatusBinding.Token, Chain: res.client, Hurry: s.hurry})
	}
	upload.SetAgentKEM(res.agentKEM)
	upload.SetHybridDataKeys(res.hybridDataKeys)
	upload.SetPlaintextCommitments(commitments)
	upload.SetCommitGate(func() error {
		if sold() {
			return errors.New("the agent now belongs to another owner; not committed")
		}
		return nil
	})
	return s, nil
}

func (s *saves) watchFor(idata framework.Framework, agent *state.Agent, commit func(ctx context.Context, plaintexts map[string][]byte)) *watcher.Watcher {
	s.commit = func(ctx context.Context, plaintexts map[string][]byte) {
		if !s.sold() {
			commit(ctx, plaintexts)
		}
	}
	s.watch = watcher.New(idata, agent, watcher.Config{
		OnDrift: func(plaintexts map[string][]byte, _ []string) { s.commit(context.Background(), plaintexts) },
	})
	return s.watch
}

func (s *saves) run(ctx context.Context, mgr stopManager, stops *stopHooks) {
	go s.watch.Run(ctx)
	go s.keep(ctx)
	stops.add(func(ctx context.Context) { s.stop(ctx, mgr) })
}

func (s *saves) keep(ctx context.Context) {
	keepChain(ctx, s.watch, s.upload.Behind, s.upload.Unsettled, s.commit)
}

func (s *saves) stop(ctx context.Context, mgr stopManager) {
	s.once.Do(func() { close(s.hurry) })
	last := s.upload.ThroughAttestor() && (dataplane.ActiveV2() != nil || s.upload.HeldBack())
	graceful := time.Duration(0)
	if last {
		graceful = stopBeforeSave
	}
	stopAgent(ctx, s.watch, mgr, graceful)
	if s.sold() {
		return
	}
	if last {
		handInLast(ctx, s.watch, s.upload.HandInLast)
	}
	if err := s.upload.NoMore(ctx); err != nil {
		logger.Logf("stop: the attestor does not know that nothing more is saved: %v", err)
	}
}

func unanswered(cfg *config.Bootstrap) {
	cause := transient(errors.New("the attestor gave no answer within the provision window"))
	if cfg.Trial {
		failTrial(cfg, "provisioning", cause)
		return
	}
	exitForRetry(cfg, "provisioning", cause)
}

func lastSeenBlock(sealID string) uint64 {
	if rec, ok := loadSynced(); ok && strings.EqualFold(rec.SealID, sealID) {
		return rec.Block
	}
	return 0
}

func startRecord(sealID, owner string, agent *state.Agent, roles []framework.RoleSpec, prev syncedRecord, kept []string, client *chain.Client) *syncedStore {
	record := newSyncedStore(sealID, owner, func() uint64 {
		if client == nil {
			return 0
		}
		return client.Floor()
	})
	record.stillHanded(prev, kept)
	inSync := make(map[string]string, len(roles))
	for _, r := range roles {
		inSync[r.Name] = agent.ChainEntry(r.Name).ContentHash
	}
	record.setAll(inSync)
	return record
}

func useStorage(raw []byte) error {
	if len(raw) == 0 {
		dataplane.UseV2(nil)
		logger.Logf("OK   storage: 0G Storage v1 (indexer)")
		return nil
	}
	v2, err := dataplane.ParseStorage(raw)
	if err != nil {
		return err
	}
	dataplane.UseV2(v2)
	logger.Logf("OK   storage: 0G Storage v2 through relayer %s (chain %d), account %s, %d more to read", v2.Relayer, v2.ChainID, v2.Write.Account, len(v2.Read))
	return nil
}

func storageOr(err error, otherwise string) string {
	var refused *dataplane.Refused
	if errors.As(err, &refused) {
		return refused.Error()
	}
	return otherwise
}

var (
	checkFirst  = 30 * time.Second
	checkAtMost = 30 * time.Minute
	checkOpen   = time.Minute
	lastAgain   = 2 * time.Second
)

func keepChain(ctx context.Context, w *watcher.Watcher, behind func(context.Context) (string, error), unsettled func() bool, commit func(context.Context, map[string][]byte)) {
	wait := checkFirst
	for {
		w.Exclusive(func() {
			why, err := behind(ctx)
			switch {
			case err != nil:
				logger.Logf("storage: cannot tell what is on chain: %v", err)
			case why != "":
				logger.Logf("storage: %s; committing", why)
				commit(ctx, w.Read(ctx))
			default:
				wait = checkAtMost
			}
		})
		for left := wait; left > 0; left -= checkOpen {
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(left, checkOpen)):
			}
			if unsettled() {
				break
			}
		}
		wait = min(2*wait, checkAtMost)
	}
}

func handInLast(ctx context.Context, w *watcher.Watcher, handIn func(context.Context, map[string][]byte) error) {
	if ctx.Err() != nil {
		return
	}
	w.Exclusive(func() {
		plaintexts := w.Read(ctx)
		for {
			err := handIn(ctx, plaintexts)
			if err == nil {
				return
			}
			logger.Logf("stop: the last save: %v", err)
			if ctx.Err() != nil || !worthAnotherTry(ctx, err) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(lastAgain):
			}
		}
	})
}

func worthAnotherTry(ctx context.Context, err error) bool {
	var closed *uploader.Closed
	if errors.As(err, &closed) {
		return false
	}
	if errors.Is(err, uploader.ErrUnsettled) || errors.Is(err, uploader.ErrStale) {
		return true
	}
	var later *uploader.Later
	if errors.As(err, &later) && later.Why != "commit_running" {
		until, ok := ctx.Deadline()
		return ok && time.Now().Add(later.After).Before(until)
	}
	var answered *uploader.Answered
	var refused *dataplane.Refused
	return errors.As(err, &later) || !errors.As(err, &answered) && !errors.As(err, &refused)
}
