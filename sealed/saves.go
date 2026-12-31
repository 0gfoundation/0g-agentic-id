package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"seal-verify/internal/chain"
	"seal-verify/internal/commit"
	"seal-verify/internal/config"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/report"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

const (
	commitsByAttestor = "attestor"
	upstreamCopyFile  = "upstream.json"
	upstreamNextFile  = "upstream-next.json"
	storedListsFile   = "stored-lists.json"
	floorTimeout      = 2 * time.Minute
	stopBeforeSave    = 4 * time.Second
	restartWait       = time.Second
	waitsLong         = 30 * time.Minute
	saysWithin        = 3 * time.Second
	lossShows         = 30 * time.Minute
	reportsAgain      = 30
	storedListsLimit  = 32 << 20
	untoldLossFile    = "untold-loss"
)

type saves struct {
	upload  *uploader.Uploader
	watch   *watcher.Watcher
	agent   *state.Agent
	record  *syncedStore
	commit  func(ctx context.Context, plaintexts map[string][]byte)
	sold    func() bool
	changed func()

	once  sync.Once
	hurry chan struct{}
}

var diskStays atomic.Bool

func newSaves(cfg *config.Bootstrap, idata framework.Framework, commitments bool, agent *state.Agent, res *chainBootstrapResult, agentSealPriv []byte, commits string, record *syncedStore, sold func() bool) (*saves, error) {
	upload, err := uploader.New(idata, agent, res.client, res.agentID,
		agentSealPriv, cfg.ChainRPC, cfg.FallbackIndexer)
	if err != nil {
		return nil, fmt.Errorf("init uploader: %w", err)
	}
	s := &saves{upload: upload, agent: agent, record: record, sold: sold, hurry: make(chan struct{})}
	if record != nil {
		upload.Remember(record.versions())
		upload.WasMadeFrom(record.madeFrom())
		upload.OnHandIn(record.handIn)
		upload.OnLanded(record.inSync)
		upload.OnOpen(record.setOpen)
		if record.isOpen() {
			upload.EarlierMayBeOpen()
		}
		upload.EverythingWasIn(record.home())
		upload.OnHome(record.setHome)
	}
	upload.KeepUpstreamIn(
		func() ([]byte, error) { return framework.ReadState(upstreamCopyFile) },
		func(b []byte) error { return framework.WriteState(upstreamCopyFile, b) })
	upload.KeepListsIn(
		func() ([]byte, error) { return framework.ReadStateUpTo(storedListsFile, storedListsLimit) },
		func(b []byte) error { return framework.WriteState(storedListsFile, b) })
	upload.CarryUpstreamIn(
		func() ([]byte, error) { return framework.ReadState(upstreamNextFile) },
		func(b []byte) error {
			if b == nil {
				return framework.RemoveState(upstreamNextFile)
			}
			return framework.WriteStateSync(upstreamNextFile, b)
		})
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

func (s *saves) watchFor(idata framework.Framework, agent *state.Agent, commit func(ctx context.Context, plaintexts map[string][]byte), changed func()) *watcher.Watcher {
	s.changed = changed
	s.commit = func(ctx context.Context, plaintexts map[string][]byte) {
		if !s.sold() {
			ctx, enough := s.untilStop(ctx)
			defer enough()
			commit(ctx, plaintexts)
			s.tell()
		}
	}
	s.watch = watcher.New(idata, agent, watcher.Config{
		OnDrift: func(plaintexts map[string][]byte, _ []string) { s.commit(context.Background(), plaintexts) },
	})
	return s.watch
}

func (s *saves) untilStop(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, enough := context.WithCancel(ctx)
	if s.upload.ThroughAttestor() {
		go func() {
			select {
			case <-s.hurry:
				enough()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, enough
}

func (s *saves) run(ctx context.Context, mgr stopManager, stops *stopHooks) {
	go s.watch.Run(ctx)
	go s.keep(ctx)
	stops.add(func(ctx context.Context) { s.stop(ctx, mgr) })
}

func (s *saves) keep(ctx context.Context) {
	looking, enough := context.WithCancel(ctx)
	defer enough()
	go func() {
		select {
		case <-s.hurry:
			enough()
		case <-looking.Done():
		}
	}()
	keepChain(ctx, s.watch,
		func(context.Context) (string, error) { return s.upload.Behind(looking) },
		func() bool {
			s.tell()
			return s.upload.Unsettled()
		}, s.commit)
}

func (s *saves) tell() {
	if currentStatus.SaveIssue(s.issue(time.Now())) && s.changed != nil {
		s.changed()
	}
}

func (s *saves) issue(now time.Time) string {
	if s.record != nil {
		if err := s.record.trouble(); err != nil {
			return fmt.Sprintf("the container's disk takes no note of what is saved (%v); after a crash the agent may start from its last save", err)
		}
	}
	if why := s.upload.Stays(); why != "" {
		return why
	}
	if !s.agent.HasChanges() {
		commitRetry.NothingWaits()
	}
	waited := commitRetry.Waited(now)
	switch {
	case waited >= 2*time.Hour:
		return fmt.Sprintf("the agent's latest changes have been waiting to be saved for %d hours: the attestor takes no more saves for now", int(waited.Hours()))
	case waited >= waitsLong:
		return "the agent's latest changes have been waiting to be saved for more than 30 minutes: the attestor takes no more saves for now"
	default:
		return ""
	}
}

func (s *saves) stop(ctx context.Context, mgr stopManager) {
	s.once.Do(func() { close(s.hurry) })
	mustSay := s.upload.ThroughAttestor() && !diskStays.Load()
	graceful := time.Duration(0)
	if mustSay {
		graceful = stopBeforeSave
	}
	stopAgent(ctx, s.watch, mgr, graceful)
	if s.sold() || !s.upload.ThroughAttestor() {
		return
	}
	var disk map[string][]byte
	if mustSay && (dataplane.ActiveV2() != nil || s.upload.HeldBack()) {
		disk = s.lastSave(ctx)
	}
	if ctx.Err() != nil {
		return
	}
	s.watch.Exclusive(func() {
		if disk == nil {
			disk = s.watch.Read(ctx)
		}
		word := s.upload.LastWord(disk)
		if currentStatus.LossUntold() {
			word.Stored = nil
		}
		s.sayNoMore(ctx, word)
	})
}

func (s *saves) sayNoMore(ctx context.Context, word uploader.LastWord) {
	for ctx.Err() == nil {
		err := s.upload.NoMore(ctx, word)
		if err == nil {
			return
		}
		logger.Logf("stop: the attestor does not know that nothing more is saved: %v", err)
		var answered *uploader.Answered
		if errors.As(err, &answered) {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(lastAgain):
		}
	}
}

func (s *saves) lastSave(ctx context.Context) (disk map[string][]byte) {
	if until, ok := ctx.Deadline(); ok {
		var enough context.CancelFunc
		ctx, enough = context.WithDeadline(ctx, until.Add(-min(time.Until(until)/10, saysWithin)))
		defer enough()
	}
	left := ""
	handInLast(ctx, s.watch, func(ctx context.Context, read func() map[string][]byte) error {
		err := s.upload.HandInLast(ctx, func() map[string][]byte {
			now := read()
			if ctx.Err() == nil {
				disk = now
			}
			return now
		})
		left = leftBehind(err, left)
		s.upload.SetLeft(left)
		return err
	})
	return disk
}

func untilHeard(report func() bool) {
	if report() {
		return
	}
	go func() {
		for range reportsAgain {
			time.Sleep(reportAgain)
			if report() {
				return
			}
		}
	}()
}

func tellStatus(attestorURL string, agentSealPriv []byte, sealID string, binding *report.Binding) bool {
	return currentStatus.Tell(func(level, message string) bool {
		return report.Status(attestorURL, agentSealPriv, sealID, level, message, binding)
	})
}

func noteWhatIsLost(words string, lastWord json.RawMessage, onChain []decryptedEntry) {
	lost := whatIsLost(words, lastWord, onChain)
	if lost == "" {
		kept, _ := framework.ReadState(untoldLossFile)
		lost = string(kept)
	} else if err := framework.WriteState(untoldLossFile, []byte(lost)); err != nil {
		logger.Logf("the loss is not kept on the disk: %v", err)
	}
	if lost != "" {
		logger.Logf("WARN %s", lost)
		currentStatus.Lost(lost, time.Now().Add(lossShows))
	}
}

func whatIsLost(words string, lastWord json.RawMessage, onChain []decryptedEntry) string {
	var word uploader.LastWord
	if words == "" || json.Unmarshal(lastWord, &word) != nil || len(word.Stored) == 0 {
		return words
	}
	hashes := map[string]string{}
	for _, e := range slices.Backward(onChain) {
		hashes[e.Role] = fmt.Sprintf("0x%x", e.DataHash)
	}
	roles := word.NotIn(hashes)
	if len(roles) == 0 {
		return ""
	}
	return strings.Join(roles, ", ") + ": " + words
}

func leftBehind(err error, before string) string {
	var later *uploader.Later
	outOfTime := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
	switch {
	case err == nil:
		return ""
	case errors.As(err, &later):
		return "the attestor took no more saves"
	case before != "" && outOfTime:
		return before
	case errors.Is(err, uploader.ErrUnsettled):
		return "the attestor did not say that it took the last save"
	case outOfTime:
		return "there was no time left"
	default:
		return storageOr(err, summarizeError(err))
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

func startRecord(sealID, owner string, agent *state.Agent, roles []framework.RoleSpec, known syncedRecord, client *chain.Client) *syncedStore {
	if known.SealID == "" {
		_ = framework.RemoveState(upstreamNextFile)
	}
	record := newSyncedStore(sealID, owner, known, func() uint64 {
		if client == nil {
			return 0
		}
		return client.Floor()
	})
	inSync := make(map[string]uploader.Version, len(roles))
	for _, r := range roles {
		e := agent.ChainEntry(r.Name)
		inSync[r.Name] = uploader.Version{Data: e.DataHash, Content: e.ContentHash}
	}
	record.allInSync(inSync)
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
	reportAgain = 10 * time.Second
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

func handInLast(ctx context.Context, w *watcher.Watcher, handIn func(context.Context, func() map[string][]byte) error) {
	if ctx.Err() != nil {
		return
	}
	w.Exclusive(func() {
		for {
			err := handIn(ctx, func() map[string][]byte { return w.Read(ctx) })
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
	var waits *uploader.Waiting
	if errors.As(err, &closed) || errors.As(err, &waits) {
		return false
	}
	if errors.Is(err, uploader.ErrUnsettled) || errors.Is(err, uploader.ErrStale) {
		return true
	}
	var later *uploader.Later
	if errors.As(err, &later) && later.Why != uploader.Running {
		until, ok := ctx.Deadline()
		return ok && time.Now().Add(later.After).Before(until)
	}
	var answered *uploader.Answered
	var refused *dataplane.Refused
	return errors.As(err, &later) || !errors.As(err, &answered) && !errors.As(err, &refused)
}
