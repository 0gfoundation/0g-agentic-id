package merge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
	"seal-verify/internal/privsep"
	"seal-verify/internal/uploader"
)

// Chain is the chain reads a merge makes (*chain.Client).
type Chain interface {
	MergeAllowed(ctx context.Context, gate common.Address, cloneAgentID *big.Int) (*big.Int, bool, error)
	IntelligentDatasOf(ctx context.Context, agentID *big.Int) ([]chain.IntelligentData, error)
	SealedKeysOf(ctx context.Context, tokenID *big.Int) (map[[32]byte][]byte, error)
	BlockNumber(ctx context.Context) (uint64, error)
	TokenExistsAt(ctx context.Context, tokenID *big.Int, block uint64) (bool, error)
	IntelligentDatasOfAt(ctx context.Context, agentID, block *big.Int) ([]chain.IntelligentData, error)
	SealedKeysListAt(ctx context.Context, tokenID, block *big.Int) ([][]byte, error)
	// HasPendingTx: addr has a transaction the node holds unmined.
	HasPendingTx(ctx context.Context, addr common.Address) (bool, error)
	OwnerOf(ctx context.Context, agentID *big.Int) (common.Address, error)
}

// Blobs downloads one ciphertext from 0g-storage (dataplane.Download).
type Blobs func(ctx context.Context, root [32]byte, at dataplane.Location) ([]byte, error)

// Files is the adapter itself: the merged result is written through it
// (Restore, RestoreEntry, RemoveEntry), so each file lands where and as the
// framework's own restore puts it, owned by the agent; a rollback reads the
// files it replaces through it, unscrubbed.
type Files interface {
	framework.Framework
	framework.EntryRemover
}

// Deps is what a Service works with; main.go wires it.
type Deps struct {
	Chain    Chain
	Attestor Attestor
	Blobs    Blobs
	// CloneID is this agent's agentId.
	CloneID *big.Int
	// SealPriv is agent_seal_priv: it opens the data keys sealed to this
	// clone. It never leaves sealed.
	SealPriv []byte
	// AgentKEM is the agent's ML-KEM key, which opens hybrid data keys
	// together with SealPriv; nil without a post-quantum root.
	AgentKEM *hybridkem.Key
	// FallbackIndexer is used for a blob whose description names none.
	FallbackIndexer string
	// Committed is the clone's roles as the watcher commits them
	// (scrub.Wrap of the adapter): what "ours" is.
	Committed framework.Framework
	Files     Files
	Tasks     framework.TaskRunner
	// Exclusive runs f with the watcher's ticks held off (watcher.Exclusive).
	Exclusive func(f func())
	// Commit commits every role as it is on disk now, with up, in one update
	// transaction (uploader.ApplyWith over watcher.Read). It is called inside
	// Exclusive.
	Commit func(ctx context.Context, up *uploader.UpstreamCommit) error
	// Funds reads the seal wallet against the step a failed commit stopped
	// at (uploader.FundsFor). nil: a failure is judged by its error alone.
	Funds func(ctx context.Context, commitErr error) (uploader.WalletFunds, error)
	// PlanFunds plans the commit Commit would make now with up against the
	// seal wallet (uploader.PlanCommit + CommitFunds). Called inside
	// Exclusive. nil: no plan, the commit is tried.
	PlanFunds func(ctx context.Context, up *uploader.UpstreamCommit) (uploader.WalletFunds, uploader.CommitPlan, error)
	// Carry has the commits after this one carry up until the chain names
	// it (uploader.CarryUpstream): a commit whose outcome is unknown leaves
	// the merged files on disk, and the watcher's next commit of them names
	// the new record. nil: nothing is carried.
	Carry    func(up *uploader.UpstreamCommit)
	Attested bool
	// RestartHarness restarts the framework process (the harness reads its
	// persona only at start); Busy reports whether it is working now. nil
	// RestartHarness: a merged persona waits for the next start.
	RestartHarness func(ctx context.Context) error
	Busy           func(ctx context.Context) (bool, error)
	Stopping       <-chan struct{}
}

// ErrBusy is Start's answer while a merge runs.
var ErrBusy = errors.New("a merge is in progress")

// Tunables; vars so tests run quickly.
var (
	// pollEvery is how often the merge task is read.
	pollEvery = 10 * time.Second
	// pollGiveUp ends a merge whose task cannot be read for this long.
	pollGiveUp = 30 * time.Minute
	// commitRetries are the waits before each retry of a failed commit.
	commitRetries = []time.Duration{10 * time.Second, 30 * time.Second}
	// pullTimeout bounds the check, the pull and the staging together. The
	// task is waited for without a bound (it may wait for the owner), and
	// the commit runs as the watcher's does: each storage upload and chain
	// call bounds itself.
	pullTimeout = 30 * time.Minute
	// commitTimeout bounds the commit, every attempt and the waits between
	// them (its uploads and the update mined), so a transaction the node
	// dropped does not hold the merge — nor the watcher, which waits on the
	// commit (watcher.Exclusive) — for longer.
	commitTimeout = 20 * time.Minute
	// pendingWait is how long a failed commit waits for a transaction of
	// the seal wallet the node still holds, polling every pendingPoll.
	pendingWait = 3 * time.Minute
	pendingPoll = 10 * time.Second
	// planTimeout bounds planning the commit's cost.
	planTimeout = 2 * time.Minute
	// recoverReads chain reads, recoverPause apart, settle an apply a
	// previous sealed left.
	recoverReads = 3
	recoverPause = 5 * time.Second
	now          = time.Now
)

// ErrOwnerChanged is a commit refused because the agent belongs to another
// owner now (Deps.Commit returns it): no transaction was sent, and a retry
// is refused the same way.
var ErrOwnerChanged = errors.New("the agent now belongs to another owner; not committed")

// errChanged is a merge refused because a unit changed under it.
var errChanged = errors.New("the clone's files changed during the merge (the agent or its memory upkeep wrote them); run merge again")

// Service runs one upstream merge at a time and keeps the last one's
// status.
type Service struct {
	deps Deps

	mu      sync.Mutex
	last    persisted
	have    bool
	running bool
}

// New builds the service. Nothing runs at construction, so a merge the
// status file names as running was interrupted by a restart of sealed: it
// is marked failed, its task archived and every merge's files removed.
func New(deps Deps) *Service {
	s := &Service{deps: deps}
	rctx, cancel := context.WithTimeout(context.Background(), time.Duration(recoverReads)*(pendingWait+recoverPause+time.Minute))
	r := s.recoverApply(rctx)
	cancel()
	p, ok := loadStatus()
	if ok {
		s.last, s.have = p, true
		if st := p.Status; !st.State.Terminal() {
			s.last.Status.State = StateFailed
			s.last.Status.Reason = fmt.Sprintf("interrupted: sealed restarted while the merge was %s; run merge again", st.State)
			if r.note != "" {
				s.last.Status.Reason = fmt.Sprintf("interrupted: sealed restarted while the merge was %s, and %s; run merge again", st.State, r.note)
			}
			if r.persona != "" {
				s.last.Status.Reason += ". " + r.persona
			}
			if r.done != "" {
				s.last.Status.State, s.last.Status.Reason = StateCommitted, ""
				s.last.Status.Summary = strings.TrimSpace(s.last.Status.Summary + "\n\n" + r.done)
			}
			s.last.Status.UpdatedAt = now().Unix()
			saveStatus(s.last)
			logger.Logf("merge %s: interrupted by a restart of sealed (it was %s)", st.MergeID, st.State)
			if st.TaskID != "" && deps.Tasks != nil {
				go func(id string) {
					ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
					defer cancel()
					if err := deps.Tasks.ArchiveTask(ctx, id); err != nil {
						logger.Logf("merge: archive the interrupted merge task %s: %v", id, err)
					}
				}(st.TaskID)
			}
		}
	}
	if err := privsep.RemoveAll(PendingRoot); err != nil {
		logger.Logf("merge: remove %s: %v", PendingRoot, err)
	}
	if ok && deps.Tasks != nil && isMergeWorkspace(p.Workspace, deps.Tasks.TaskHome()) {
		if err := privsep.RemoveAll(p.Workspace); err != nil {
			logger.Logf("merge: remove %s: %v", p.Workspace, err)
		}
	}
	return s
}

// Start begins a merge and returns its first status; ErrBusy (with the
// running merge's status) while one runs.
func (s *Service) Start() (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return s.last.Status, ErrBusy
	}
	id, err := newID()
	if err != nil {
		return Status{}, err
	}
	t := now().Unix()
	l := newLayout(id, s.deps.Tasks.TaskHome())
	s.last = persisted{Status: Status{MergeID: id, State: StateChecking, StartedAt: t, UpdatedAt: t}, Workspace: l.workspace}
	s.have, s.running = true, true
	saveStatus(s.last)
	logger.Logf("merge %s: started by the owner", id)
	go s.run(id, l)
	return s.last.Status, nil
}

// Last returns the current or last merge's status; false when none ran.
func (s *Service) Last() (Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.Status, s.have
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Service) update(f func(*Status)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.last.Status)
	s.last.Status.UpdatedAt = now().Unix()
	saveStatus(s.last)
}

func (s *Service) setState(st State) {
	s.update(func(x *Status) { x.State = st })
	logger.Logf("merge %s: %s", s.mergeID(), st)
}

func (s *Service) mergeID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.Status.MergeID
}

// outcome is how a merge ended.
type outcome struct {
	state   State
	reason  string
	summary string
	// notDone is what the task's report lists as not done.
	notDone []string
	// deferred names the units the merge left for the owner.
	deferred []string
}

func failed(format string, args ...any) outcome {
	return outcome{state: StateFailed, reason: fmt.Sprintf(format, args...)}
}

// run runs one merge to its end, removes its files, and records the end.
func (s *Service) run(id string, l layout) {
	var out outcome
	func() {
		defer func() {
			if r := recover(); r != nil {
				out = failed("internal error: %v", r)
			}
		}()
		out = s.merge(context.Background(), id, l)
	}()
	for _, err := range removeMergeFiles(l, s.deps.Tasks.TaskHome()) {
		logger.Logf("merge %s: clean up: %v", id, err)
	}
	s.mu.Lock()
	st := &s.last.Status
	st.State, st.Reason = out.state, out.reason
	if out.summary != "" {
		st.Summary = out.summary
	}
	st.Deferred = out.deferred
	st.UpdatedAt = now().Unix()
	s.running = false
	saveStatus(s.last)
	s.mu.Unlock()
	if out.reason != "" {
		logger.Logf("merge %s: %s: %s", id, out.state, out.reason)
	} else {
		logger.Logf("merge %s: %s", id, out.state)
	}
}

// plan is a merge's units with what they need to be staged.
type plan struct {
	units  []Unit
	held   []string
	notes  []string
	theirs map[string]*opened
	base   map[string]*opened
	// unitBase is the base blob of a unit the last merge left for the
	// owner, by unitName, when it is not its role's base.
	unitBase map[string]*opened
	// origin is where each unit's base is, by unitName: what the record
	// keeps of a unit left for the owner.
	origin map[string]DeferredUnit
	// carry are units the last merge left for the owner that this one does
	// not plan (the clone's copy is over its size limit): they stay left.
	carry []DeferredUnit
	// upstreamOwner and cloneOwner are the two agents' owners when the
	// merge pulled (lowercase 0x hex): an upstream memory taken as it is
	// gets the upstream's owner as its trusted_by (inheritTrust).
	upstreamOwner, cloneOwner string
}

func (p *plan) counts() UnitCounts {
	var c UnitCounts
	for _, u := range p.units {
		if u.Case.ForAgent() {
			c.Agent++
		} else {
			c.Auto++
		}
	}
	return c
}

func (s *Service) merge(ctx context.Context, id string, l layout) outcome {
	d := s.deps
	outer := ctx
	ctx, cancel := context.WithTimeout(outer, pullTimeout)
	defer cancel()

	// ── check ──
	gate, err := d.Attestor.CloneGate(ctx)
	if err != nil {
		return failed("check: %v", err)
	}
	source, allowed, err := d.Chain.MergeAllowed(ctx, gate, d.CloneID)
	if err != nil {
		return failed("check: %v", err)
	}
	if source.Sign() == 0 {
		return failed("this agent has no recorded clone source (CloneGate.mergeAllowed)")
	}
	s.update(func(x *Status) { x.SourceAgentID = source.String() })
	if !allowed {
		return failed("merge not allowed: the clone policy of source agent %s does not let this clone's owner merge (CloneGate.mergeAllowed)", source)
	}

	// ── pull ──
	s.setState(StatePulling)
	tv, err := s.fetchTheirs(ctx, source)
	if err != nil {
		return failed("pull: %v", err)
	}
	rec, recAt, recNote, err := s.readRecord(ctx)
	if err != nil {
		return failed("pull: %v", err)
	}
	var notes []string
	if recNote != "" {
		notes = append(notes, recNote)
	}
	// The clone's iData at its mint, read once when needed: the base of a
	// clone never merged, and what tells its own record from its source's.
	var mint *mintIData
	var mintErr error
	mintOnce := func() (*mintIData, error) {
		if mint == nil && mintErr == nil {
			mint, mintErr = s.readMint(ctx)
		}
		return mint, mintErr
	}
	// A clone mints with a copy of every entry its source has, an upstream
	// record included: one its source carried (written by the source's own
	// merges, or put there to steer this clone's) is not this clone's. A
	// merge of this clone writes a record of its own: a new blob, naming the
	// clone. Without the mint's iData (a node that serves no history), only
	// a record naming this clone is used.
	if rec != nil {
		own := rec.CloneAgentID == d.CloneID.String()
		m, err := mintOnce()
		switch {
		case rec.CloneAgentID != "" && !own:
			notes = append(notes, fmt.Sprintf("The clone's upstream record was written for agent %s, not this clone, so the merge starts from the clone's data at its mint.", rec.CloneAgentID))
			rec = nil
		case err == nil && m.has(uploader.UpstreamRole, recAt):
			notes = append(notes, "The clone's upstream record came with it from its source at its mint and was not written by a merge of this clone, so the merge starts from the clone's data at its mint.")
			rec = nil
		case err != nil && !own:
			notes = append(notes, fmt.Sprintf("The clone's data at its mint could not be read (%v), so its upstream record, which names no clone, cannot be told from one copied from its source and is not used.", err))
			rec = nil
		}
	}
	if rec != nil && rec.SourceAgentID != source.String() {
		notes = append(notes, fmt.Sprintf("The clone's upstream record names agent %s, not its source %s, so the merge starts from the clone's data at its mint.", rec.SourceAgentID, source))
		rec = nil
	}
	if rec != nil && len(rec.Deferred) == 0 {
		if hashes, err := rec.Hashes(); err == nil && Digest(hashes) == Digest(tv.hashes) {
			return outcome{state: StateNothingNew, summary: fmt.Sprintf("the clone already has source agent %s's current version", source)}
		}
	}
	base := s.baseOf(ctx, rec, tv, mintOnce)
	if base.note != "" {
		notes = append(notes, base.note)
	}
	// Never merged, and the source's tracked roles are still what the clone
	// was minted with: nothing to take, and no record worth paying for.
	if rec == nil && base.known && base.fromMint && sameRefs(base.refs, tv.refs) {
		return outcome{state: StateNothingNew, summary: fmt.Sprintf("the clone still has source agent %s's version it was cloned with", source)}
	}
	p, err := s.plan(ctx, tv, base)
	if err != nil {
		if errors.Is(err, errChanged) {
			return failed("%v", err)
		}
		return failed("pull: %v", err)
	}
	if p.upstreamOwner, p.cloneOwner, err = s.owners(ctx, source); err != nil {
		return failed("pull: %v", err)
	}
	p.notes = append(notes, p.notes...)
	if len(p.held) > 0 {
		p.notes = append(p.notes, fmt.Sprintf("Not merged, the clone's copy being over its size limit: %s.", strings.Join(p.held, ", ")))
	}
	note := strings.Join(p.notes, " ")
	counts := p.counts()
	s.update(func(x *Status) { x.Units, x.Note = &counts, note })

	// ── merge ──
	summary := fmt.Sprintf("nothing in the persona, skills or memory needed merging; the upstream record now names source agent %s's current version", source)
	var keep map[string]bool
	if len(p.units) > 0 {
		if err := s.stage(ctx, id, source.String(), l, p, note); err != nil {
			if errors.Is(err, errChanged) {
				return failed("%v", err)
			}
			return failed("stage: %v", err)
		}
		taskID := "task-merge-" + id
		s.update(func(x *Status) { x.State, x.TaskID = StateMerging, taskID })
		logger.Logf("merge %s: merging (%d auto, %d for the agent; task %s)", id, counts.Auto, counts.Agent, taskID)
		err := d.Tasks.CreateTask(ctx, framework.TaskSpec{
			ID:           taskID,
			Title:        "Merge upstream agent " + source.String(),
			Workspace:    l.workspace,
			Instructions: taskInstructions,
			Prompt:       taskPrompt(source.String(), l, counts, note, p.upstreamOwner, p.cloneOwner),
			OutcomeTools: []string{"raise_question", "report_complete"},
			Metadata:     map[string]string{"kind": "upstream-merge", "merge_id": id},
			// The task reads the upstream's content: nothing of it may reach
			// the clone's memory except through this merge's apply.
			NoMemoryWrites: true,
		})
		if err != nil {
			return failed("create the merge task: %v", err)
		}
		out, ok := s.wait(outer, taskID)
		if !ok {
			return out
		}
		summary = out.summary
		var keepNote string
		keep, keepNote = s.deferredUnits(outer, l, p, out.notDone)
		if keepNote != "" {
			summary = strings.TrimSpace(summary + "\n\n" + keepNote)
		}
	}
	// The task may have waited days for the owner: the source's policy is
	// asked again before anything is written.
	cctx, ccancel := context.WithTimeout(outer, time.Minute)
	_, stillAllowed, err := d.Chain.MergeAllowed(cctx, gate, d.CloneID)
	ccancel()
	if err != nil {
		return failed("check before applying: %v", err)
	}
	if !stillAllowed {
		return failed("merge not allowed any more: the clone policy of source agent %s no longer lets this clone's owner merge (CloneGate.mergeAllowed); nothing was written", source)
	}
	deferred, deferredNames := p.left(keep)
	record, err := NewRecord(source, tv.items, tv.block, id, deferred).ForClone(d.CloneID).Commit()
	if err != nil {
		return failed("record: %v", err)
	}

	// ── apply ──
	s.setState(StateApplying)
	var res applied
	var applyErr error
	d.Exclusive(func() { res, applyErr = s.apply(outer, l, p, record, keep) })
	if applyErr != nil {
		if errors.Is(applyErr, errChanged) {
			return failed("%v", applyErr)
		}
		return failed("apply: %v", applyErr)
	}
	if res.persona {
		summary = strings.TrimSpace(summary + "\n\n" + s.takePersona(outer))
	}
	if len(deferredNames) > 0 {
		summary = strings.TrimSpace(summary + "\n\n" + fmt.Sprintf("Left for you, the clone's own version kept for now: %s. The next merge brings them back.", strings.Join(deferredNames, ", ")))
	}
	return outcome{state: StateCommitted, summary: summary, deferred: deferredNames}
}

// plan builds the three-way plan of every tracked role. A unit the last
// merge left for the owner is planned against the base it had then, so it
// comes back until it is decided; its role is planned even when the
// upstream did not change it since.
func (s *Service) plan(ctx context.Context, tv *theirsVersion, base baseVersion) (*plan, error) {
	p := &plan{theirs: map[string]*opened{}, base: map[string]*opened{}, unitBase: map[string]*opened{}, origin: map[string]DeferredUnit{}}
	blobs := map[[32]byte]*opened{} // the old base blobs of units planned again
	for _, role := range TrackedRoles {
		tRef := tv.refs[role]
		again := base.again[role]
		sides := RoleSides{Role: role, Base: map[string]string{}, Theirs: map[string]string{}}
		var bRef *roleRef
		sameAsTheirs := false
		// Where this role's units have their base, for the record.
		origin := DeferredUnit{Role: role, NoBase: true}
		switch {
		case !base.known:
			sides.BaseState = BaseMissing
		default:
			bRef = base.refs[role]
			switch {
			case bRef == nil && tRef == nil:
				if len(again) == 0 {
					continue // absent at base and now: the upstream did not change it
				}
				sides.BaseState, origin = BaseKnown, DeferredUnit{Role: role}
			case bRef == nil:
				sides.BaseState = BaseKnown // the role had nothing at base
				origin = DeferredUnit{Role: role}
			case tRef != nil && tRef.DataHash == bRef.DataHash:
				if len(again) == 0 {
					continue // the upstream did not change the role
				}
				// The base is theirs, read once theirs is open.
				sides.BaseState, sameAsTheirs = BaseKnown, true
				origin = DeferredUnit{Role: role, Base: hashHex(bRef.DataHash), Storage: storageOf(bRef.At)}
			case bRef.Key == nil && tRef == nil && !base.fromMint:
				sides.BaseState = BaseRemovedRole
			case bRef.Key == nil:
				sides.BaseState = BaseMissing
				p.notes = append(p.notes, fmt.Sprintf("%s has no base (its key is not available), so every %s unit that differs is for the agent.", role, role))
			default:
				o, err := s.open(ctx, bRef)
				if err != nil {
					sides.BaseState = BaseMissing
					p.notes = append(p.notes, fmt.Sprintf("%s has no base (%v), so every %s unit that differs is for the agent.", role, err, role))
					break
				}
				sides.Base, p.base[role] = o.units, o
				origin = DeferredUnit{Role: role, Base: hashHex(bRef.DataHash), Storage: storageOf(bRef.At)}
			}
		}
		if sides.BaseState == BaseRemovedRole {
			p.notes = append(p.notes, fmt.Sprintf("The upstream no longer has %s; nothing of it is changed unless the agent decides so.", role))
		}
		if tRef != nil {
			o, err := s.open(ctx, tRef)
			if err != nil {
				return nil, fmt.Errorf("source %s: %w", role, err)
			}
			sides.Theirs, p.theirs[role] = o.units, o
			if sameAsTheirs {
				sides.Base, p.base[role] = maps.Clone(o.units), o
			}
		}
		ours, held, err := s.oursUnits(ctx, role)
		if errors.Is(err, errTooLargeRole) {
			p.held = append(p.held, unitName(role, ""))
			p.carry = append(p.carry, again...)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read the clone's %s: %w", role, err)
		}
		sides.Ours = ours
		// The units the last merge left for the owner, each with its base.
		againOrigin := map[string]DeferredUnit{}
		if len(again) > 0 {
			sides.Again = map[string]UnitBase{}
			for _, du := range again {
				ub, o, note := s.againBase(ctx, du, tv, bRef, blobs)
				if note != "" {
					p.notes = append(p.notes, note)
				}
				sides.Again[du.Path], againOrigin[du.Path] = ub, du
				if o != nil {
					p.unitBase[unitName(role, du.Path)] = o
				}
			}
		}
		var heldPaths []string
		for path := range held {
			if du, ok := againOrigin[path]; ok {
				p.carry = append(p.carry, du)
				delete(sides.Again, path)
			}
			if sides.Theirs[path] != sides.Base[path] || sides.BaseState != BaseKnown {
				heldPaths = append(heldPaths, unitName(role, path))
			}
			delete(sides.Base, path)
			delete(sides.Theirs, path)
		}
		sort.Strings(heldPaths)
		p.held = append(p.held, heldPaths...)
		units := PlanRole(sides)
		for _, u := range units {
			o := origin
			if u.Again {
				o = againOrigin[u.Path]
			}
			o.Path = u.Path
			p.origin[unitName(role, u.Path)] = o
		}
		p.units = append(p.units, units...)
	}
	return p, nil
}

// againBase is the base of a unit the last merge left for the owner: the
// unit in the role blob the record names, opened with the role's key in
// theirs (a role keeps its data key across versions; blobs is the cache of
// those opened); absent when the role had nothing then; none when it had
// no base, or when that blob cannot be opened now (note says so).
func (s *Service) againBase(ctx context.Context, du DeferredUnit, tv *theirsVersion, bRef *roleRef, blobs map[[32]byte]*opened) (UnitBase, *opened, string) {
	switch {
	case du.NoBase:
		return UnitBase{}, nil, ""
	case du.Base == "":
		return UnitBase{Known: true}, nil, ""
	}
	h, _ := parseHash(du.Base) // validated by DecodeRecord
	if o := blobs[h]; o != nil {
		return UnitBase{Known: true, Hash: o.units[du.Path]}, o, ""
	}
	name := unitName(du.Role, du.Path)
	var o *opened
	var err error
	tried := false
	tRef := tv.refs[du.Role]
	at := s.olderBlob(du.Storage, tv, tRef, bRef)
	// theirs' key, or the one of the version last merged when the source
	// has moved to a new one since (LEGACY(ecies-data-key): useOldKeys).
	for _, r := range []*roleRef{tRef, bRef} {
		if r == nil || r.Key == nil {
			continue
		}
		tried = true
		if o, err = s.open(ctx, &roleRef{Role: du.Role, DataHash: h, Key: r.Key, At: at}); err == nil {
			break
		}
	}
	if !tried {
		return UnitBase{}, nil, fmt.Sprintf("%s, left for the owner last time, has no base now (no key for its role), so it is for the agent as a unit without one.", name)
	}
	if err != nil {
		return UnitBase{}, nil, fmt.Sprintf("%s, left for the owner last time, has no base now (%v), so it is for the agent as a unit without one.", name, err)
	}
	blobs[h] = o
	return UnitBase{Known: true, Hash: o.units[du.Path]}, o, ""
}

// left is what the record keeps of the units left for the owner: those in
// keep, in plan order, and those carried from the last merge, with their
// names for the owner.
func (p *plan) left(keep map[string]bool) ([]DeferredUnit, []string) {
	var out []DeferredUnit
	var names []string
	for _, u := range p.units {
		name := unitName(u.Role, u.Path)
		if keep[name] {
			out = append(out, p.origin[name])
			names = append(names, name)
		}
	}
	for _, du := range p.carry {
		out = append(out, du)
		names = append(names, unitName(du.Role, du.Path))
	}
	return out, names
}

// deferredFileLimit bounds DEFERRED.
const deferredFileLimit = 64 << 10

// deferredUnits reads which units the agent left for the owner: the units
// DEFERRED in its workspace names, one per line as CHANGES.md names them
// (deferredName: CHANGES.md's heading form, a list mark or a missing slash
// name the unit too). A task that reports work not done and names none there
// leaves every unit whose result is still the clone's own version (an
// auto-take the agent put back included: it reverted it for its owner, not
// for good). A line that reads as a unit's name but names none of this
// merge's fails closed: every auto-take unit is left too, besides the units
// whose result is the clone's own, since the agent may have meant one of
// them. The note says what was read otherwise than named.
func (s *Service) deferredUnits(ctx context.Context, l layout, p *plan, notDone []string) (keep map[string]bool, note string) {
	byName := map[string]Unit{}
	for _, u := range p.units {
		byName[unitName(u.Role, u.Path)] = u
	}
	keep = map[string]bool{}
	var notes, unknown []string
	b, err := readDeferredFile(l.deferred())
	if err != nil {
		notes = append(notes, fmt.Sprintf("DEFERRED could not be read (%v).", err))
	}
	for _, line := range strings.Split(string(b), "\n") {
		name, named := deferredName(line, byName)
		switch {
		case name != "":
			keep[name] = true
		case named != "":
			unknown = append(unknown, named)
		}
	}
	unclear := len(unknown) > 0
	if unclear {
		notes = append(notes, fmt.Sprintf("DEFERRED names what is not a unit of this merge (%s), so every auto-taken unit and every unit the agent left as the clone's own is left for you.", strings.Join(unknown, ", ")))
		for _, u := range p.units {
			if u.Case == CaseTake {
				keep[unitName(u.Role, u.Path)] = true
			}
		}
	}
	if unclear || (len(keep) == 0 && len(notDone) > 0) {
		before := len(keep)
		for _, u := range p.units {
			content, present, err := readUnit(l.result(u.Role, u.Path), u.Role, u.Path)
			if err != nil {
				continue // the apply reads it again and says what is wrong
			}
			got := ""
			if present {
				got = manifest.HashHex(content)
			}
			// The clone's own: its committed copy (ours/), or its file as
			// it is (a unit for the agent starts from that; it differs
			// where the file holds a secret).
			own := got == u.Ours
			if !own && present && u.Ours != "" {
				raw, err := s.rawContent(ctx, u.Role, u.Path)
				own = err == nil && bytes.Equal(content, raw)
			}
			if own {
				keep[unitName(u.Role, u.Path)] = true
			}
		}
		if !unclear && len(keep) > before {
			notes = append(notes, "The report lists work not done and DEFERRED names nothing, so every unit the agent left as the clone's own is left for you.")
		}
	}
	return keep, strings.Join(notes, " ")
}

// deferredName reads one DEFERRED line: the unit of this merge it names
// (name), or, when it names none, the text that reads as a unit's name
// (named; "" for a blank line or prose). As CHANGES.md heads a unit
// ("## 3. skills/weather/ (auto-take)"), with a list mark ("- memory/a.md"),
// in backticks, or without a directory unit's slash ("skills/weather"), it
// names the unit; a line that is a unit's name as it stands
// ("memory/plan (v2)") names that one.
func deferredName(line string, units map[string]Unit) (name, named string) {
	t := strings.TrimSpace(line)
	if _, ok := units[t]; ok {
		return t, ""
	}
	t = strings.TrimSpace(strings.TrimLeft(t, "#"))
	for _, mark := range []string{"- ", "* ", "+ "} {
		t = strings.TrimSpace(strings.TrimPrefix(t, mark))
	}
	if i := strings.IndexAny(t, ".)"); i > 0 && i+1 < len(t) && t[i+1] == ' ' && isDigits(t[:i]) {
		t = strings.TrimSpace(t[i+1:])
	}
	t = strings.Trim(t, "`")
	candidates := []string{t}
	if i := strings.LastIndex(t, " ("); i > 0 && strings.HasSuffix(t, ")") {
		candidates = append(candidates, strings.Trim(strings.TrimSpace(t[:i]), "`"))
	}
	for _, c := range candidates {
		for _, v := range []string{c, c + "/", strings.TrimSuffix(c, "/")} {
			if _, ok := units[v]; ok && v != "" {
				return v, ""
			}
		}
	}
	// A line that names something looks like a path in a merged role.
	n := candidates[len(candidates)-1]
	for _, role := range TrackedRoles {
		if strings.HasPrefix(n, role) {
			return "", n
		}
	}
	return "", ""
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// readDeferredFile reads DEFERRED from the agent-writable workspace,
// through internal/privsep (no link followed); nothing when it is absent.
func readDeferredFile(path string) ([]byte, error) {
	fi, err := privsep.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return privsep.ReadFile(path, deferredFileLimit)
}

// stage writes the pending area (each unit's base, theirs and ours copies,
// root-owned and read-only to the agent), the result tree (agent-owned,
// filled with what code decided) and CHANGES.md.
func (s *Service) stage(ctx context.Context, id, sourceID string, l layout, p *plan, note string) error {
	if err := privsep.MkdirAll(l.pending, 0o755); err != nil {
		return err
	}
	// The agent traverses PendingRoot to reach the area, whatever the umask
	// made it.
	if err := privsep.Chmod(PendingRoot, 0o755); err != nil {
		return err
	}
	if err := privsep.MkdirAll(l.resultRoot(), 0o755); err != nil {
		return err
	}
	for _, u := range p.units {
		var theirs, ours []byte
		var err error
		baseBlob := p.unitBase[unitName(u.Role, u.Path)]
		if baseBlob == nil {
			baseBlob = p.base[u.Role]
		}
		if u.Base != "" && baseBlob != nil {
			b, err := s.unitContent(ctx, baseBlob, u.Path)
			if err != nil {
				return fmt.Errorf("base: %w", err)
			}
			if err := writeUnit(l.side(sideBase, u.Role, u.Path), u.Path, b); err != nil {
				return err
			}
		}
		if u.Theirs != "" {
			if theirs, err = s.unitContent(ctx, p.theirs[u.Role], u.Path); err != nil {
				return fmt.Errorf("theirs: %w", err)
			}
			if err := writeUnit(l.side(sideTheirs, u.Role, u.Path), u.Path, theirs); err != nil {
				return err
			}
		}
		if u.Ours != "" {
			if ours, err = s.oursContent(ctx, u.Role, u.Path); err != nil {
				return fmt.Errorf("ours: %w", err)
			}
			if manifest.HashHex(ours) != u.Ours {
				return errChanged
			}
			if err := writeUnit(l.side(sideOurs, u.Role, u.Path), u.Path, ours); err != nil {
				return err
			}
		}
		prefill, present := ours, u.Ours != ""
		if u.Case == CaseTake {
			prefill, present = theirs, u.Theirs != ""
		} else if present {
			// The clone's own version as the file holds it: ours is its
			// committed copy, where a secret is a stand-in (scrub), and a
			// stand-in the agent kept would be written over the secret.
			// The commit scrubs it again.
			if prefill, err = s.rawContent(ctx, u.Role, u.Path); err != nil {
				return fmt.Errorf("ours: %w", err)
			}
		}
		if present {
			if err := writeUnit(l.result(u.Role, u.Path), u.Path, prefill); err != nil {
				return err
			}
		}
	}
	if err := sealTree(l.pending); err != nil {
		return err
	}
	return privsep.WriteFile(l.changes(), []byte(changesDoc(id, sourceID, l, p.units, note, p.held)), 0o644)
}

// wait reads the task until it ends: done (ok, with its report), or failed
// or archived. A task waiting for the owner (needs-input) or resting is
// waited for.
func (s *Service) wait(ctx context.Context, taskID string) (outcome, bool) {
	var lastErr string
	var failingSince time.Time
	for {
		st, err := s.deps.Tasks.Task(ctx, taskID)
		if err != nil {
			if failingSince.IsZero() {
				failingSince = now()
			}
			if msg := err.Error(); msg != lastErr {
				lastErr = msg
				logger.Logf("merge: read task %s: %v", taskID, err)
			}
			if now().Sub(failingSince) >= pollGiveUp {
				// Archived (when the harness answers that), so the task
				// does not go on beside a next merge after its workspace
				// is removed.
				s.archiveTask(taskID)
				return failed("the merge task could not be read for %s: %v", pollGiveUp, err), false
			}
		} else {
			failingSince, lastErr = time.Time{}, ""
			switch st.State {
			case "done":
				return outcome{summary: st.Summary, notDone: st.NotDone}, true
			case "failed":
				reason := st.Reason
				if reason == "" {
					reason = "error"
				}
				return failed("the merge task failed (%s)", reason), false
			case "archived":
				return failed("the merge task was archived before it finished"), false
			case "idle":
				// The run ended with no outcome recorded (the harness
				// reminds the agent once), or the owner cancelled it.
				s.archiveTask(taskID)
				return failed("the merge task ended without a report (cancelled, or the agent's run ended without recording one); run merge again"), false
			}
		}
		select {
		case <-ctx.Done():
			return failed("%v", ctx.Err()), false
		case <-time.After(pollEvery):
		}
	}
}

// archiveTask archives a merge task that ends the merge without a report.
func (s *Service) archiveTask(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := s.deps.Tasks.ArchiveTask(ctx, id); err != nil {
		logger.Logf("merge: archive the merge task %s: %v", id, err)
	}
}

// takePersona restarts the harness after a merge that changed the persona:
// the harness reads its persona only at start. A harness at work (a task,
// a turn, a command or a subagent) is not cut off; the note then says how
// the persona takes effect.
func (s *Service) takePersona(ctx context.Context) string {
	return s.restartForPersona(ctx, "the merged persona")
}

// restartForPersona restarts the harness, which reads the persona only at
// start, so that it takes `what` (the persona now on disk), when it is at
// rest; it returns what happened, as the owner should read it.
func (s *Service) restartForPersona(ctx context.Context, what string) string {
	if s.deps.RestartHarness == nil {
		return fmt.Sprintf("%s takes effect when the agent's runtime next starts.", upperFirst(what))
	}
	if s.deps.Busy != nil {
		bctx, cancel := context.WithTimeout(ctx, time.Minute)
		busy, err := s.deps.Busy(bctx)
		cancel()
		if err != nil || busy {
			if err != nil {
				logger.Logf("merge %s: is the harness working: %v", s.mergeID(), err)
			}
			return fmt.Sprintf("%s takes effect at the next harness restart (/restart harness): the harness was working, so it was not restarted now.", upperFirst(what))
		}
	}
	if err := s.deps.RestartHarness(ctx); err != nil {
		logger.Logf("merge %s: restart the harness for %s: %v", s.mergeID(), what, err)
		return fmt.Sprintf("The harness could not be restarted to take %s (%v); /restart harness takes it.", what, err)
	}
	logger.Logf("merge %s: the harness restarted to take %s", s.mergeID(), what)
	return fmt.Sprintf("The harness was restarted to take %s.", what)
}

// upperFirst capitalizes the first letter of an ASCII phrase.
func upperFirst(p string) string {
	if p == "" || p[0] < 'a' || p[0] > 'z' {
		return p
	}
	return string(p[0]-'a'+'A') + p[1:]
}

// applied is what an apply changed that matters after it.
type applied struct {
	// persona: the persona was written (the harness reads it only at
	// start).
	persona bool
}

// apply writes the result units that differ from the clone's into its live
// role directories and commits them with the new upstream record in one
// update. Called inside Exclusive.
//   - A unit that changed since the plan refuses the whole merge before
//     anything is written.
//   - Units are read from result/ and written one at a time; what each held
//     before goes to the apply journal first (journal.go), so the units can
//     be put back, also by the next sealed when this one stops before the
//     end (Recover).
//   - Before the commit, its cost is planned against the seal wallet
//     (Deps.PlanFunds): a wallet that cannot pay it puts the units back
//     before anything is uploaded.
//   - A commit that fails (after its retries) puts the written units back,
//     unless the chain shows the new record landed (settled).
func (s *Service) apply(ctx context.Context, l layout, p *plan, record *uploader.UpstreamCommit, keep map[string]bool) (applied, error) {
	changed, err := s.changedSincePlan(ctx, p, keep)
	if err != nil {
		return applied{}, err
	}
	if len(changed) > 0 {
		return applied{}, fmt.Errorf("%w (%s)", errChanged, strings.Join(changed, ", "))
	}
	j, err := openJournal(s.mergeID(), record.Source, record.Digest)
	if err != nil {
		return applied{}, fmt.Errorf("start the apply journal: %w", err)
	}
	var res applied
	for _, u := range p.units {
		if keep[unitName(u.Role, u.Path)] {
			continue // left for the owner: the clone keeps its version
		}
		content, present, err := readUnit(l.result(u.Role, u.Path), u.Role, u.Path)
		if err != nil {
			s.putBack(ctx, j)
			return applied{}, fmt.Errorf("result %s: %w", unitRel(u.Role, u.Path), err)
		}
		got := ""
		if present {
			got = manifest.HashHex(content)
		}
		var prev []byte
		if u.Ours != "" {
			if prev, err = s.rawContent(ctx, u.Role, u.Path); err != nil {
				s.putBack(ctx, j)
				return applied{}, fmt.Errorf("read the clone's %s: %w", unitRel(u.Role, u.Path), err)
			}
		}
		// An upstream memory taken as it is (the agent left the auto-take's
		// prefill) is the upstream's word, not this clone's owner's.
		if present && u.Case == CaseTake && got == u.Theirs && isMemoryItem(u.Role, u.Path) {
			content = inheritTrust(content, p.upstreamOwner, p.cloneOwner)
			got = manifest.HashHex(content)
		}
		// Unchanged: the committed copy (ours/) or the file as it is (the
		// prefill of a unit for the agent).
		if got == u.Ours || (present && u.Ours != "" && bytes.Equal(content, prev)) {
			continue
		}
		if err := j.add(u, prev, u.Ours != "", got); err != nil {
			s.putBack(ctx, j)
			return applied{}, fmt.Errorf("apply journal: %w", err)
		}
		if err := s.writeLive(ctx, u, content, present); err != nil {
			s.putBack(ctx, j)
			return applied{}, fmt.Errorf("write %s: %w", unitRel(u.Role, u.Path), err)
		}
		if u.Role == leafRole {
			res.persona = true
		}
	}
	logger.Logf("merge %s: %d unit(s) written; committing", s.mergeID(), len(j.Entries))

	if short := s.cannotPay(ctx, record); short != "" {
		s.putBack(ctx, j)
		return applied{}, fmt.Errorf("commit: %s; top it up and run merge again (the clone's files were put back)", short)
	}
	s.carry(record)
	if err := j.committing(); err != nil {
		s.putBack(ctx, j)
		return applied{}, fmt.Errorf("apply journal: %w", err)
	}
	if err := s.commit(ctx, record, j); err != nil {
		return applied{}, err
	}
	return res, nil
}

// owners reads the upstream's and the clone's owners (lowercase 0x hex).
func (s *Service) owners(ctx context.Context, source *big.Int) (upstream, clone string, err error) {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	u, err := s.deps.Chain.OwnerOf(cctx, source)
	if err != nil {
		return "", "", fmt.Errorf("read source agent %s's owner: %w", source, err)
	}
	c, err := s.deps.Chain.OwnerOf(cctx, s.deps.CloneID)
	if err != nil {
		return "", "", fmt.Errorf("read the clone's owner: %w", err)
	}
	return strings.ToLower(u.Hex()), strings.ToLower(c.Hex()), nil
}

// isMemoryItem: a memory file (the memory roles' items; their MEMORY.md
// index carries no trust).
func isMemoryItem(role, path string) bool {
	return (role == "memory/" || role == "memory-public/") && path != "MEMORY.md" && strings.HasSuffix(path, ".md")
}

// trustedByLine matches a front matter's trusted_by line.
var trustedByLine = regexp.MustCompile(`(?m)^trusted_by:[^\r\n]*$`)

// frontMatterBlock matches a memory file's front matter (as 0g-harness
// reads it: the first lines between "---" lines).
var frontMatterBlock = regexp.MustCompile(`^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)`)

// inheritTrust gives an upstream memory taken as it is the upstream's owner
// as its trusted_by when it names none or names the clone's owner: 0g-harness
// trusts an item only while its trusted_by names the current owner, and one
// with none as the current owner's (stamping it so), so either would make
// what the upstream wrote this owner's own word. A trusted_by naming anyone
// else stays (the item is reference already), and with the same owner on
// both sides nothing changes. A file without a front matter gets one.
func inheritTrust(content []byte, upstreamOwner, cloneOwner string) []byte {
	if upstreamOwner == "" || strings.EqualFold(upstreamOwner, cloneOwner) {
		return content
	}
	line := "trusted_by: " + upstreamOwner
	m := frontMatterBlock.FindSubmatchIndex(content)
	if m == nil {
		return append([]byte("---\n"+line+"\n---\n"), content...)
	}
	fm := content[m[2]:m[3]]
	if loc := trustedByLine.FindIndex(fm); loc != nil {
		by := strings.TrimSpace(strings.Trim(strings.TrimSpace(strings.TrimPrefix(string(fm[loc[0]:loc[1]]), "trusted_by:")), `"`))
		if by != "" && !strings.EqualFold(by, cloneOwner) {
			return content
		}
		out := append([]byte(nil), content[:m[2]+loc[0]]...)
		out = append(out, line...)
		return append(out, content[m[2]+loc[1]:]...)
	}
	out := append([]byte(nil), content[:m[3]]...)
	out = append(out, "\n"+line...)
	return append(out, content[m[3]:]...)
}

// changedSincePlan names the units whose content on disk is no longer what
// the plan read as the clone's; the units left for the owner (keep) are not
// written, so their changes do not count.
func (s *Service) changedSincePlan(ctx context.Context, p *plan, keep map[string]bool) ([]string, error) {
	current := map[string]map[string]string{}
	var changed []string
	for _, u := range p.units {
		if keep[unitName(u.Role, u.Path)] {
			continue
		}
		units, ok := current[u.Role]
		if !ok {
			var err error
			units, _, err = s.oursUnits(ctx, u.Role)
			if errors.Is(err, errTooLargeRole) {
				return []string{unitName(u.Role, "")}, nil
			}
			if err != nil {
				return nil, fmt.Errorf("read the clone's %s: %w", u.Role, err)
			}
			current[u.Role] = units
		}
		if units[u.Path] != u.Ours {
			changed = append(changed, unitName(u.Role, u.Path))
		}
	}
	return changed, nil
}

// commit commits the written units with the record. A commit error can come
// after the transaction was sent, and the transaction may still land; so
// before each retry and before putting the files back the chain is asked,
// once the seal wallet has no transaction pending (settled). The files go
// back only when the chain shows the record is not there; when that cannot
// be told, they stay. A seal wallet short of gas is not retried: every
// attempt uploads the changed roles again (storage submits the wallet pays
// for) before the update fails the same way. Each attempt is bounded
// (commitTimeout), so a transaction the node dropped does not hold the merge.
func (s *Service) commit(ctx context.Context, record *uploader.UpstreamCommit, j *journal) error {
	var err error
	deadline := now().Add(commitTimeout)
	for i := 0; ; i++ {
		cctx, cancel := context.WithDeadline(ctx, deadline)
		ended := make(chan struct{})
		go func() {
			select {
			case <-s.deps.Stopping:
				cancel()
			case <-ended:
			}
		}()
		err = s.deps.Commit(cctx, record)
		close(ended)
		cancel()
		if err == nil {
			j.remove()
			return nil
		}
		logger.Logf("merge %s: commit: %v", s.mergeID(), err)
		if errors.Is(err, ErrOwnerChanged) {
			s.putBack(ctx, j)
			return fmt.Errorf("commit: %w (the clone's files were put back)", err)
		}
		var later *uploader.Later
		if errors.As(err, &later) && now().Add(later.After).Before(deadline) && s.pause(ctx, later.After) {
			i--
			continue
		}
		short := ""
		if !s.stopping() {
			short = s.walletShort(ctx, err)
		}
		retry := short == "" && i < len(commitRetries) && now().Add(commitRetries[i]).Before(deadline)
		if retry {
			retry = s.pause(ctx, commitRetries[i])
		}
		landed, cerr := s.settled(ctx, record)
		if cerr == nil && !landed && !retry && errors.Is(err, uploader.ErrUnsettled) {
			cerr = uploader.ErrUnsettled
		}
		if s.deps.Attested && !landed && s.stopping() {
			cerr = errors.New("sealed was told to stop")
		}
		switch {
		case cerr != nil:
			// The transaction may still land: the merged files stay, and
			// every commit after this one names the new record with them
			// until the chain does (Deps.Carry), so a drift commit of the
			// merged files never names the record before the merge.
			s.carry(record)
			j.remove()
			return fmt.Errorf("commit: %w; whether it landed could not be read (%v), so the merged files stay on disk and the next commit carries the new upstream record with them", err, cerr)
		case landed:
			j.remove()
			logger.Logf("merge %s: the commit landed after all (the clone's upstream entry names the new record)", s.mergeID())
			return nil
		case short != "":
			s.putBack(ctx, j)
			return fmt.Errorf("commit: %s; top it up and run merge again (the clone's files were put back)", short)
		case !retry:
			s.putBack(ctx, j)
			return fmt.Errorf("commit: %w (the clone's files were put back)", err)
		}
		logger.Logf("merge %s: the new record is not on chain; trying the commit again", s.mergeID())
	}
}

func (s *Service) carry(record *uploader.UpstreamCommit) {
	if s.deps.Carry != nil {
		s.deps.Carry(record)
	}
}

func (s *Service) pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-s.deps.Stopping:
		return false
	case <-time.After(d):
		return true
	}
}

func (s *Service) stopping() bool {
	select {
	case <-s.deps.Stopping:
		return true
	default:
		return false
	}
}

// settled reads whether the record landed, once the seal wallet has no
// transaction the node holds unmined (at most pendingWait): such a
// transaction may still land, and putting the files back before it does
// would leave the chain with the merged content and the disk without it.
func (s *Service) settled(ctx context.Context, record *uploader.UpstreamCommit) (bool, error) {
	if s.deps.Attested {
		return s.recordOnChain(ctx, record)
	}
	addr, err := s.sealAddress()
	if err != nil {
		return false, err
	}
	deadline := now().Add(pendingWait)
	for {
		pending, err := s.deps.Chain.HasPendingTx(ctx, addr)
		if err != nil {
			return false, err
		}
		if !pending {
			break
		}
		if !now().Before(deadline) {
			return false, fmt.Errorf("a transaction of the agent's wallet is still pending after %s", pendingWait)
		}
		if !s.pause(ctx, pendingPoll) {
			return false, errors.New("the wait for a transaction of the agent's wallet was cut off")
		}
	}
	return s.recordOnChain(ctx, record)
}

func (s *Service) sealAddress() (common.Address, error) {
	priv, err := crypto.ToECDSA(s.deps.SealPriv)
	if err != nil {
		return common.Address{}, err
	}
	return crypto.PubkeyToAddress(priv.PublicKey), nil
}

// putBack writes back what each unit of the journal held before the apply,
// the last written first, and ends the journal. A unit that no longer holds
// what the apply wrote was written again since (the agent's memory upkeep,
// say) and is left as it is. No commit names the merge's record any more.
func (s *Service) putBack(ctx context.Context, j *journal) (persona bool) {
	s.carry(nil)
	for i := len(j.Entries) - 1; i >= 0; i-- {
		e := j.Entries[i]
		name := unitName(e.Role, e.Path)
		cur, err := s.liveHash(ctx, e.unit())
		if err != nil {
			logger.Logf("merge: put back %s: read it: %v; left as it is", name, err)
			continue
		}
		if cur != e.Wrote {
			logger.Logf("merge: put back %s: written again after the merge wrote it; left as it is", name)
			continue
		}
		prev, err := j.prev(e)
		if err != nil {
			logger.Logf("merge: put back %s: %v", name, err)
			continue
		}
		if err := s.writeLive(ctx, e.unit(), prev, e.PrevPresent); err != nil {
			logger.Logf("merge: put back %s: %v", name, err)
			continue
		}
		if e.Role == leafRole {
			persona = true
		}
	}
	j.remove()
	return persona
}

// liveHash is the hash of one of the clone's units as it is on disk
// (unscrubbed), "" when it is absent.
func (s *Service) liveHash(ctx context.Context, u Unit) (string, error) {
	b, err := s.rawContent(ctx, u.Role, u.Path)
	if isNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if u.Path == "" && len(b) == 0 {
		return "", nil
	}
	return manifest.HashHex(b), nil
}

// cannotPay plans the commit against the seal wallet (Deps.PlanFunds): what
// the owner reads when the wallet cannot pay it; "" when it can, or when the
// plan could not be made (the commit's own answer then stands).
func (s *Service) cannotPay(ctx context.Context, record *uploader.UpstreamCommit) string {
	if s.deps.PlanFunds == nil || s.deps.Attested {
		return ""
	}
	pctx, cancel := context.WithTimeout(ctx, planTimeout)
	defer cancel()
	f, p, err := s.deps.PlanFunds(pctx, record)
	if err != nil {
		logger.Logf("merge %s: plan the commit's cost: %v", s.mergeID(), err)
		return ""
	}
	if !f.Short() {
		return ""
	}
	return fmt.Sprintf("the agent's wallet %s has %s OG, about %s OG is needed for the commit (%d storage upload(s) and the update)",
		f.Address.Hex(), uploader.FormatOG(f.Balance), uploader.FormatOG(f.Need), p.Uploads)
}

// Recover finishes an apply a previous sealed left unended (its journal is
// there). Stopped before its commit started, the units go back: no
// transaction can be out. After: when the clone's upstream entry on chain
// names the journal's record, the commit landed and the merged files stay;
// otherwise the units are put back, unless the attestor sends the commits:
// it may have one that lands later, so the files stay and the next commit
// carries them with the record. When that cannot be told, the files
// stay, as for a commit whose landing could not be read. main.go runs it before the watcher
// starts, so nothing half-merged is committed — but after the framework
// started, so a harness that read a merged persona the units put back has
// it in its prompt: the harness is restarted then (personaNote says so).
// Returns what the merge status should say.
func (s *Service) recoverApply(ctx context.Context) recovered {
	j, ok, err := loadJournal()
	if err != nil {
		logger.Logf("merge: %v; the files stay as they are", err)
		_ = privsep.RemoveAll(framework.StatePath(journalDir))
		return recovered{note: "the files it had written stay as they are (its journal was unreadable)"}
	}
	if !ok {
		return recovered{}
	}
	if len(j.Entries) == 0 && !j.Committing {
		s.carry(nil)
		j.remove()
		return recovered{}
	}
	if !j.Committing {
		// Stopped while writing the units: no transaction can be out, so
		// they go back without asking the chain.
		persona := s.putBack(ctx, j)
		logger.Logf("merge %s: stopped before its commit; the files it wrote were put back", j.MergeID)
		return s.tookBack(ctx, persona)
	}
	record := &uploader.UpstreamCommit{Source: j.Source, Digest: j.Digest, Merge: j.MergeID}
	var landed bool
	var cerr error
	for attempt := 0; attempt < recoverReads; attempt++ {
		landed, cerr = s.settled(ctx, record)
		if cerr == nil {
			break
		}
		time.Sleep(recoverPause)
	}
	switch {
	case landed:
		j.remove()
		logger.Logf("merge %s: the commit landed before the restart", j.MergeID)
		return recovered{done: "The commit landed while sealed restarted."}
	case s.deps.Attested:
		j.remove()
		logger.Logf("merge %s: the files it wrote stay, and the next commit carries them", j.MergeID)
		return recovered{done: "sealed restarted during the commit. The merged files are in place, and the agent's next save takes them along."}
	case cerr != nil:
		j.remove()
		logger.Logf("merge %s: whether the commit landed could not be read (%v); the files it wrote stay", j.MergeID, cerr)
		return recovered{note: "whether its commit landed could not be read, so the files it had written stay"}
	}
	persona := s.putBack(ctx, j)
	logger.Logf("merge %s: the commit did not land; the files it wrote were put back", j.MergeID)
	return s.tookBack(ctx, persona)
}

type recovered struct{ done, note, persona string }

func (s *Service) tookBack(ctx context.Context, persona bool) recovered {
	r := recovered{note: "the files it had written were put back"}
	if persona {
		r.persona = s.restartForPersona(ctx, "the persona as it was before the merge")
	}
	return r
}

// haveWant is the node's answer to a transaction the sender cannot pay for.
var haveWant = regexp.MustCompile(`insufficient funds for gas \* price \+ value: have (\d+) want (\d+)`)

// walletShort says, as the owner should read it, that the seal wallet cannot
// pay for the commit that failed with err; "" when it can or it cannot be
// told. The node's "have … want …" is taken for the update transaction
// only: the storage client's names the blob's storage fee, not the gas
// (commitretry.go, fundsShortfall).
func (s *Service) walletShort(ctx context.Context, err error) string {
	msg := err.Error()
	if m := haveWant.FindStringSubmatch(msg); m != nil && strings.Contains(msg, "chain.Update") {
		have, _ := new(big.Int).SetString(m[1], 10)
		want, _ := new(big.Int).SetString(m[2], 10)
		return fmt.Sprintf("the agent's wallet has %s OG, about %s OG is needed for the commit transaction", uploader.FormatOG(have), uploader.FormatOG(want))
	}
	if s.deps.Funds != nil {
		fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		f, ferr := s.deps.Funds(fctx, err)
		cancel()
		if ferr == nil && f.Short() {
			return fmt.Sprintf("the agent's wallet %s has %s OG, about %s OG is needed for its next transaction", f.Address.Hex(), uploader.FormatOG(f.Balance), uploader.FormatOG(f.Need))
		}
	}
	if strings.Contains(msg, "insufficient funds") {
		return fmt.Sprintf("the agent's wallet cannot pay for the commit (%v)", err)
	}
	return ""
}

// recordOnChain reports whether the clone's upstream entry on chain names
// record: its dataDescription's upstream source, digest and merge id
// (uploader.UpstreamCommit). A merge of the version the clone already has
// (to take up the units the last one left for the owner) carries the same
// source and digest, so the merge id tells the two apart; an entry without
// one was written before merges had ids, and matches on source and digest.
func (s *Service) recordOnChain(ctx context.Context, record *uploader.UpstreamCommit) (bool, error) {
	entries, err := s.deps.Chain.IntelligentDatasOf(ctx, s.deps.CloneID)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		var d struct {
			Role     string `json:"role"`
			Upstream *struct {
				Source string `json:"source"`
				Digest string `json:"digest"`
				Merge  string `json:"merge"`
			} `json:"upstream"`
		}
		if json.Unmarshal([]byte(e.DataDescription), &d) != nil || d.Role != uploader.UpstreamRole || d.Upstream == nil {
			continue
		}
		if d.Upstream.Source == record.Source && strings.EqualFold(d.Upstream.Digest, record.Digest) &&
			(d.Upstream.Merge == "" || record.Merge == "" || d.Upstream.Merge == record.Merge) {
			return true, nil
		}
	}
	return false, nil
}

// rawContent reads one of the clone's units as it is on disk, unscrubbed.
func (s *Service) rawContent(ctx context.Context, role, path string) ([]byte, error) {
	if path == "" {
		return s.deps.Files.EvolutionFor(ctx, role)
	}
	return s.deps.Files.LoadEntry(ctx, role, path)
}

// writeLive writes one unit into the clone's live role directory through
// the adapter, or removes it.
func (s *Service) writeLive(ctx context.Context, u Unit, content []byte, present bool) error {
	f := s.deps.Files
	switch {
	case !present || (u.Path == "" && len(content) == 0):
		return f.RemoveEntry(ctx, u.Role, u.Path)
	case u.Path == "":
		return f.Restore(ctx, u.Role, content)
	default:
		return f.RestoreEntry(ctx, u.Role, u.Path, content)
	}
}

func isTooLarge(err error) bool { return errors.Is(err, privsep.ErrTooLarge) }
