package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/config"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/inference"
	"seal-verify/internal/layers"
	"seal-verify/internal/logger"
	"seal-verify/internal/provision"
	"seal-verify/internal/uploader"
)

const readsThatMayFail = 60

var (
	mintLook       = 500 * time.Millisecond
	openWithin     = 90 * time.Second
	viewStaysFresh = 10 * time.Second
)

type later[T any] struct {
	done chan struct{}
	got  T
	err  error
}

func ahead[T any](run func() (T, error)) *later[T] {
	l := &later[T]{done: make(chan struct{})}
	go func() {
		defer close(l.done)
		l.got, l.err = run()
	}()
	return l
}

func (l *later[T]) wait(ctx context.Context) (got T, err error) {
	select {
	case <-l.done:
		return l.got, l.err
	case <-ctx.Done():
		return got, ctx.Err()
	}
}

type opened struct {
	client *chain.Client
	view   chain.View
	of     chain.Subject
}

type opening struct {
	*later[opened]
	mu     sync.Mutex
	failed error
}

func (o *opening) fails(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.failed = err
}

func (o *opening) within(ctx context.Context, limit time.Duration) (opened, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	got, err := o.wait(ctx)
	if err == nil || ctx.Err() == nil {
		return got, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.failed != nil {
		err = o.failed
	}
	return got, transient(fmt.Errorf("the chain could not be read within %s: %w", limit, err))
}

type headStart struct {
	chain *opening
	end   context.CancelFunc
}

func beginBoot(cfg *config.Bootstrap) *headStart {
	ctx, end := context.WithCancel(context.Background())
	h := &headStart{end: end, chain: openAhead(ctx, cfg.ChainRPC, cfg.ContractAddr, cfg.Attestation.SealID, cfg.VerifiedFeedbackAddr)}
	inference.FetchCatalogAhead(ctx)
	if cfg.SealedHash != "" {
		layers.CleanCutOffInstalls()
		layers.CleanCutOffStaging()
		go h.preparePackage(ctx)
	}
	return h
}

func openAhead(ctx context.Context, rpcURL, contractHex, sealIDHex, validator string) *opening {
	o := &opening{}
	o.later = ahead(func() (opened, error) {
		seal, err := chain.HexSealID(sealIDHex)
		if err != nil {
			return opened{}, err
		}
		of := chain.Subject{Seal: seal, Validator: common.HexToAddress(validator)}
		for {
			c, view, err := chain.Open(ctx, rpcURL, contractHex, of)
			if err == nil {
				return opened{client: c, view: view, of: of}, nil
			}
			o.fails(err)
			if !waited(ctx, chain.ReadPause) {
				return opened{}, transient(err)
			}
		}
	})
	return o
}

func waited(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (h *headStart) preparePackage(ctx context.Context) {
	o, err := h.chain.wait(ctx)
	if err != nil || o.view.Unlisted != nil {
		return
	}
	hash := packageToPrepare(o.view.Harness, layers.LoadHarnessSelection().Current)
	if hash == "" || layers.HarnessInstalled(hash) {
		return
	}
	if err := packages.ensure(ctx, hash, fetchHarness); err != nil && ctx.Err() == nil {
		logger.Logf("WARN layers: harness %s could not be prepared ahead: %v", shortHex(hash), err)
	}
}

func packageToPrepare(listed [][32]byte, ran string) (newest string) {
	for _, b := range listed {
		hash := hex.EncodeToString(b[:])
		if layers.HarnessFailed(hash) {
			continue
		}
		if hash == ran {
			return hash
		}
		newest = hash
	}
	return newest
}

type installs struct {
	mu      sync.Mutex
	running map[string]*later[struct{}]
}

var packages installs

func (i *installs) ensure(ctx context.Context, hash string, install func(context.Context, string) error) error {
	for {
		if layers.HarnessInstalled(hash) {
			return nil
		}
		run, joined := i.join(ctx, hash, install)
		_, err := run.wait(ctx)
		if err == nil || !joined || ctx.Err() != nil {
			return err
		}
	}
}

func (i *installs) join(ctx context.Context, hash string, install func(context.Context, string) error) (*later[struct{}], bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if run, ok := i.running[hash]; ok {
		return run, true
	}
	run := ahead(func() (struct{}, error) {
		defer func() {
			i.mu.Lock()
			defer i.mu.Unlock()
			delete(i.running, hash)
		}()
		return struct{}{}, install(ctx, hash)
	})
	if i.running == nil {
		i.running = map[string]*later[struct{}]{}
	}
	i.running[hash] = run
	return run, false
}

type bootLists struct {
	view chain.View
	live codeLists
}

func (b bootLists) now() codeLists {
	if b.view.Unlisted == nil && !b.view.At.IsZero() && time.Since(b.view.At) < viewStaysFresh {
		return b.view
	}
	return b.live
}

func (b bootLists) Listed(ctx context.Context, kind, hash [32]byte) (bool, error) {
	return b.now().Listed(ctx, kind, hash)
}

func (b bootLists) Latest(ctx context.Context, kind [32]byte) ([32]byte, error) {
	return b.now().Latest(ctx, kind)
}

func (b bootLists) Versions(ctx context.Context, kind [32]byte) ([][32]byte, error) {
	return b.now().Versions(ctx, kind)
}

type bootWants struct {
	notBefore uint64
	owner     string
	answered  time.Time
}

func wantsOf(prov provision.Result, sealID string) bootWants {
	return bootWants{
		notBefore: max(prov.CommitBlock, lastSeenBlock(sealID)),
		owner:     prov.Owner,
		answered:  time.Now(),
	}
}

func (w bootWants) takes(v chain.View) bool {
	if !v.At.Before(w.answered) {
		return true
	}
	return w.owner != "" && time.Since(v.At) < viewStaysFresh
}

func (o opened) missing(v chain.View, owner string) string {
	switch floor := o.client.Floor(); {
	case v.Block < floor:
		return fmt.Sprintf("it is at block %d, and the agent's last save is in block %d", v.Block, floor)
	case owner != "" && !strings.EqualFold(owner, v.Owner.Hex()):
		return fmt.Sprintf("at block %d the agent belongs to %s, and this container was started for %s", v.Block, v.Owner.Hex(), owner)
	}
	return ""
}

func (o opened) current(ctx context.Context, want bootWants) (chain.View, error) {
	view := o.view
	var behind time.Time
	told, failed := false, 0
	for {
		pause := chain.ReadPause
		missing := o.missing(view, want.owner)
		switch {
		case !view.Minted():
			if !told {
				logger.Logf("waiting for mint (look every %s)...", mintLook)
			}
			told, pause = true, mintLook
		case missing != "":
			if behind.IsZero() {
				behind = time.Now()
				logger.Logf("waiting for the chain node: %s", missing)
			}
			if time.Since(behind) > floorTimeout {
				return view, fmt.Errorf("%w: %s", chain.ErrBehind, missing)
			}
		case want.takes(view):
			return view, nil
		default:
			pause = 0
		}
		if failed > 0 {
			pause = max(pause, chain.ReadPause)
		}
		if !waited(ctx, pause) {
			return view, ctx.Err()
		}
		next, err := o.client.Look(ctx, o.of)
		if err != nil {
			if failed++; view.Minted() && failed >= readsThatMayFail {
				return view, err
			}
			continue
		}
		view, failed = next, 0
	}
}

func bootstrapFrom(from *opening, agentSealPriv []byte, agentKEM *hybridkem.Key, fallbackIndexer string, want bootWants, onOpen func(context.Context, *chain.Client, chain.View)) (res *chainBootstrapResult, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), bootstrapTimeout)
	defer cancel()
	o, err := from.within(ctx, openWithin)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			o.client.Close()
		}
	}()
	if onOpen != nil {
		onOpen(ctx, o.client, o.view)
	}
	o.client.NotBefore(want.notBefore)
	view, err := o.current(ctx, want)
	if err != nil {
		return nil, transient(err)
	}
	o.client.NotBefore(view.Block)
	logger.Logf("OK   minted agent_id: %s", view.AgentID)
	logger.Logf("OK   intelligent_datas: %d entries with their sealedKeys (block %d)", len(view.Entries), view.Block)
	entries := make([]decryptedEntry, 0, len(view.Entries))
	unopened := 0
	for i, d := range view.Entries {
		if isUpstreamRecord(d.DataDescription) {
			logger.Logf("bootstrap[%d] role=%q: the clone's upstream record; read when merging, not restored", i, uploader.UpstreamRole)
			continue
		}
		entry, err := openEntry(i, d, view.Keys[i], agentSealPriv, agentKEM, fallbackIndexer)
		if err != nil {
			logger.Logf("FAIL bootstrap[%d] %v", i, err)
			unopened++
			continue
		}
		entries = append(entries, entry)
	}
	if unopened > 0 {
		return nil, fmt.Errorf("one or more iData entries cannot be opened")
	}
	logger.Logf("OK   agent owner: %s", view.Owner.Hex())
	logger.Logf("OK   bootstrap complete")
	return &chainBootstrapResult{
		entries:  entries,
		owner:    view.Owner.Hex(),
		agentID:  view.AgentID,
		client:   o.client,
		view:     view,
		agentKEM: agentKEM,
	}, nil
}
