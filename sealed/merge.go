package main

// The owner's upstream merge (POST /_seal/merge, GET /_seal/merge;
// internal/merge, docs/clone-merge.md), for adapters whose framework runs
// owner tasks (0g-harness, framework.TaskRunner). Other adapters get no
// merge service, and the route answers 400 for them.
//
// The merge commit and the watcher's never interleave: the merge writes its
// result and commits inside watcher.Exclusive, reading every role as a tick
// would (watcher.Read) and committing it with the new upstream record in one
// update (uploader.ApplyWith). The next tick reads what the merge left.

import (
	"context"
	"encoding/hex"
	"encoding/json"

	"seal-verify/internal/config"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/manager"
	"seal-verify/internal/merge"
	"seal-verify/internal/proxy"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

// ownerMergesFile, under framework.StateDir, keeps the signed merge requests
// used (proxy.SetMergeRecord).
const ownerMergesFile = "owner-merges.json"

// isUpstreamRecord reports whether an iData dataDescription is the clone's
// upstream record.
func isUpstreamRecord(desc string) bool {
	var d struct {
		Role string `json:"role"`
	}
	return json.Unmarshal([]byte(desc), &d) == nil && d.Role == uploader.UpstreamRole
}

// startMerges installs the merge service on the proxy when the adapter can
// run it. committed is the scrubbed view the watcher commits (the merge's
// "ours").
//
// It runs while the watcher is held (main.go: watcher.Hold before Run):
// building the service finishes an apply a previous sealed left unended
// (merge.Service.recoverApply), and nothing half-merged may be committed
// before. It runs after the framework started, so a persona the recovery
// puts back restarts the harness (restartHarness). restartHarness is the framework
// restart (nil when the framework has none).
func startMerges(cfg *config.Bootstrap, adapter manager.Adapter, committed framework.Framework, res *chainBootstrapResult,
	agentSealPriv []byte, upload *uploader.Uploader, w *watcher.Watcher, sealedProxy *proxy.Server,
	restartHarness func(context.Context) error, stopping <-chan struct{}) {
	tasks, ok := any(adapter).(framework.TaskRunner)
	if !ok {
		return
	}
	files, ok := any(adapter).(merge.Files)
	if !ok || res.client == nil || res.agentID == nil {
		return
	}
	deps := merge.Deps{
		Chain:    res.client,
		Attestor: merge.HTTPAttestor{URL: cfg.AttestorURL, SealID: cfg.Attestation.SealID, Priv: agentSealPriv, Token: cfg.StatusBinding.Token},
		Blobs: func(ctx context.Context, root [32]byte, at dataplane.Location) ([]byte, error) {
			return dataplane.Download(ctx, "0x"+hex.EncodeToString(root[:]), at)
		},
		CloneID:         res.agentID,
		SealPriv:        agentSealPriv,
		AgentKEM:        res.agentKEM,
		FallbackIndexer: cfg.FallbackIndexer,
		Committed:       committed,
		Files:           files,
		Tasks:           tasks,
		Exclusive:       w.Exclusive,
		Commit: func(ctx context.Context, up *uploader.UpstreamCommit) error {
			if sealedProxy.OwnerLocked() {
				return merge.ErrOwnerChanged
			}
			if err := upload.ApplyWith(ctx, w.Read(ctx), up); err != nil {
				return err
			}
			commitSucceeded(cfg.AttestorURL, agentSealPriv, cfg.Attestation.SealID, cfg.StatusBinding)
			return nil
		},
		Funds: upload.FundsFor,
		PlanFunds: func(ctx context.Context, up *uploader.UpstreamCommit) (uploader.WalletFunds, uploader.CommitPlan, error) {
			p, err := upload.PlanCommit(ctx, w.Read(ctx), up)
			if err != nil {
				return uploader.WalletFunds{}, p, err
			}
			f, err := upload.CommitFunds(ctx, p)
			return f, p, err
		},
		Carry:          upload.CarryUpstream,
		Attested:       upload.ThroughAttestor(),
		RestartHarness: restartHarness,
		Stopping:       stopping,
	}
	if b, ok := any(adapter).(framework.BusyReporter); ok {
		deps.Busy = b.Busy
	}
	svc := merge.New(deps)
	sealedProxy.SetMergeRecord(framework.StatePath(ownerMergesFile))
	sealedProxy.SetMerge(svc)
}
