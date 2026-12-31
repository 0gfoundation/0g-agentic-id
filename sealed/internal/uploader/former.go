package uploader

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
)

type place struct {
	home       Home
	storage    StorageClient
	storageTag string
	indexerURL string
	loose      map[[32]byte]int64
	deleted    map[[32]byte]int64
	pending    *pendingUploads
	uploaded   *uploadedBlobs
}

func newPlace(storage StorageClient, indexerURL string) place {
	return place{storage: storage, indexerURL: indexerURL, loose: map[[32]byte]int64{}, deleted: map[[32]byte]int64{}, pending: &pendingUploads{}, uploaded: &uploadedBlobs{}}
}

func (u *Uploader) Stays() string {
	if refused := u.stays.Load(); refused != nil {
		return refused.Error()
	}
	return ""
}

func (u *Uploader) apply(ctx context.Context, read func() map[string][]byte, up *UpstreamCommit, mode applyMode) error {
	for _, r := range u.adapter.Roles() {
		lock := u.lockFor(r.Name)
		lock.Lock()
		defer lock.Unlock()
	}
	err := u.save(ctx, read, up, mode)
	var deleted *Deleted
	if errors.As(err, &deleted) && u.home != nil {
		logger.Logf("uploader.Apply: %v; it is put together again without them", deleted)
		u.lose(deleted)
		err = u.save(ctx, read, up, mode)
	}
	if err == nil {
		u.stays.Store(nil)
		return nil
	}
	var refused *dataplane.Refused
	if !errors.As(err, &refused) || refused.Source || u.isMoved || mode.last || ctx.Err() != nil {
		return err
	}
	logger.Logf("uploader.Apply: the agent's own storage account takes nothing (%v); this save goes to the old storage, where its data is", refused)
	u.stays.Store(refused)
	u.place, u.former = u.former, u.place
	defer func() { u.place, u.former = u.former, u.place }()
	late := u.save(ctx, read, up, mode)
	if late == nil || ofTheCommit(late) || ctx.Err() != nil {
		return late
	}
	return fmt.Errorf("%w; on the old storage: %v", err, late)
}

func ofTheCommit(err error) bool {
	var later *Later
	var closed *Closed
	var answered *Answered
	return errors.Is(err, ErrUnsettled) || errors.Is(err, ErrStale) || errors.As(err, &later) || errors.As(err, &closed) || errors.As(err, &answered)
}

func anyOnV2(entries []chain.IntelligentData) bool {
	return slices.ContainsFunc(entries, func(e chain.IntelligentData) bool { return pointerOf(e.DataDescription).V2() })
}
