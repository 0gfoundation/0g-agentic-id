package merge

import (
	"context"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
)

// useOldKeys gives the base roles in refs the keys the source had when the
// clone merged them.
//
// LEGACY(ecies-data-key): a role keeps its data key across versions, except
// that a source with ECIES keys moves to new ones once (uploader.Rekey). The
// base from before the move does not open with the key in theirs, so the
// attestor is asked for the keys at the record's block. Without them (an
// attestor or a node that cannot tell) the key in theirs stays, and a role it
// does not open has no base.
func (s *Service) useOldKeys(ctx context.Context, rec *Record, tv *theirsVersion, refs map[string]*roleRef) {
	changed := len(rec.Deferred) > 0
	for role, r := range refs {
		t := tv.refs[role]
		changed = changed || (t != nil && t.DataHash != r.DataHash)
	}
	if !tv.hybrid || rec.Block == 0 || !changed {
		return
	}
	d := s.deps
	ans, err := d.Attestor.MergeKeys(ctx, rec.Block)
	if err != nil {
		logger.Logf("merge: the source's keys at block %d, where the clone last merged: %v", rec.Block, err)
		return
	}
	if ans.Source == nil || ans.Source.String() != rec.SourceAgentID {
		logger.Logf("merge: the attestor answered for source %v at block %d, the record names %s", ans.Source, rec.Block, rec.SourceAgentID)
		return
	}
	for _, e := range ans.Entries {
		role, _ := descriptionOf(e.Description, "")
		r := refs[role]
		// A role gone from theirs has no key: the plan tells it by that.
		if r == nil || r.Key == nil || r.DataHash != e.DataHash {
			continue
		}
		key, err := dataplane.OpenDataKey(e.SealedKey, d.SealPriv, d.AgentKEM)
		if err != nil {
			logger.Logf("merge: open the source's %s key at block %d: %v", role, rec.Block, err)
			continue
		}
		r.Key = key
	}
}
