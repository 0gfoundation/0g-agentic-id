package merge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"

	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/privsep"
)

// journalDir holds the journal of an apply in progress, in sealed's
// root-only state directory: what each unit the apply writes held before,
// so the units can be put back when the commit does not land — also by the
// next sealed, when this one stops between the first write and the end of
// the commit (Recover).
const journalDir = "merge-apply"

// journalReadLimit bounds reading back one unit's previous bytes: a unit is
// a file or a packed skill directory, each under its own limit when it was
// read (privsep.LimitTracked, manifest's pack limit).
const journalReadLimit = 1 << 30

// journal is what journalDir/index.json holds.
type journal struct {
	MergeID string `json:"merge_id"`
	// Source and Digest name the record the commit carries
	// (uploader.UpstreamCommit): the commit landed when the clone's upstream
	// entry on chain names them.
	Source  string         `json:"source"`
	Digest  string         `json:"digest"`
	Entries []journalEntry `json:"entries"`
	// Committing: the commit started, so a transaction may be out. Before
	// it, none can be: the units go back without asking the chain.
	Committing bool `json:"committing,omitempty"`

	dir string
}

// journalEntry is one unit the apply wrote.
type journalEntry struct {
	Role string `json:"role"`
	Path string `json:"path"`
	// PrevPresent: the unit existed before; its bytes are in PrevFile
	// (raw, as the adapter reads and restores them).
	PrevPresent bool   `json:"prev_present"`
	PrevFile    string `json:"prev_file,omitempty"`
	// Wrote is the hash of what the apply wrote ("" when it removed the
	// unit). A unit that no longer holds it was written again since, and is
	// left as it is.
	Wrote string `json:"wrote"`
}

func (e journalEntry) unit() Unit { return Unit{Role: e.Role, Path: e.Path} }

// openJournal starts the journal of an apply, replacing any left.
func openJournal(mergeID, source, digest string) (*journal, error) {
	dir := framework.StatePath(journalDir)
	if err := privsep.RemoveAll(dir); err != nil {
		return nil, err
	}
	if _, err := framework.StateSubdir(journalDir); err != nil {
		return nil, err
	}
	j := &journal{MergeID: mergeID, Source: source, Digest: digest, dir: dir}
	return j, j.save()
}

// add records a unit before the apply writes it: its previous bytes first,
// then the index naming them.
func (j *journal) add(u Unit, prev []byte, prevPresent bool, wrote string) error {
	e := journalEntry{Role: u.Role, Path: u.Path, PrevPresent: prevPresent, Wrote: wrote}
	if prevPresent {
		e.PrevFile = "prev-" + strconv.Itoa(len(j.Entries))
		if err := privsep.WriteFileSync(filepath.Join(j.dir, e.PrevFile), prev, 0o600); err != nil {
			return err
		}
	}
	j.Entries = append(j.Entries, e)
	return j.save()
}

// committing records, before the commit starts, that a transaction may be
// out from now on.
func (j *journal) committing() error {
	j.Committing = true
	return j.save()
}

func (j *journal) prev(e journalEntry) ([]byte, error) {
	if !e.PrevPresent {
		return nil, nil
	}
	return privsep.ReadFile(filepath.Join(j.dir, e.PrevFile), journalReadLimit)
}

func (j *journal) save() error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return privsep.WriteFileSync(filepath.Join(j.dir, "index.json"), b, 0o600)
}

// remove ends the journal.
func (j *journal) remove() {
	if err := privsep.RemoveAll(j.dir); err != nil {
		logger.Logf("merge: remove the apply journal: %v", err)
	}
}

// loadJournal reads a journal left by an apply that did not end; false when
// there is none.
func loadJournal() (*journal, bool, error) {
	dir := framework.StatePath(journalDir)
	b, err := privsep.ReadFile(filepath.Join(dir, "index.json"), privsep.LimitConfig)
	if errors.Is(err, fs.ErrNotExist) {
		if _, serr := privsep.Lstat(dir); serr == nil {
			// Started, nothing written yet.
			return &journal{dir: dir}, true, nil
		}
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	j := &journal{dir: dir}
	if err := json.Unmarshal(b, j); err != nil {
		return nil, false, fmt.Errorf("the apply journal is unreadable: %w", err)
	}
	return j, true, nil
}

// isNotExist reports a unit read that found nothing.
func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
