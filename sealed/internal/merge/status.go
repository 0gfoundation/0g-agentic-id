package merge

import (
	"encoding/json"
	"errors"
	"io/fs"

	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
)

// State is where a merge stands.
type State string

const (
	StateChecking   State = "checking"
	StatePulling    State = "pulling"
	StateMerging    State = "merging"
	StateApplying   State = "applying"
	StateCommitted  State = "committed"
	StateNothingNew State = "nothing-new"
	StateFailed     State = "failed"
)

// Terminal reports whether s is an end state.
func (s State) Terminal() bool {
	return s == StateCommitted || s == StateNothingNew || s == StateFailed
}

// Status is the current or last merge, as GET /_seal/merge returns it.
type Status struct {
	MergeID       string `json:"merge_id"`
	State         State  `json:"state"`
	Reason        string `json:"reason,omitempty"`
	SourceAgentID string `json:"source_agent_id,omitempty"`
	TaskID        string `json:"task_id,omitempty"`
	StartedAt     int64  `json:"started_at"`
	UpdatedAt     int64  `json:"updated_at"`
	// Summary is the merge task's report (committed), or what a merge with
	// nothing for the agent did.
	Summary string `json:"summary,omitempty"`
	// Note says what the merge could not use (no base, a role it could not
	// open), when anything.
	Note string `json:"note,omitempty"`
	// Units counts the plan's units: those code decided (auto-take) and
	// those the agent decides.
	Units *UnitCounts `json:"units,omitempty"`
	// Deferred names the units a committed merge left for the owner: the
	// clone kept its own version, and the next merge brings them back.
	Deferred []string `json:"deferred,omitempty"`
}

// UnitCounts counts a plan's units.
type UnitCounts struct {
	Auto  int `json:"auto"`
	Agent int `json:"agent"`
}

// statusFile is the last merge's status, in sealed's root-only state
// directory (framework.StateDir), so a restarted sealed still answers it.
const statusFile = "merge-status.json"

// persisted is what statusFile holds: the status, and where the merge's
// files are, for the cleanup after an interrupted one.
type persisted struct {
	Status    Status `json:"status"`
	Workspace string `json:"workspace,omitempty"`
}

func loadStatus() (persisted, bool) {
	b, err := framework.ReadState(statusFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			logger.Logf("merge: read %s: %v", statusFile, err)
		}
		return persisted{}, false
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil || p.Status.MergeID == "" {
		logger.Logf("merge: %s is unreadable; no last merge", statusFile)
		return persisted{}, false
	}
	return p, true
}

func saveStatus(p persisted) {
	b, err := json.Marshal(p)
	if err == nil {
		err = framework.WriteState(statusFile, b)
	}
	if err != nil {
		logger.Logf("merge: keep the status: %v", err)
	}
}
