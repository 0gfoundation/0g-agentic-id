package framework

import "context"

// TaskRunner is implemented by adapters whose framework runs owner tasks in
// the background: a piece of work with its own session and workspace, ended
// by an outcome the agent records (0g-harness /v1/tasks). sealed hands an
// upstream merge to the agent this way (internal/merge).
type TaskRunner interface {
	// TaskHome is the directory every task workspace must lie below (the
	// framework process's HOME).
	TaskHome() string
	// CreateTask creates the task. Creating a task whose id is taken by
	// that same task again is not an error.
	CreateTask(ctx context.Context, spec TaskSpec) error
	// Task reports where the task stands.
	Task(ctx context.Context, id string) (TaskState, error)
	// ArchiveTask stops the task and closes its records.
	ArchiveTask(ctx context.Context, id string) error
}

// TaskSpec is one task for TaskRunner.CreateTask.
type TaskSpec struct {
	ID    string
	Title string
	// Workspace is the task's working directory, an existing directory
	// below TaskHome.
	Workspace string
	// Instructions are added to the task agent's system prompt.
	Instructions string
	// Prompt is the task's first input.
	Prompt string
	// OutcomeTools names the outcome tools the agent may record with.
	OutcomeTools []string
	// Metadata is kept with the task.
	Metadata map[string]string
	// NoMemoryWrites: the task keeps no memories. Its agent has no memory
	// tools and nothing is extracted from its conversation into long-term
	// memory (0g-harness `memory_writes: false`). For work on content from
	// someone other than the owner. A runner that cannot keep memory writes
	// off refuses the task.
	NoMemoryWrites bool
}

// TaskState is what TaskRunner.Task reports.
type TaskState struct {
	// State is queued, working, idle, needs-input, done, failed or archived.
	State string
	// Reason qualifies failed (error, interrupted).
	Reason string
	// Summary is the done outcome's report, when the task has one.
	Summary string
	// NotDone is what that report lists as not done.
	NotDone []string
}

// EntryRemover is implemented by adapters that can remove one tracked unit
// from disk: a manifest role's entry by its path, or a leaf role's content
// (path "", back to the role's default). An upstream merge applies a
// deletion through it (internal/merge); a unit that is already gone is not
// an error.
type EntryRemover interface {
	RemoveEntry(ctx context.Context, role, path string) error
}

// BusyReporter is a framework that can tell whether it is working now, so
// a restart sealed starts on its own does not cut work off.
type BusyReporter interface {
	// Busy reports whether a task runs or any turn, background command or
	// subagent is in progress.
	Busy(ctx context.Context) (bool, error)
}
