package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"seal-verify/internal/framework"
	"seal-verify/internal/privsep"
)

// The harness's owner tasks (0g-harness docs/PROTOCOL.md, Tasks), driven by
// sealed for an upstream merge (framework.TaskRunner, internal/merge), and
// the removal of one tracked unit (framework.EntryRemover).

// tasksBridgeURL is the harness's task route. A var so tests can point it at
// a stub.
var tasksBridgeURL = fmt.Sprintf("http://127.0.0.1:%d/v1/tasks", bridgePort)

var activitiesBridgeURL = fmt.Sprintf("http://127.0.0.1:%d/v1/activities", bridgePort)

// taskHTTPTimeout bounds one call to the task route.
const taskHTTPTimeout = 30 * time.Second

// taskHome is the harness's HOME (spawn.go), below which the harness accepts
// a task workspace. A var so tests can redirect it.
var taskHome = privsep.AgentHome

// TaskHome implements framework.TaskRunner.
func (a *Adapter) TaskHome() string { return taskHome() }

// CreateTask implements framework.TaskRunner: POST /v1/tasks. An id the
// harness already has (409 id-taken) is the same task created before.
func (a *Adapter) CreateTask(ctx context.Context, spec framework.TaskSpec) error {
	body := map[string]any{
		"id":            spec.ID,
		"title":         spec.Title,
		"workspace":     map[string]string{"dir": spec.Workspace},
		"instructions":  spec.Instructions,
		"prompt":        spec.Prompt,
		"outcome_tools": spec.OutcomeTools,
		"metadata":      spec.Metadata,
	}
	if spec.NoMemoryWrites {
		body["memory_writes"] = false
	}
	status, raw, err := a.taskCall(ctx, http.MethodPost, tasksBridgeURL, body)
	if err != nil {
		return fmt.Errorf("harness.CreateTask: %w", err)
	}
	var view []byte
	switch {
	case status == http.StatusCreated || status == http.StatusOK:
		view = raw
	case status == http.StatusConflict && taskErrorCode(raw) == "id-taken":
		var taken struct {
			Task json.RawMessage `json:"task"`
		}
		_ = json.Unmarshal(raw, &taken)
		view = taken.Task
	default:
		return fmt.Errorf("harness.CreateTask: harness answered %d: %s", status, taskErrorDetail(raw))
	}
	if spec.NoMemoryWrites && !keepsNoMemory(view) {
		// A harness from before memory_writes took it as a task that keeps
		// memories, and may have started it: stop it.
		err := fmt.Errorf("harness.CreateTask: this harness cannot run a task that keeps no memories (memory_writes); it needs a newer 0g-harness")
		if aerr := a.ArchiveTask(ctx, spec.ID); aerr != nil {
			return fmt.Errorf("%w; stopping the task it created: %v", err, aerr)
		}
		return err
	}
	return nil
}

// keepsNoMemory reports whether a task as the harness shows it keeps no
// memories (`memory_writes: false`). A harness from before memory_writes
// shows no such field: its tasks keep memories.
func keepsNoMemory(view []byte) bool {
	var t struct {
		MemoryWrites *bool `json:"memory_writes"`
	}
	if err := json.Unmarshal(view, &t); err != nil {
		return false
	}
	return t.MemoryWrites != nil && !*t.MemoryWrites
}

// Task implements framework.TaskRunner: GET /v1/tasks/{id}. The summary is
// the latest run's report_complete record: its headline, its summary and
// what it lists as not done (0g-harness outcome-tools: notDone is a list).
// The report is read field by field and leniently: a field shaped otherwise
// is left out of the summary, never makes the task's state unreadable.
func (a *Adapter) Task(ctx context.Context, id string) (framework.TaskState, error) {
	status, raw, err := a.taskCall(ctx, http.MethodGet, tasksBridgeURL+"/"+url.PathEscape(id), nil)
	if err != nil {
		return framework.TaskState{}, fmt.Errorf("harness.Task: %w", err)
	}
	if status != http.StatusOK {
		return framework.TaskState{}, fmt.Errorf("harness.Task: harness answered %d: %s", status, taskErrorDetail(raw))
	}
	var t struct {
		State   string `json:"state"`
		Reason  string `json:"reason"`
		Outcome []struct {
			Tool      string                     `json:"tool"`
			Arguments map[string]json.RawMessage `json:"arguments"`
		} `json:"outcome"`
	}
	if err := json.Unmarshal(raw, &t); err != nil || t.State == "" {
		return framework.TaskState{}, fmt.Errorf("harness.Task: unreadable task: %s", taskErrorDetail(raw))
	}
	out := framework.TaskState{State: t.State, Reason: t.Reason}
	for i := len(t.Outcome) - 1; i >= 0; i-- {
		r := t.Outcome[i]
		if r.Tool != "report_complete" {
			continue
		}
		var parts []string
		for _, k := range []string{"headline", "summary"} {
			if p := strings.Join(reportText(r.Arguments[k]), "\n"); p != "" {
				parts = append(parts, p)
			}
		}
		nd := reportText(r.Arguments["notDone"])
		out.NotDone = nd
		switch len(nd) {
		case 0:
		case 1:
			parts = append(parts, "Not done: "+nd[0])
		default:
			parts = append(parts, "Not done:\n- "+strings.Join(nd, "\n- "))
		}
		out.Summary = strings.Join(parts, "\n\n")
		break
	}
	return out, nil
}

// reportText reads one report field: a string, or a list of strings, as its
// non-blank lines. Anything else reads as nothing.
func reportText(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		if one = strings.TrimSpace(one); one != "" {
			return []string{one}
		}
		return nil
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		return nil
	}
	var out []string
	for _, s := range many {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Busy implements framework.BusyReporter: a task queued or working
// (GET /v1/tasks?state=queued,working), or any turn, background command or
// subagent queued or in progress (GET /v1/activities?status=active).
func (a *Adapter) Busy(ctx context.Context) (bool, error) {
	for _, target := range []string{
		tasksBridgeURL + "?state=queued,working&limit=1",
		activitiesBridgeURL + "?status=active&limit=1",
	} {
		status, raw, err := a.taskCall(ctx, http.MethodGet, target, nil)
		if err != nil {
			return false, fmt.Errorf("harness.Busy: %w", err)
		}
		if status != http.StatusOK {
			return false, fmt.Errorf("harness.Busy: harness answered %d: %s", status, taskErrorDetail(raw))
		}
		var list struct {
			Data []json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return false, fmt.Errorf("harness.Busy: %w", err)
		}
		if len(list.Data) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// ArchiveTask implements framework.TaskRunner: POST /v1/tasks/{id}/archive.
func (a *Adapter) ArchiveTask(ctx context.Context, id string) error {
	status, raw, err := a.taskCall(ctx, http.MethodPost, tasksBridgeURL+"/"+url.PathEscape(id)+"/archive", map[string]any{})
	if err != nil {
		return fmt.Errorf("harness.ArchiveTask: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("harness.ArchiveTask: harness answered %d: %s", status, taskErrorDetail(raw))
	}
	return nil
}

// taskCall sends one request to the task route with the bridge token and
// returns the status and up to 1 MiB of the answer.
func (a *Adapter) taskCall(ctx context.Context, method, target string, body any) (int, []byte, error) {
	a.mu.RLock()
	token := a.bridgeToken
	a.mu.RUnlock()
	if token == "" {
		return 0, nil, fmt.Errorf("harness not started yet")
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, taskHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

// taskErrorCode is the harness error answer's code ({"error":{"code"}}).
func taskErrorCode(raw []byte) string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	return e.Error.Code
}

// taskErrorDetail is what an error answer says, for a log line.
func taskErrorDetail(raw []byte) string {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
		if e.Error.Code != "" {
			return e.Error.Code + ": " + e.Error.Message
		}
		return e.Error.Message
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// RemoveEntry implements framework.EntryRemover: the persona back to empty
// (its default), or one skill or memory gone. Whatever sits at the entry's
// name is removed without following a link (privsep.RemoveAll).
func (a *Adapter) RemoveEntry(ctx context.Context, role, path string) error {
	switch role {
	case "APPEND_SYSTEM.md":
		if path != "" {
			return fmt.Errorf("harness.RemoveEntry[%s]: a leaf role has no entry %q", role, path)
		}
		if err := ensureDir(dshHome); err != nil {
			return fmt.Errorf("harness.RemoveEntry[%s]: %w", role, err)
		}
		if err := privsep.WriteFile(appendSystemPath(), nil, 0o644); err != nil {
			return fmt.Errorf("harness.RemoveEntry[%s]: %w", role, err)
		}
		return nil
	case "skills/":
		slug, err := skillDirSlug(path)
		if err != nil {
			if slug, err = skillFileSlug(path); err != nil {
				return fmt.Errorf("harness.RemoveEntry[skills/]: %w", err)
			}
		}
		return removeIn(role, skillsDir(), slug)
	case "memory/", "memory-public/":
		name, err := memoryFileName(path)
		if err != nil {
			return fmt.Errorf("harness.RemoveEntry[%s]: %w", role, err)
		}
		return removeIn(role, memoryRoleDir(role), name)
	}
	return framework.ErrUnsupportedDim
}

func removeIn(role, dir, name string) error {
	if err := privsep.RemoveAll(filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("harness.RemoveEntry[%s]: %w", role, err)
	}
	return nil
}

var (
	_ framework.TaskRunner   = (*Adapter)(nil)
	_ framework.EntryRemover = (*Adapter)(nil)
)
