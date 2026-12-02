package harness

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"seal-verify/internal/framework"
)

// stubTasks points the task route at a test server for the duration of t.
func stubTasks(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	prev := tasksBridgeURL
	tasksBridgeURL = srv.URL + "/v1/tasks"
	t.Cleanup(func() { tasksBridgeURL = prev; srv.Close() })
}

func TestCreateTask_PostsTheSpecWithTheBridgeToken(t *testing.T) {
	var got map[string]any
	var auth, method, path string
	stubTasks(t, func(w http.ResponseWriter, r *http.Request) {
		auth, method, path = r.Header.Get("Authorization"), r.Method, r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"task-merge-1","state":"queued"}`))
	})
	a := New()
	a.bridgeToken = "tok"
	err := a.CreateTask(context.Background(), framework.TaskSpec{
		ID: "task-merge-1", Title: "Merge", Workspace: "/home/agent/tasks/merge-1",
		Instructions: "inst", Prompt: "go", OutcomeTools: []string{"raise_question", "report_complete"},
		Metadata: map[string]string{"kind": "upstream-merge", "merge_id": "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tok" || method != http.MethodPost || path != "/v1/tasks" {
		t.Fatalf("bridge saw %s %s auth=%q", method, path, auth)
	}
	ws, _ := got["workspace"].(map[string]any)
	md, _ := got["metadata"].(map[string]any)
	tools, _ := got["outcome_tools"].([]any)
	if got["id"] != "task-merge-1" || ws["dir"] != "/home/agent/tasks/merge-1" || got["instructions"] != "inst" ||
		got["prompt"] != "go" || md["kind"] != "upstream-merge" || len(tools) != 2 {
		t.Fatalf("body = %v", got)
	}
}

func TestCreateTask_TakenIDIsTheSameTaskOtherRefusalsFail(t *testing.T) {
	code := "id-taken"
	stubTasks(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"` + code + `","message":"x"}}`))
	})
	a := New()
	a.bridgeToken = "tok"
	if err := a.CreateTask(context.Background(), framework.TaskSpec{ID: "task-x"}); err != nil {
		t.Fatalf("id-taken: %v", err)
	}
	code = "busy"
	if err := a.CreateTask(context.Background(), framework.TaskSpec{ID: "task-x"}); err == nil || !strings.Contains(err.Error(), "busy: x") {
		t.Fatalf("err = %v", err)
	}
	a.bridgeToken = ""
	if err := a.CreateTask(context.Background(), framework.TaskSpec{ID: "task-x"}); err == nil {
		t.Fatal("a call before the harness started went out")
	}
}

// A task that keeps no memories is asked for with memory_writes false, and
// refused (and stopped) when the harness shows it keeping memories: a
// harness from before memory_writes, or a task of that id made without it.
func TestCreateTask_NoMemoryWritesIsKeptOrRefused(t *testing.T) {
	var got map[string]any
	var status int
	var answer string
	var archived []string
	stubTasks(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/archive") {
			archived = append(archived, r.URL.Path)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		b, _ := io.ReadAll(r.Body)
		got = nil
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	})
	a := New()
	a.bridgeToken = "tok"
	spec := framework.TaskSpec{ID: "task-merge-1", NoMemoryWrites: true}
	for _, c := range []struct {
		status  int
		answer  string
		refused bool
	}{
		{http.StatusCreated, `{"id":"task-merge-1","memory_writes":false}`, false},
		{http.StatusConflict, `{"error":{"code":"id-taken"},"task":{"id":"task-merge-1","memory_writes":false}}`, false},
		{http.StatusCreated, `{"id":"task-merge-1","state":"queued"}`, true},
		{http.StatusCreated, `{"id":"task-merge-1","memory_writes":true}`, true},
		{http.StatusConflict, `{"error":{"code":"id-taken"},"task":{"id":"task-merge-1"}}`, true},
	} {
		status, answer, archived = c.status, c.answer, nil
		err := a.CreateTask(context.Background(), spec)
		if v, ok := got["memory_writes"]; !ok || v != false {
			t.Fatalf("%s: body = %v; want memory_writes false", c.answer, got)
		}
		switch {
		case c.refused && (err == nil || !strings.Contains(err.Error(), "keeps no memories") || len(archived) != 1):
			t.Errorf("%s: err %v, archived %v; want refused and stopped", c.answer, err, archived)
		case !c.refused && (err != nil || len(archived) != 0):
			t.Errorf("%s: err %v, archived %v", c.answer, err, archived)
		}
	}
	// A task that may keep memories is asked for without the field.
	status, answer = http.StatusCreated, `{"id":"task-x"}`
	if err := a.CreateTask(context.Background(), framework.TaskSpec{ID: "task-x"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["memory_writes"]; ok {
		t.Fatalf("body = %v; want no memory_writes", got)
	}
}

func TestTask_ReadsStateAndTheReport(t *testing.T) {
	var path string
	// A report_complete record as 0g-harness records it (src/outcome-tools.mjs):
	// notDone and verify are lists, howVerified a bullet string.
	stubTasks(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte(`{"id":"task-m","state":"done","outcome":[
			{"tool":"raise_question","arguments":{"question":"?"}},
			{"tool":"report_complete","arguments":{"headline":"Merged 3 skills","summary":"Took two, merged one.",
			 "howVerified":"- read result/skills","notDone":["Refused tool.sh"],"verify":["skills/a"]}}]}`))
	})
	a := New()
	a.bridgeToken = "tok"
	st, err := a.Task(context.Background(), "task-m")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/v1/tasks/task-m" || st.State != "done" {
		t.Fatalf("path %s state %q", path, st.State)
	}
	if st.Summary != "Merged 3 skills\n\nTook two, merged one.\n\nNot done: Refused tool.sh" {
		t.Fatalf("summary = %q", st.Summary)
	}
	if len(st.NotDone) != 1 || st.NotDone[0] != "Refused tool.sh" {
		t.Fatalf("not done = %q", st.NotDone)
	}
}

func TestTask_AnyReportShapeKeepsTheStateReadable(t *testing.T) {
	cases := []struct {
		args, want string
		notDone    int
	}{
		{`{"headline":"H","summary":"S","notDone":[]}`, "H\n\nS", 0},
		{`{"headline":"H","summary":"S","notDone":["a"," ","b"]}`, "H\n\nS\n\nNot done:\n- a\n- b", 2},
		{`{"headline":"H","summary":"S","notDone":"left x"}`, "H\n\nS\n\nNot done: left x", 1},
		{`{"headline":7,"summary":{"x":1},"notDone":[1,2]}`, "", 0},
		{`{}`, "", 0},
	}
	for _, c := range cases {
		body := `{"id":"task-m","state":"done","outcome":[{"tool":"report_complete","arguments":` + c.args + `}]}`
		stubTasks(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
		a := New()
		a.bridgeToken = "tok"
		st, err := a.Task(context.Background(), "task-m")
		if err != nil {
			t.Fatalf("%s: %v", c.args, err)
		}
		if st.State != "done" || st.Summary != c.want || len(st.NotDone) != c.notDone {
			t.Fatalf("%s: state %q summary %q not done %q, want %q and %d", c.args, st.State, st.Summary, st.NotDone, c.want, c.notDone)
		}
	}
}

func TestArchiveTask(t *testing.T) {
	var method, path string
	stubTasks(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		_, _ = w.Write([]byte(`{"id":"task-m","state":"archived"}`))
	})
	a := New()
	a.bridgeToken = "tok"
	if err := a.ArchiveTask(context.Background(), "task-m"); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || path != "/v1/tasks/task-m/archive" {
		t.Fatalf("%s %s", method, path)
	}
}

func TestRemoveEntry(t *testing.T) {
	dshHome = t.TempDir()
	a := New()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(appendSystemPath(), []byte("persona"), 0o644))
	must(os.MkdirAll(filepath.Join(skillsDir(), "s"), 0o755))
	must(os.WriteFile(filepath.Join(skillsDir(), "s", "SKILL.md"), []byte("x"), 0o644))
	must(os.WriteFile(filepath.Join(skillsDir(), "flat.md"), []byte("x"), 0o644))
	must(os.MkdirAll(publicMemoryDir(), 0o755))
	must(os.WriteFile(filepath.Join(publicMemoryDir(), "m.md"), []byte("x"), 0o644))

	must(a.RemoveEntry(ctx, "APPEND_SYSTEM.md", ""))
	if b, err := os.ReadFile(appendSystemPath()); err != nil || len(b) != 0 {
		t.Fatalf("persona = %q, %v; want empty", b, err)
	}
	if got, _ := a.EvolutionFor(ctx, "APPEND_SYSTEM.md"); got != nil {
		t.Fatalf("persona plaintext = %q, want the default", got)
	}
	must(a.RemoveEntry(ctx, "skills/", "s/"))
	must(a.RemoveEntry(ctx, "skills/", "flat.md"))
	must(a.RemoveEntry(ctx, "memory-public/", "m.md"))
	for _, p := range []string{filepath.Join(skillsDir(), "s"), filepath.Join(skillsDir(), "flat.md"), filepath.Join(publicMemoryDir(), "m.md")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still there (%v)", p, err)
		}
	}
	// Already gone is not an error; a path that leaves the role is.
	must(a.RemoveEntry(ctx, "memory/", "gone.md"))
	for _, p := range []string{"../x.md", "a/b.md", "../"} {
		if err := a.RemoveEntry(ctx, "skills/", p); err == nil {
			t.Fatalf("RemoveEntry(skills/, %q) succeeded", p)
		}
	}
	if err := a.RemoveEntry(ctx, "framework", ""); err == nil {
		t.Fatal("the framework role was removable")
	}
}

func TestBusy_AskTasksAndActivities(t *testing.T) {
	srv := httptest.NewServer(nil)
	t.Cleanup(srv.Close)
	var tasks, activities string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != "queued,working" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("tasks asked %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(tasks))
	})
	mux.HandleFunc("/v1/activities", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("status") != "active" {
			t.Errorf("activities asked %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(activities))
	})
	srv.Config.Handler = mux
	prevT, prevA := tasksBridgeURL, activitiesBridgeURL
	tasksBridgeURL, activitiesBridgeURL = srv.URL+"/v1/tasks", srv.URL+"/v1/activities"
	t.Cleanup(func() { tasksBridgeURL, activitiesBridgeURL = prevT, prevA })

	a := New()
	a.bridgeToken = "tok"
	for _, tc := range []struct {
		tasks, activities string
		want              bool
	}{
		{`{"object":"list","data":[]}`, `{"object":"list","data":[]}`, false},
		{`{"object":"list","data":[{"id":"task-1"}]}`, `{"object":"list","data":[]}`, true},
		{`{"object":"list","data":[]}`, `{"object":"list","data":[{"id":"resp_1"}]}`, true},
	} {
		tasks, activities = tc.tasks, tc.activities
		got, err := a.Busy(context.Background())
		if err != nil || got != tc.want {
			t.Errorf("tasks %s, activities %s: busy %v (%v); want %v", tc.tasks, tc.activities, got, err, tc.want)
		}
	}
	tasks = `not json`
	if _, err := a.Busy(context.Background()); err == nil {
		t.Error("an unreadable answer reported an answer")
	}
}
