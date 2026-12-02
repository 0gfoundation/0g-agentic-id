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
}

func TestTask_AnyReportShapeKeepsTheStateReadable(t *testing.T) {
	cases := []struct{ args, want string }{
		{`{"headline":"H","summary":"S","notDone":[]}`, "H\n\nS"},
		{`{"headline":"H","summary":"S","notDone":["a"," ","b"]}`, "H\n\nS\n\nNot done:\n- a\n- b"},
		{`{"headline":"H","summary":"S","notDone":"left x"}`, "H\n\nS\n\nNot done: left x"},
		{`{"headline":7,"summary":{"x":1},"notDone":[1,2]}`, ""},
		{`{}`, ""},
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
		if st.State != "done" || st.Summary != c.want {
			t.Fatalf("%s: state %q summary %q, want %q", c.args, st.State, st.Summary, c.want)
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
