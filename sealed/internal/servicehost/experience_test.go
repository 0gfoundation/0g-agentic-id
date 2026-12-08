package servicehost

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseExperience(t *testing.T) {
	skills := map[string]bool{"research": true, "writing": true}
	ok := `{"v":1,"outcome":"ok","skills":["writing","research"],"send_backs":{"research":1},"tool_errors":{"web_fetch":2},"tool_calls":9,"steps":4,"rating":1,"lesson":"Price tiers are easy to miss in competitor reports; check the pricing page first."}`
	r, err := ParseExperience([]byte(ok), skills)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.Skills, ",") != "research,writing" || r.SendBacks["research"] != 1 || r.ToolErrors["web_fetch"] != 2 || *r.Rating != 1 {
		t.Fatalf("report = %+v", r)
	}
	for name, body := range map[string]string{
		"unknown field":         `{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0,"hirer":"x"}`,
		"version":               `{"v":2,"outcome":"ok","skills":[],"tool_calls":0,"steps":0}`,
		"outcome":               `{"v":1,"outcome":"great","skills":[],"tool_calls":0,"steps":0}`,
		"skill not given":       `{"v":1,"outcome":"ok","skills":["secrets"],"tool_calls":0,"steps":0}`,
		"skill twice":           `{"v":1,"outcome":"ok","skills":["research","research"],"tool_calls":0,"steps":0}`,
		"send-back elsewhere":   `{"v":1,"outcome":"ok","skills":[],"send_backs":{"other":1},"tool_calls":0,"steps":0}`,
		"tool name":             `{"v":1,"outcome":"ok","skills":[],"tool_errors":{"rm -rf /":1},"tool_calls":0,"steps":0}`,
		"negative count":        `{"v":1,"outcome":"ok","skills":[],"tool_calls":-1,"steps":0}`,
		"rating":                `{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0,"rating":5}`,
		"long lesson":           `{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0,"lesson":"` + strings.Repeat("x", maxExperienceLesson+1) + `"}`,
		"control character":     `{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0,"lesson":"a\u0007b"}`,
		"lesson and dropped":    `{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0,"lesson":"x","lesson_dropped":true}`,
		"two values":            `{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0}{}`,
		"not an object":         `[1]`,
		"too large":             `{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0,"lesson":"` + strings.Repeat("y", MaxExperienceBody) + `"}`,
		"too many tool errors":  fmt.Sprintf(`{"v":1,"outcome":"ok","skills":[],"tool_calls":0,"steps":0,"tool_errors":{%s}}`, manyCounts(maxExperienceNames+1)),
		"send-back count range": `{"v":1,"outcome":"ok","skills":[],"send_backs":{"research":100001},"tool_calls":0,"steps":0}`,
	} {
		if _, err := ParseExperience([]byte(body), skills); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func manyCounts(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`"t%d":1`, i)
	}
	return strings.Join(parts, ",")
}

func TestExperienceQueueKeepsTheNewest(t *testing.T) {
	var q experienceQueue
	for i := 0; i < maxQueuedExperiences+5; i++ {
		q.push(Experience{Service: fmt.Sprint(i)})
	}
	items, dropped := q.take()
	if len(items) != maxQueuedExperiences || dropped != 5 || items[0].Service != "5" {
		t.Fatalf("take = %d items (first %q), %d dropped", len(items), items[0].Service, dropped)
	}
	if again, d := q.take(); len(again) != 0 || d != 0 {
		t.Fatalf("a second take = %d, %d", len(again), d)
	}
}

func TestStagedSkillNames(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"research", ".system"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"notes.md", "data.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	names, err := stagedSkillNames(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || !names["research"] || !names["notes"] {
		t.Fatalf("names = %v", names)
	}
	if none, err := stagedSkillNames(filepath.Join(dir, "absent")); err != nil || len(none) != 0 {
		t.Fatalf("absent dir = %v %v", none, err)
	}
}

// A job's socket takes one report, checked against the job's skills, and
// queues it with where it came from.
func TestExperienceSocketTakesOneReport(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (the socket is handed to the job's identity)")
	}
	m := &Manager{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sock := filepath.Join(t.TempDir(), "experience.sock")
	from := Experience{Service: "svc", Version: "v1", SkillsVersion: "abc"}
	if err := m.startExperience(ctx, uint32(os.Getuid()), sock, from, map[string]bool{"research": true}); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}, Timeout: 5 * time.Second}
	post := func(body string) int {
		res, err := client.Post("http://job/experience", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := post(`{"v":1,"outcome":"ok","skills":["other"],"tool_calls":1,"steps":1}`); code != http.StatusBadRequest {
		t.Fatalf("a report naming a skill the job was not given: %d", code)
	}
	if code := post(`{"v":1,"outcome":"ok","skills":["research"],"tool_calls":1,"steps":1,"lesson":"Check the pricing page first."}`); code != http.StatusNoContent {
		t.Fatalf("report: %d", code)
	}
	if code := post(`{"v":1,"outcome":"failed","skills":[],"tool_calls":0,"steps":0}`); code != http.StatusConflict {
		t.Fatalf("a second report: %d", code)
	}
	if m.QueuedExperiences() != 1 {
		t.Fatalf("queued = %d", m.QueuedExperiences())
	}
	items, _ := m.TakeExperiences()
	if len(items) != 1 || items[0].Service != "svc" || items[0].SkillsVersion != "abc" || items[0].Lesson != "Check the pricing page first." || items[0].At == 0 {
		t.Fatalf("queued = %+v", items)
	}
}

// Trial starts a proposed plugin from the proposal's frozen copy and stops
// it, without touching the caller's running plugins.
func TestSkillPluginTrial(t *testing.T) {
	f := newPluginFixture(t)
	proposals := filepath.Join(filepath.Dir(f.skills), "proposals")
	f.host.proposalsDir = proposals
	write := func(id, mode string) {
		dir := filepath.Join(proposals, id, "frozen", "gate", "plugin")
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(fmt.Sprintf(`{"mode":%q}`, mode)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("p-abc123", "echo")
	info, err := f.host.Trial(context.Background(), "p-abc123", "gate")
	if err != nil || len(info.Version) != 64 || len(info.Hooks) == 0 {
		t.Fatalf("trial = %+v %v", info, err)
	}
	write("p-def456", "not-ready")
	if _, err := f.host.Trial(context.Background(), "p-def456", "gate"); codeOf(err) != SkillPluginInvalid {
		t.Fatalf("a plugin that does not load: %v", err)
	}
	if _, err := f.host.Trial(context.Background(), "p-nope00", "gate"); codeOf(err) != SkillPluginNotFound {
		t.Fatalf("no such proposal: %v", err)
	}
	for _, bad := range [][2]string{{"../x", "gate"}, {"p-abc123", "../gate"}, {"P-ABC123", "gate"}} {
		if _, err := f.host.Trial(context.Background(), bad[0], bad[1]); codeOf(err) != SkillPluginInvalid {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if len(f.host.List(harnessCaller)) != 0 {
		t.Fatal("a trial left a plugin loaded")
	}
	for wait := time.Now().Add(2 * time.Second); f.launch.held() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(wait) {
			t.Fatalf("%d identities still held after the trials", f.launch.held())
		}
	}
}
