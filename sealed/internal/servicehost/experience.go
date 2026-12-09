package servicehost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/netutil"

	"seal-verify/internal/privsep"
)

// Experiences: what a hirer's job that ran on the agent's own skills came
// to, kept for the owner Harness, which drafts skill proposals from them
// (0g-harness docs/SKILL_PROPOSALS.md). A temporary worker of a release that
// reads the agent's skills (agent_data.skills) gets a socket of its own,
// SEAL_EXPERIENCE_SOCKET, and may send ONE report on it: an outcome, counts,
// names of the skills it was given, and at most one short lesson the
// worker's model wrote and checked for hirer data. sealed checks the shape
// and the names and queues it here, in memory; the Harness takes the queue
// (/skill-experiences on the sign socket). Nothing in it is written to disk
// or to chain by sealed, and a job has no other way to reach the owner's
// skills: its copy of them is read-only, and the report is all this socket
// takes.

const (
	// MaxExperienceBody bounds one report.
	MaxExperienceBody = 8 << 10
	// maxQueuedExperiences bounds the queue; the oldest go first.
	maxQueuedExperiences = 64
	// maxExperienceLesson bounds the lesson, in characters.
	maxExperienceLesson = 600
	maxExperienceNames  = 32
	maxExperienceCount  = 100000
)

var experienceOutcomes = map[string]bool{"ok": true, "failed": true, "limit": true, "cancelled": true}
var experienceToolName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// ExperienceReport is what a worker sends.
type ExperienceReport struct {
	V             int            `json:"v"`
	Outcome       string         `json:"outcome"`
	Skills        []string       `json:"skills"`
	SendBacks     map[string]int `json:"send_backs,omitempty"`
	ToolErrors    map[string]int `json:"tool_errors,omitempty"`
	ToolCalls     int            `json:"tool_calls"`
	Steps         int            `json:"steps"`
	Rating        *int           `json:"rating,omitempty"`
	Lesson        string         `json:"lesson,omitempty"`
	LessonDropped bool           `json:"lesson_dropped,omitempty"`
}

// Experience is one queued report with where it came from.
type Experience struct {
	ExperienceReport
	Service       string `json:"service"`
	Version       string `json:"version"`
	At            int64  `json:"at"`
	SkillsVersion string `json:"skills_version,omitempty"`
}

// ParseExperience checks a report: the shape, the bounds, and that every
// skill it names is one of `skills` (the skills the job was given).
func ParseExperience(body []byte, skills map[string]bool) (ExperienceReport, error) {
	var r ExperienceReport
	if len(body) > MaxExperienceBody {
		return r, fmt.Errorf("larger than %d bytes", MaxExperienceBody)
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, fmt.Errorf("not an experience report: %v", err)
	}
	if d.More() {
		return r, fmt.Errorf("more than one JSON value")
	}
	if r.V != 1 {
		return r, fmt.Errorf("v must be 1")
	}
	if !experienceOutcomes[r.Outcome] {
		return r, fmt.Errorf("outcome must be ok, failed, limit or cancelled")
	}
	if len(r.Skills) > maxExperienceNames {
		return r, fmt.Errorf("more than %d skills", maxExperienceNames)
	}
	seen := map[string]bool{}
	for _, s := range r.Skills {
		if !skills[s] {
			return r, fmt.Errorf("skill %q is not one of the job's skills", clip(s, 64))
		}
		if seen[s] {
			return r, fmt.Errorf("skill %q named twice", s)
		}
		seen[s] = true
	}
	if len(r.SendBacks) > maxExperienceNames || len(r.ToolErrors) > maxExperienceNames {
		return r, fmt.Errorf("more than %d names in a count", maxExperienceNames)
	}
	for s, n := range r.SendBacks {
		if !skills[s] {
			return r, fmt.Errorf("send_backs names %q, not one of the job's skills", clip(s, 64))
		}
		if n < 0 || n > maxExperienceCount {
			return r, fmt.Errorf("send_backs count out of range")
		}
	}
	for t, n := range r.ToolErrors {
		if !experienceToolName.MatchString(t) {
			return r, fmt.Errorf("tool_errors names %q, not a tool name", clip(t, 64))
		}
		if n < 0 || n > maxExperienceCount {
			return r, fmt.Errorf("tool_errors count out of range")
		}
	}
	if r.ToolCalls < 0 || r.ToolCalls > maxExperienceCount || r.Steps < 0 || r.Steps > maxExperienceCount {
		return r, fmt.Errorf("a count is out of range")
	}
	if r.Rating != nil && (*r.Rating < -1 || *r.Rating > 1) {
		return r, fmt.Errorf("rating is -1, 0 or 1")
	}
	if !utf8.ValidString(r.Lesson) || utf8.RuneCountInString(r.Lesson) > maxExperienceLesson {
		return r, fmt.Errorf("lesson is text of at most %d characters", maxExperienceLesson)
	}
	for _, c := range r.Lesson {
		if unicode.IsControl(c) && c != '\n' {
			return r, fmt.Errorf("lesson holds a control character")
		}
	}
	r.Lesson = strings.TrimSpace(r.Lesson)
	if r.Lesson != "" && r.LessonDropped {
		return r, fmt.Errorf("a lesson cannot be both sent and dropped")
	}
	sort.Strings(r.Skills)
	return r, nil
}

// experienceQueue holds the reports until the Harness takes them.
type experienceQueue struct {
	mu      sync.Mutex
	items   []Experience
	dropped int
}

func (q *experienceQueue) push(e Experience) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, e)
	if over := len(q.items) - maxQueuedExperiences; over > 0 {
		q.items = append([]Experience(nil), q.items[over:]...)
		q.dropped += over
	}
}

// take empties the queue: its reports, oldest first, and how many were
// dropped for room since the last take.
func (q *experienceQueue) take() ([]Experience, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	out, dropped := q.items, q.dropped
	q.items, q.dropped = nil, 0
	if out == nil {
		out = []Experience{}
	}
	return out, dropped
}

// TakeExperiences hands over every queued report (the Harness's
// /skill-experiences take).
func (m *Manager) TakeExperiences() ([]Experience, int) { return m.experiences.take() }

// stagedSkillNames lists the skill directories and flat skill files of a
// job's agent-data copy: the names a report may give.
func stagedSkillNames(dir string) (map[string]bool, error) {
	entries, err := privsep.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	names := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if e.IsRegular() && strings.HasSuffix(name, ".md") {
			name = strings.TrimSuffix(name, ".md")
		} else if !e.IsDir() {
			continue
		}
		if validSkillName(name) {
			names[name] = true
		}
	}
	return names, nil
}

// startExperience binds a worker's experience socket in its run directory,
// before any process of its identity exists, and takes ONE report on it
// (POST /experience) for the life of ctx (the worker's).
func (m *Manager) startExperience(ctx context.Context, uid uint32, socket string, from Experience, skills map[string]bool) error {
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err = os.Lchown(socket, int(uid), int(uid)); err == nil {
		err = privsep.Chmod(socket, 0600)
	}
	if err != nil {
		ln.Close()
		return err
	}
	var once sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/experience" {
			http.Error(w, "POST /experience only", http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxExperienceBody))
		if err != nil {
			http.Error(w, "report too large", http.StatusRequestEntityTooLarge)
			return
		}
		report, err := ParseExperience(body, skills)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		taken := false
		once.Do(func() {
			taken = true
			e := from
			e.ExperienceReport = report
			e.At = time.Now().UnixMilli()
			m.experiences.push(e)
		})
		if !taken {
			http.Error(w, "this job already sent its report", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { _ = server.Serve(netutil.LimitListener(ln, 2)) }()
	go func() { <-ctx.Done(); server.Close() }()
	return nil
}

// QueuedExperiences is how many reports wait for the Harness.
func (m *Manager) QueuedExperiences() int {
	m.experiences.mu.Lock()
	defer m.experiences.mu.Unlock()
	return len(m.experiences.items)
}

// validSkillName is a skill directory's name as a report may name it: no
// path, no hidden entry, no padding.
func validSkillName(name string) bool {
	return name != "" && len(name) <= 128 && utf8.ValidString(name) && !strings.HasPrefix(name, ".") &&
		!strings.ContainsAny(name, "/\\\x00") && name == strings.TrimSpace(name)
}

// clip cuts s to max bytes (on a rune boundary) with an ellipsis.
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "…"
}
