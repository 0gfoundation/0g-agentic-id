package servicehost

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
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

const (
	MaxExperienceBody            = 8 << 10
	maxQueuedExperiences         = 64
	maxExperiencesPerServiceHour = 30
	maxExperienceLesson          = 600
	maxExperienceNames           = 32
	maxExperienceCount           = 100000
)

var experienceOutcomes = map[string]bool{"ok": true, "failed": true, "limit": true, "cancelled": true}
var experienceToolName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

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

type Experience struct {
	ExperienceReport
	Seq           int64  `json:"seq"`
	Service       string `json:"service"`
	Version       string `json:"version"`
	At            int64  `json:"at"`
	SkillsVersion string `json:"skills_version,omitempty"`
}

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

type experienceQueue struct {
	mu      sync.Mutex
	boot    string
	seq     int64
	items   []Experience
	dropped int
	limited int
	recent  map[string][]int64
}

func (q *experienceQueue) bootID() string {
	if q.boot == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		q.boot = hex.EncodeToString(b[:])
	}
	return q.boot
}

func (q *experienceQueue) push(e Experience, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.recent == nil {
		q.recent = map[string][]int64{}
	}
	cut := now.Add(-time.Hour).UnixMilli()
	for svc, times := range q.recent {
		kept := times[:0]
		for _, t := range times {
			if t > cut {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(q.recent, svc)
		} else {
			q.recent[svc] = kept
		}
	}
	if len(q.recent[e.Service]) >= maxExperiencesPerServiceHour {
		q.limited++
		return false
	}
	q.recent[e.Service] = append(q.recent[e.Service], now.UnixMilli())
	q.seq++
	e.Seq = q.seq
	q.items = append(q.items, e)
	if over := len(q.items) - maxQueuedExperiences; over > 0 {
		q.items = append([]Experience(nil), q.items[over:]...)
		q.dropped += over
	}
	return true
}

type ExperienceBatch struct {
	Boot        string       `json:"boot"`
	Experiences []Experience `json:"experiences"`
	Dropped     int          `json:"dropped"`
	Limited     int          `json:"limited"`
}

func (q *experienceQueue) take() ExperienceBatch {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := append([]Experience{}, q.items...)
	b := ExperienceBatch{Boot: q.bootID(), Experiences: out, Dropped: q.dropped, Limited: q.limited}
	q.dropped, q.limited = 0, 0
	return b
}

func (q *experienceQueue) ack(boot string, through int64) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if boot != q.bootID() {
		return 0, fmt.Errorf("boot %q is not this queue's; take again", clip(boot, 32))
	}
	kept := q.items[:0]
	removed := 0
	for _, e := range q.items {
		if e.Seq <= through {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	q.items = kept
	return removed, nil
}

func (m *Manager) TakeExperiences() ExperienceBatch { return m.experiences.take() }

func (m *Manager) AckExperiences(boot string, through int64) (int, error) {
	return m.experiences.ack(boot, through)
}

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
		taken, queued := false, false
		once.Do(func() {
			taken = true
			e := from
			e.ExperienceReport = report
			now := time.Now()
			e.At = now.UnixMilli()
			queued = m.experiences.push(e, now)
		})
		if !taken {
			http.Error(w, "this job already sent its report", http.StatusConflict)
			return
		}
		if !queued {
			http.Error(w, fmt.Sprintf("this service queued %d reports in the last hour; this one is not kept", maxExperiencesPerServiceHour), http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { _ = server.Serve(netutil.LimitListener(ln, 2)) }()
	go func() { <-ctx.Done(); server.Close() }()
	return nil
}

func (m *Manager) QueuedExperiences() int {
	m.experiences.mu.Lock()
	defer m.experiences.mu.Unlock()
	return len(m.experiences.items)
}

func validSkillName(name string) bool {
	return name != "" && len(name) <= 128 && utf8.ValidString(name) && !strings.HasPrefix(name, ".") &&
		!strings.ContainsAny(name, "/\\\x00") && name == strings.TrimSpace(name)
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "…"
}
