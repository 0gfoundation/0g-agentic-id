package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"seal-verify/internal/servicehost"
)

func TestSkillExperiencesRouteWithoutAHost(t *testing.T) {
	s, _ := signServer(t)
	rec := httptest.NewRecorder()
	s.handleSkillExperiences(rec, httptest.NewRequest(http.MethodPost, "/skill-experiences", strings.NewReader(`{"action":"take"}`)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 503 || out["ok"] != false || out["code"] != "unavailable" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestSkillExperiencesRouteTakes(t *testing.T) {
	s, _ := signServer(t)
	host, err := servicehost.NewWithOptions(filepath.Join(t.TempDir(), "services"), "owner:identity", servicehost.Options{SkipResourceLimitsForTests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	s.SetServiceHost(host)
	for body, want := range map[string]int{`{"action":"take"}`: 200, `{"action":"peek"}`: 400, `{"action":"take","all":true}`: 400} {
		rec := httptest.NewRecorder()
		s.handleSkillExperiences(rec, httptest.NewRequest(http.MethodPost, "/skill-experiences", strings.NewReader(body)))
		if rec.Code != want {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
		if want == 200 {
			var out struct {
				OK          bool  `json:"ok"`
				Experiences []any `json:"experiences"`
				Dropped     int   `json:"dropped"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.OK || out.Experiences == nil || len(out.Experiences) != 0 {
				t.Errorf("take = %s (%v)", rec.Body, err)
			}
		}
	}
	rec := httptest.NewRecorder()
	s.handleSkillExperiences(rec, httptest.NewRequest(http.MethodGet, "/skill-experiences", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"queued":0`) {
		t.Fatalf("count: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	s.handleSkillExperiences(rec, httptest.NewRequest(http.MethodPost, "/skill-experiences", strings.NewReader(`{"action":"take"}`)))
	var taken struct {
		Boot string `json:"boot"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &taken); err != nil || taken.Boot == "" {
		t.Fatalf("take without a boot: %s", rec.Body)
	}
	for body, want := range map[string]int{
		`{"action":"ack","boot":"other","through":1}`:              409,
		`{"action":"ack","boot":"` + taken.Boot + `","through":1}`: 200,
	} {
		rec := httptest.NewRecorder()
		s.handleSkillExperiences(rec, httptest.NewRequest(http.MethodPost, "/skill-experiences", strings.NewReader(body)))
		if rec.Code != want {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
}
