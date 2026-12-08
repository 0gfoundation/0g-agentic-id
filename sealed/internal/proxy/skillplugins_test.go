package proxy

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"seal-verify/internal/servicehost"
)

func TestSkillPluginsRouteWithoutAHost(t *testing.T) {
	s, _ := signServer(t)
	rec := httptest.NewRecorder()
	s.handleSkillPlugins(rec, httptest.NewRequest(http.MethodPost, "/skill-plugins", strings.NewReader(`{"action":"load","skill":"gate"}`)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 503 || out["ok"] != false || out["code"] != servicehost.SkillPluginUnavailable {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// A process gets its own PID back from the sign socket's connection
// context: the plugin set belongs to the peer, not to whatever the request
// claims.
func TestSignConnContextRecordsThePeer(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("no unix socket here: %v", err)
	}
	defer l.Close()
	got := make(chan servicehost.SkillPluginCaller, 1)
	srv := &http.Server{ConnContext: signConnContext, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := skillPluginCaller(r)
		got <- c
	})}
	go srv.Serve(l)
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := client.Get("http://sign/skill-plugins")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	c := <-got
	if peerPID(nil) != 0 {
		t.Fatal("a nil connection has a peer")
	}
	if c.PID == 0 {
		t.Skip("no SO_PEERCRED here")
	}
	start, err := servicehost.ProcessStart(os.Getpid())
	if err != nil || c.PID != os.Getpid() || c.Start != start {
		t.Fatalf("caller = %+v, want pid %d start %d (%v)", c, os.Getpid(), start, err)
	}
}

func TestSkillExperiencesRouteWithoutAHost(t *testing.T) {
	s, _ := signServer(t)
	rec := httptest.NewRecorder()
	s.handleSkillExperiences(rec, httptest.NewRequest(http.MethodPost, "/skill-experiences", strings.NewReader(`{"action":"take"}`)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 503 || out["ok"] != false {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// The Harness takes the queued reports; a take empties the queue, and
// anything but {"action":"take"} is refused.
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
}

// A request whose connection's peer was not identified is refused: there is
// no shared bucket for unknown processes.
func TestSkillPluginsRouteRefusesAnUnknownPeer(t *testing.T) {
	s, _ := signServer(t)
	host, err := servicehost.NewWithOptions(filepath.Join(t.TempDir(), "services"), "owner:identity", servicehost.Options{SkipResourceLimitsForTests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	plugins, err := host.SkillPlugins(servicehost.SkillPluginOptions{SkillsDir: t.TempDir()})
	if err != nil {
		t.Skipf("no plugin host here: %v", err)
	}
	defer plugins.Close()
	s.SetSkillPlugins(plugins)
	rec := httptest.NewRecorder()
	s.handleSkillPlugins(rec, httptest.NewRequest(http.MethodPost, "/skill-plugins", strings.NewReader(`{"action":"load","skill":"gate"}`)))
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "could not be identified") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
