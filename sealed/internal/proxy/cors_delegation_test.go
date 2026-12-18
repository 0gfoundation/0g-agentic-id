package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"seal-verify/internal/framework"
)

func corsServer(t *testing.T, origins ...string) *Server {
	t.Helper()
	s, _ := delegationServer(t, "0x00000000000000000000000000000000000000E1")
	s.consoleOrigins = origins
	s.fwRoutes = []framework.Route{{Prefix: "/v1/", Kind: "chat", Auth: "bearer"}}
	return s
}

func doCORS(s *Server, method, path, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	s.corsMiddleware(s.ownerGate(corsMux())).ServeHTTP(w, r)
	return w
}

func corsMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/_seal/settings", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hello" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	})
	return mux
}

func TestCORSAllowedOriginGetsHeaders(t *testing.T) {
	s := corsServer(t, "https://console.example.com")
	rec := doCORS(s, http.MethodGet, "/_seal/settings", "https://console.example.com")
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" {
		t.Fatalf("want the listed origin echoed, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("credentials are never allowed")
	}
	rec = doCORS(s, http.MethodGet, "/hello", "https://console.example.com")
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" {
		t.Fatalf("/hello is a console route: %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	rec = doCORS(s, http.MethodGet, "/v1/status", "https://console.example.com")
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" {
		t.Fatalf("a framework route is a console route: %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestCORSPreflightAnswersForConsoleRoutes(t *testing.T) {
	s := corsServer(t, "https://console.example.com")
	rec := doCORS(s, http.MethodOptions, "/_seal/settings", "https://console.example.com")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight must be answered directly, got %d", rec.Code)
	}
	headers := rec.Header().Get("Access-Control-Allow-Headers")
	for _, want := range []string{"X-Auth-Message", "X-Auth-Signature", "X-Delegation-Record", "X-Delegation-Signature", "Authorization", "Content-Type"} {
		if !strings.Contains(headers, want) {
			t.Fatalf("preflight must allow %s, got %q", want, headers)
		}
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("credentials are never allowed")
	}
	rec = doCORS(s, http.MethodOptions, "/not-a-console-path", "https://console.example.com")
	if rec.Code == http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("a path the console does not call must get no preflight: %d", rec.Code)
	}
}

func TestCORSUnlistedOriginGetsNothing(t *testing.T) {
	s := corsServer(t, "https://console.example.com")
	rec := doCORS(s, http.MethodGet, "/_seal/settings", "https://evil.example.org")
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("an unlisted origin must get no CORS headers, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestCORSEmptyListKeepsTodayBehaviour(t *testing.T) {
	s := corsServer(t)
	rec := doCORS(s, http.MethodGet, "/_seal/settings", "https://console.example.com")
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("an empty allow-list must keep today's behaviour (no Allow-Origin)")
	}
	if rec.Header().Get("Access-Control-Expose-Headers") != "X-Agent-Proof" {
		t.Fatalf("the expose header is today's behaviour and must stay")
	}
	rec = doCORS(s, http.MethodOptions, "/_seal/settings", "https://console.example.com")
	if rec.Code == http.StatusNoContent {
		t.Fatalf("an empty allow-list answers no preflight")
	}
}

func TestRefreshDelegationStateFetchesConsoleOrigins(t *testing.T) {
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	s, _ := delegationServer(t, "0x00000000000000000000000000000000000000E1")
	s.revocations = newRevocationState("")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/delegations/revoked":
			writeRawJSON1(w, `{"owner":"0x00000000000000000000000000000000000000e1","revoked":[],"session_cutoff":0}`)
		case "/config":
			writeRawJSON1(w, `{"console_origins":["https://console.example.com","https://other.example.org"]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	s.RefreshDelegationState(context.Background(), ts.URL)
	got := s.consoleOriginsList()
	if len(got) != 2 || got[0] != "https://console.example.com" || got[1] != "https://other.example.org" {
		t.Fatalf("console origins not installed from /config: %v", got)
	}
}

func writeRawJSON1(w http.ResponseWriter, raw string) {
	_, _ = w.Write([]byte(raw))
}
