package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"seal-verify/internal/framework"
)

func TestCORSLeavesTheAnswerToTheSandboxProxy(t *testing.T) {
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	const owner = "0x00000000000000000000000000000000000000E1"
	const consoleOrigin = "https://console.example.com"
	s, _ := delegationServer(t, owner)
	s.fwRoutes = []framework.Route{{Prefix: "/v1/", Kind: "chat", Auth: "bearer"}}
	s.revocations = newRevocationState("")
	attestor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/delegations/revoked":
			_ = json.NewEncoder(w).Encode(map[string]any{"owner": owner, "revoked": []string{}, "session_cutoff": 0})
		case "/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"console_origins": []string{consoleOrigin}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(attestor.Close)
	s.RefreshDelegationState(context.Background(), attestor.URL)

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	handler := s.corsMiddleware(s.ownerGate(next))
	for _, tc := range []struct {
		name      string
		method    string
		path      string
		origin    string
		preflight bool
	}{
		{name: "seal route", method: http.MethodGet, path: "/_seal/settings", origin: consoleOrigin},
		{name: "hello", method: http.MethodGet, path: "/hello", origin: consoleOrigin},
		{name: "framework route", method: http.MethodGet, path: "/v1/chat/completions", origin: consoleOrigin},
		{name: "preflight on a seal route", method: http.MethodOptions, path: "/_seal/settings", origin: consoleOrigin, preflight: true},
		{name: "preflight on a framework route", method: http.MethodOptions, path: "/v1/chat/completions", origin: consoleOrigin, preflight: true},
		{name: "origin the attestor does not list", method: http.MethodGet, path: "/_seal/settings", origin: "https://console.example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Header.Set("Origin", tc.origin)
			if tc.preflight {
				r.Header.Set("Access-Control-Request-Method", http.MethodPost)
				r.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)

			if w.Code != http.StatusAccepted {
				t.Errorf("%s answered by sealed: %d, want the next handler's %d", tc.method, w.Code, http.StatusAccepted)
			}
			if got := w.Header().Values("Access-Control-Allow-Origin"); len(got) != 0 {
				t.Errorf("Access-Control-Allow-Origin from sealed: %q, want none", got)
			}
			for k, v := range w.Header() {
				if strings.HasPrefix(k, "Access-Control-") && k != "Access-Control-Expose-Headers" {
					t.Errorf("%s from sealed: %q, want none", k, v)
				}
			}
			if got := w.Header().Values("Access-Control-Expose-Headers"); len(got) != 1 || got[0] != "X-Agent-Proof" {
				t.Errorf("Access-Control-Expose-Headers %q, want [X-Agent-Proof]", got)
			}
		})
	}
}
