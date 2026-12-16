package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCORSPreflightAllowsDeleteOnAFileRoute(t *testing.T) {
	s := corsServer(t, "https://console.example.com")
	r := httptest.NewRequest(http.MethodOptions, "/v1/files/inbox/report.txt", nil)
	r.Header.Set("Origin", "https://console.example.com")
	r.Header.Set("Access-Control-Request-Method", http.MethodDelete)
	w := httptest.NewRecorder()
	s.corsMiddleware(s.ownerGate(corsMux())).ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a DELETE preflight on a file route must be answered, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), http.MethodDelete) {
		t.Fatalf("allow-methods must include DELETE, got %q", w.Header().Get("Access-Control-Allow-Methods"))
	}
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodOptions} {
		if !strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), m) {
			t.Fatalf("allow-methods must include %s, got %q", m, w.Header().Get("Access-Control-Allow-Methods"))
		}
	}
}

var sdkAgentHeaderPattern = regexp.MustCompile(`['"]([Xx]-[A-Za-z-]+)['"]`)

func sdkAgentHeaderNames(t *testing.T) []string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "sdk", "typescript", "src", "AgentClient.ts")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the SDK's AgentClient: %v", err)
	}
	seen := map[string]bool{}
	for _, m := range sdkAgentHeaderPattern.FindAllStringSubmatch(string(raw), -1) {
		seen[m[1]] = true
	}
	seen["Authorization"] = true
	seen["Content-Type"] = true
	seen["x-agentic-client"] = true
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	return out
}

func TestCORSPreflightAllowsEverySDKHeader(t *testing.T) {
	s := corsServer(t, "https://console.example.com")
	for _, h := range sdkAgentHeaderNames(t) {
		r := httptest.NewRequest(http.MethodOptions, "/v1/chat", nil)
		r.Header.Set("Origin", "https://console.example.com")
		r.Header.Set("Access-Control-Request-Method", http.MethodPost)
		r.Header.Set("Access-Control-Request-Headers", h)
		w := httptest.NewRecorder()
		s.corsMiddleware(s.ownerGate(corsMux())).ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("a preflight asking for %s must be answered, got %d", h, w.Code)
		}
		if !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), h) {
			t.Fatalf("allow-headers must include %s, got %q", h, w.Header().Get("Access-Control-Allow-Headers"))
		}
	}
}

func TestCORSPreflightAllowsClientInstanceHeader(t *testing.T) {
	s := corsServer(t, "https://console.example.com")
	r := httptest.NewRequest(http.MethodOptions, "/v1/chat", nil)
	r.Header.Set("Origin", "https://console.example.com")
	r.Header.Set("Access-Control-Request-Method", http.MethodPost)
	r.Header.Set("Access-Control-Request-Headers", "X-Client-Instance")
	w := httptest.NewRecorder()
	s.corsMiddleware(s.ownerGate(corsMux())).ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("an X-Client-Instance preflight must be answered, got %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "X-Client-Instance") {
		t.Fatalf("allow-headers must include X-Client-Instance, got %q", w.Header().Get("Access-Control-Allow-Headers"))
	}
}
