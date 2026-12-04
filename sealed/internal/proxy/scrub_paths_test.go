package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"seal-verify/internal/state"
)

// Upgrade headers on an ordinary request to a registered service do not
// skip scrubbing: a backend that answers anything but 101 is relayed as a
// response like any other.
func TestUpgradeHeadersDoNotSkipScrub(t *testing.T) {
	const value = "ghp_the_value_itself_0123456789"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Debug", "token="+value)
		_, _ = w.Write([]byte(`{"token":"` + value + `"}`))
	}))
	defer backend.Close()

	ag := state.New()
	ag.Set([]byte{1}, backend.URL, "deadbeef", "0x00", "1", "0x00", "1", "0x00", "")
	s := &Server{agent: ag}
	s.SetScrubber(scrubValues{value})
	s.services = []ServiceEntry{{Path: "/api/echo", Method: http.MethodGet, Backend: backend.URL}}

	r := httptest.NewRequest(http.MethodGet, "/api/echo", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	s.handleProxy(w, r)
	if strings.Contains(w.Body.String(), value) || strings.Contains(w.Header().Get("X-Debug"), value) {
		t.Fatalf("HTTP %d: the value left unscrubbed: body %s, header %q", w.Code, w.Body.String(), w.Header().Get("X-Debug"))
	}
}

// /hello lists the agent's services in its own words: scrubbed before the
// proof covers them.
func TestHelloServicesScrubbed(t *testing.T) {
	const value = "ghp_the_value_itself_0123456789"
	ag := state.New()
	ag.Set([]byte{1}, "http://127.0.0.1:1", "deadbeef", "0x00", "1", "0x00", "1", "0x00", "")
	s := &Server{agent: ag}
	s.SetScrubber(scrubValues{value})
	s.services = []ServiceEntry{{Path: "/api/echo", Method: http.MethodGet, Backend: "http://127.0.0.1:1", Description: "uses " + value}}
	w := httptest.NewRecorder()
	s.handleHello(w, httptest.NewRequest(http.MethodGet, "/hello", nil))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), value) {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}
}
