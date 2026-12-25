package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/proxy"
	"seal-verify/internal/state"
)

type pullTestServer struct {
	pulls  atomic.Int32
	answer func(http.ResponseWriter)
	server *httptest.Server
}

func (p *pullTestServer) URL() string { return p.server.URL }

func newPullTestServer(t *testing.T) (*proxy.Server, *pullTestServer) {
	t.Helper()
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ag := state.New()
	ag.Set(crypto.FromECDSA(priv), "http://127.0.0.1:1", strings.Repeat("f3", 32),
		"0x"+strings.Repeat("22", 20), "30", "0x"+strings.Repeat("11", 32),
		"16602", "0x00000000000000000000000000000000000000A9", "")
	s := proxy.New(ag, "")
	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	p := &pullTestServer{}
	p.answer = func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{}`)) }
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/delegations/revoked" {
			http.NotFound(w, r)
			return
		}
		p.pulls.Add(1)
		p.answer(w)
	}))
	t.Cleanup(p.server.Close)
	return s, p
}

func TestRunRevocationPullerPullsNowAndEveryInterval(t *testing.T) {
	s, p := newPullTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runRevocationPuller(ctx, 50*time.Millisecond, p.URL(), s)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for p.pulls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p.pulls.Load() < 3 {
		t.Fatalf("the puller fired %d pulls, want it to pull now and on every tick", p.pulls.Load())
	}
	cancel()
	<-done
	before := p.pulls.Load()
	time.Sleep(150 * time.Millisecond)
	if after := p.pulls.Load(); after != before {
		t.Fatalf("the puller kept pulling after cancellation: %d then %d", before, after)
	}
}

func TestRunRevocationPullerKeepsOnePullInFlight(t *testing.T) {
	s, p := newPullTestServer(t)
	hold := make(chan struct{})
	p.answer = func(http.ResponseWriter) { <-hold }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runRevocationPuller(ctx, 20*time.Millisecond, p.URL(), s)
	deadline := time.Now().Add(3 * time.Second)
	for p.pulls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p.pulls.Load() == 0 {
		t.Fatal("the puller never reached the attestor")
	}
	time.Sleep(150 * time.Millisecond)
	if got := p.pulls.Load(); got != 1 {
		close(hold)
		t.Fatalf("%d pulls reached the attestor while one hung, want the one in flight", got)
	}
	close(hold)
}
