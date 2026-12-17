package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/proxy"
	"seal-verify/internal/state"
)

func TestHeartbeatRunsWhileARevocationPullHangs(t *testing.T) {
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ag := state.New()
	sealID := strings.Repeat("ab", 32)
	ag.Set(crypto.FromECDSA(priv), "http://127.0.0.1:1", sealID, "0x"+strings.Repeat("22", 20), "30",
		"0x"+strings.Repeat("11", 32), "16602", "0x00000000000000000000000000000000000000A9", "")
	s := proxy.New(ag, "")
	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	var pulls atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		pulls.Add(1)
		<-release
	}))
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		hanging.Close()
	})
	pulling := make(chan struct{})
	go func() {
		s.RefreshDelegationState(context.Background(), hanging.URL)
		close(pulling)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for pulls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if pulls.Load() == 0 {
		t.Fatal("the pull never reached the attestor")
	}

	beat := make(chan struct{})
	beating := make(chan struct{})
	go func() {
		defer close(beating)
		heartbeat(context.Background(), hanging.URL, nil, sealID, nil, func() { close(beat) },
			func(ctx context.Context) { s.RefreshDelegationState(ctx, hanging.URL) })
	}()
	select {
	case <-beat:
	case <-time.After(2 * time.Second):
		t.Fatal("the heartbeat waited behind the hanging revocation pull")
	}
	once.Do(func() { close(release) })
	<-pulling
	<-beating
	if got := pulls.Load(); got != 1 {
		t.Fatalf("%d pulls reached the attestor, want the one in flight: the beat skips its pull while one runs", got)
	}
}
