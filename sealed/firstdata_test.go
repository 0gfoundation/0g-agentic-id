package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"seal-verify/internal/attestorhttp"
)

func TestFirstData_IsAskedForAFewTimes(t *testing.T) {
	t.Setenv(attestorhttp.DevEnv, "true")
	pause := firstDataPause
	firstDataPause = time.Millisecond
	t.Cleanup(func() { firstDataPause = pause })
	var fails, asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/first-data/0xab" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if asked.Load() <= fails.Load() {
			http.Error(w, "not now", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("sealed bytes"))
	}))
	defer srv.Close()
	get := firstDataFrom(srv.URL + "/")
	fails.Store(firstDataTries - 1)
	if got, err := get(context.Background(), "0xab"); err != nil || string(got) != "sealed bytes" || asked.Load() != firstDataTries {
		t.Fatalf("%q, %v, asked %d times", got, err, asked.Load())
	}
	fails.Store(1000)
	asked.Store(0)
	if got, err := get(context.Background(), "0xab"); err == nil || got != nil || asked.Load() != firstDataTries || !strings.Contains(err.Error(), "503") {
		t.Fatalf("%q, %v, asked %d times", got, err, asked.Load())
	}
	within := firstDataWithin
	firstDataWithin = 30 * time.Millisecond
	t.Cleanup(func() { firstDataWithin = within })
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked.Add(1); <-r.Context().Done() }))
	defer silent.Close()
	asked.Store(0)
	if _, err := firstDataFrom(silent.URL)(context.Background(), "0xab"); err == nil || asked.Load() != 1 {
		t.Fatalf("%v; one that says nothing was asked %d times", err, asked.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	asked.Store(0)
	if _, err := get(ctx, "0xab"); err == nil || asked.Load() > 1 {
		t.Fatalf("%v, asked %d times after the end", err, asked.Load())
	}
}
