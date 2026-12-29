package harness

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"seal-verify/internal/framework"
)

func answering(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	was := readyURL
	readyURL = srv.URL + "/readyz"
	t.Cleanup(func() { readyURL = was; srv.Close() })
}

func TestPrepared_WaitsUntilTheHarnessSaysSo(t *testing.T) {
	var asked atomic.Int32
	answering(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			t.Errorf("asked %s", r.URL.Path)
		}
		if asked.Add(1) < 4 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	if err := New().Prepared(context.Background()); err != nil || asked.Load() != 4 {
		t.Fatalf("%v after %d questions", err, asked.Load())
	}
}

func TestPrepared_KnowsAHarnessWithoutTheSignal(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusNotFound} {
		answering(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		if err := New().Prepared(context.Background()); !errors.Is(err, framework.ErrNoReadySignal) {
			t.Fatalf("%d: %v", status, err)
		}
	}
}

func TestPrepared_EndsWithItsContextAndSaysWhatItSaw(t *testing.T) {
	answering(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err := New().Prepared(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, framework.ErrNoReadySignal) || !strings.Contains(err.Error(), "still starting") {
		t.Fatal(err)
	}
	was := readyURL
	readyURL = "http://127.0.0.1:1/readyz"
	defer func() { readyURL = was }()
	ctx, cancel = context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if err := New().Prepared(ctx); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "refused") {
		t.Fatal(err)
	}
}
