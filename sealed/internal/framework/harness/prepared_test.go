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
	ready, former, within, pause := readyURL, formerURL, formerWithin, formerPause
	readyURL, formerURL = srv.URL+"/readyz", srv.URL+"/v1/sessions"
	formerWithin, formerPause = 400*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() {
		readyURL, formerURL, formerWithin, formerPause = ready, former, within, pause
		srv.Close()
	})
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

func TestPrepared_AsksAFormerHarnessForWhatItAnswersOnceItTakesMessages(t *testing.T) {
	var asked atomic.Int32
	answering(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sessions" || r.Header.Get("Authorization") != "Bearer its-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if asked.Add(1) == 1 {
			panic(http.ErrAbortHandler)
		}
		time.Sleep(60 * time.Millisecond)
	})
	a := New()
	a.bridgeToken = "its-token"
	began := time.Now()
	if err := a.Prepared(context.Background()); err != nil || asked.Load() != 2 || time.Since(began) < 60*time.Millisecond {
		t.Fatalf("%v after %d questions and %s", err, asked.Load(), time.Since(began))
	}
}

func TestPrepared_AsksAFormerHarnessThatFailedOnlyOnce(t *testing.T) {
	var asked atomic.Int32
	answering(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		asked.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	if err := New().Prepared(context.Background()); !errors.Is(err, framework.ErrNoReadySignal) || asked.Load() != 1 {
		t.Fatalf("%v after %d questions", err, asked.Load())
	}
}

func TestPrepared_WaitsForAFormerHarnessNoLongerThanBefore(t *testing.T) {
	over := make(chan struct{})
	answering(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		select {
		case <-over:
		case <-r.Context().Done():
		}
	})
	defer close(over)
	began := time.Now()
	if err := New().Prepared(context.Background()); !errors.Is(err, framework.ErrNoReadySignal) {
		t.Fatal(err)
	}
	if took := time.Since(began); took < 400*time.Millisecond || took > 2*time.Second {
		t.Fatalf("it took %s", took)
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
