package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/attestorhttp"
)

func TestFirstData_IsAskedForAFewTimes(t *testing.T) {
	t.Setenv(attestorhttp.DevEnv, "true")
	pause := firstDataPause
	firstDataPause = time.Millisecond
	t.Cleanup(func() { firstDataPause = pause })
	fails, asked := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Method != http.MethodGet || r.URL.Path != "/first-data/0xab" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if asked <= fails {
			http.Error(w, "not now", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("sealed bytes"))
	}))
	defer srv.Close()
	get := firstDataFrom(srv.URL + "/")
	fails = firstDataTries - 1
	if got, err := get(context.Background(), "0xab"); err != nil || string(got) != "sealed bytes" || asked != firstDataTries {
		t.Fatalf("%q, %v, asked %d times", got, err, asked)
	}
	fails, asked = 1000, 0
	if got, err := get(context.Background(), "0xab"); err == nil || got != nil || asked != firstDataTries || !strings.Contains(err.Error(), "503") {
		t.Fatalf("%q, %v, asked %d times", got, err, asked)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	asked = 0
	if _, err := get(ctx, "0xab"); err == nil || asked > 1 {
		t.Fatalf("%v, asked %d times after the end", err, asked)
	}
}
