package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"seal-verify/internal/dataplane"
)

func TestStorageV2Of(t *testing.T) {
	v2 := &dataplane.V2{Relayer: "https://relayer.example", ChainID: 16602}
	for _, c := range []struct {
		name  string
		fails int
		v2    *dataplane.V2
		want  *dataplane.V2
		calls int
	}{
		{"not advertised", 0, nil, nil, 1},
		{"advertised", 0, v2, v2, 1},
		{"advertised after a failure", 2, v2, v2, 3},
		{"never read", storageConfigAttempts, v2, nil, storageConfigAttempts},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			fetch := func(_ context.Context, url string) (*dataplane.V2, error) {
				calls++
				if url != "https://attestor.example" {
					t.Errorf("fetched %q", url)
				}
				if calls <= c.fails {
					return nil, errors.New("attestor GET /config: HTTP 502")
				}
				return c.v2, nil
			}
			got := storageV2Of("https://attestor.example", fetch, 0)
			if got != c.want || calls != c.calls {
				t.Fatalf("storageV2Of = %+v after %d fetches; want %+v after %d", got, calls, c.want, c.calls)
			}
		})
	}
}

func TestStorageChoice_RereadsWhileOnV1AndNeverGoesBack(t *testing.T) {
	t.Cleanup(func() { dataplane.UseV2(nil) })
	clock := time.Unix(1_800_000_000, 0)
	now := func() time.Time { return clock }
	var answer *dataplane.V2
	var fail error
	calls := 0
	fetch := func(context.Context, string) (*dataplane.V2, error) {
		calls++
		return answer, fail
	}
	s := newStorageChoice("https://attestor.example", fetch, now, 0)
	if calls != 1 || dataplane.ActiveV2() != nil {
		t.Fatalf("boot: %d fetches, active %+v", calls, dataplane.ActiveV2())
	}

	step := func(after time.Duration, wantCalls int, wantV2 bool) {
		t.Helper()
		clock = clock.Add(after)
		got := s.current(context.Background())
		if calls != wantCalls || (got != nil) != wantV2 || (dataplane.ActiveV2() != nil) != wantV2 {
			t.Fatalf("at +%s: %d fetches (want %d), v2 %+v (want %v)", after, calls, wantCalls, got, wantV2)
		}
	}
	step(9*time.Minute, 1, false)
	step(time.Minute, 2, false)
	fail = errors.New("attestor GET /config: HTTP 502")
	step(5*time.Minute, 2, false)
	step(5*time.Minute, 3, false)
	fail = nil
	answer = &dataplane.V2{Relayer: "https://relayer.example", ChainID: 16602}
	step(time.Minute, 3, false)
	step(9*time.Minute, 4, true)
	answer = nil
	step(time.Hour, 4, true)
	if v := dataplane.ActiveV2(); v == nil || v.Relayer != "https://relayer.example" {
		t.Fatalf("active %+v after v2 was withdrawn; want it kept", v)
	}
}

func TestStorageChoice_V2AtBootIsKept(t *testing.T) {
	t.Cleanup(func() { dataplane.UseV2(nil) })
	calls := 0
	v2 := &dataplane.V2{Relayer: "https://relayer.example", ChainID: 16602}
	s := newStorageChoice("https://attestor.example", func(context.Context, string) (*dataplane.V2, error) {
		calls++
		return v2, nil
	}, time.Now, 0)
	if got := s.current(context.Background()); got == nil || *got != *v2 || calls != 1 {
		t.Fatalf("current = %+v after %d fetches", got, calls)
	}
}
