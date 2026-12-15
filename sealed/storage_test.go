package main

import (
	"context"
	"errors"
	"testing"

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
