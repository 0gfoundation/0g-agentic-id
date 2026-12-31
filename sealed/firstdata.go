package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/dataplane"
)

const (
	firstDataTries   = 2
	firstDataMaxSize = 32 << 20
)

var (
	firstDataPause  = 300 * time.Millisecond
	firstDataWithin = 15 * time.Second
)

func firstDataFrom(attestorURL string) dataplane.Keeper {
	return func(ctx context.Context, root string) (blob []byte, err error) {
		for try := 1; ; try++ {
			blob, err = firstData(ctx, attestorURL, root)
			if err == nil || try == firstDataTries || errors.Is(err, context.DeadlineExceeded) || !waited(ctx, firstDataPause) {
				return blob, err
			}
		}
	}
}

func firstData(ctx context.Context, attestorURL, root string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, firstDataWithin)
	defer cancel()
	client, err := attestorhttp.Client(attestorURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(attestorURL, "/")+"/first-data/"+root, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, firstDataMaxSize+1))
	switch {
	case err != nil:
		return nil, err
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, attestorhttp.Excerpt(body))
	case len(body) > firstDataMaxSize:
		return nil, fmt.Errorf("larger than %d bytes", firstDataMaxSize)
	}
	return body, nil
}
