package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"seal-verify/internal/framework"
)

type getsReady struct {
	framework.Framework
	after time.Duration
	err   error
}

func (g getsReady) Name() string { return "a test framework" }

func (g getsReady) Prepared(ctx context.Context) error {
	select {
	case <-time.After(g.after):
		return g.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestPrepared_OnlyAFrameworkWithTheSignalSkipsTheFixedWait(t *testing.T) {
	was, status := preparedWithin, currentStatus
	preparedWithin, currentStatus = 30*time.Millisecond, &runtimeStatus{level: "running"}
	defer func() { preparedWithin, currentStatus = was, status }()
	for name, c := range map[string]struct {
		f    framework.Framework
		want bool
	}{
		"says so":            {getsReady{after: 5 * time.Millisecond}, true},
		"has no such signal": {getsReady{err: framework.ErrNoReadySignal}, false},
		"wrapped":            {getsReady{err: errors.Join(errors.New("401"), framework.ErrNoReadySignal)}, false},
		"knows nothing":      {struct{ framework.Framework }{}, false},
	} {
		if got := prepared(c.f, func() {}); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

type getsReadyLater struct {
	getsReady
	from time.Time
}

func (g getsReadyLater) Prepared(ctx context.Context) error {
	select {
	case <-time.After(time.Until(g.from)):
		return g.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestPrepared_SaysThatItTakesNoMessagesUntilItDoes(t *testing.T) {
	was, status := preparedWithin, currentStatus
	preparedWithin = 20 * time.Millisecond
	t.Cleanup(func() { preparedWithin, currentStatus = was, status })
	for _, end := range []error{nil, framework.ErrNoReadySignal} {
		currentStatus = &runtimeStatus{level: "running"}
		told := make(chan struct{}, 1)
		if !prepared(getsReadyLater{getsReady: getsReady{err: end}, from: time.Now().Add(120 * time.Millisecond)}, func() { told <- struct{}{} }) {
			t.Fatal("it has the signal")
		}
		if level, message := currentStatus.Get(); level != "warning" || message != takesNoMessages {
			t.Fatalf("%s %q", level, message)
		}
		select {
		case <-told:
		case <-time.After(5 * time.Second):
			t.Fatal("nobody hears that it takes messages now")
		}
		if level, message := currentStatus.Get(); level != "running" || message != "" {
			t.Fatalf("%s %q", level, message)
		}
	}
}
