package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/manifest"
)

func testReadAhead(t *testing.T, room int64) *readAhead {
	t.Helper()
	a := newReadAhead(context.Background(), filesAtOnceV2, room)
	t.Cleanup(a.end)
	return a
}

func TestReadAhead_ANewContainerReadsAllRolesAtOnce(t *testing.T) {
	inAHurry(t)
	const n = 48
	w := worldOfManyFiles(t, n)
	w.rel.delay = 10 * time.Millisecond
	if w.boot(0, false); w.proc == nil {
		t.Fatal("it did not start")
	}
	if got := len(w.memories()); got != n {
		t.Fatalf("%d files of %d", got, n)
	}
	for i, name := range w.memories() {
		if got, _ := os.ReadFile(w.disk.path("memory/", name)); string(got) != fmt.Sprintf("memory number %d", i) {
			t.Fatalf("%s holds %q", name, got)
		}
	}
	if w.rel.most <= filesAtOnce || w.rel.most > filesAtOnceV2 {
		t.Fatalf("%d requests at once at most", w.rel.most)
	}
}

func TestReadEarly_ANewContainerReadsNoFileTwice(t *testing.T) {
	inAHurry(t)
	const n = 48
	w := worldOfManyFiles(t, n)
	w.early = true
	w.rel.delay = 10 * time.Millisecond
	files := len(w.rel.named())
	if w.boot(0, false); w.proc == nil {
		t.Fatal("it did not start")
	}
	if got := len(w.memories()); got != n {
		t.Fatalf("%d files of %d", got, n)
	}
	for i, name := range w.memories() {
		if got, _ := os.ReadFile(w.disk.path("memory/", name)); string(got) != fmt.Sprintf("memory number %d", i) {
			t.Fatalf("%s holds %q", name, got)
		}
	}
	if w.rel.most <= filesAtOnceV2 {
		t.Fatalf("%d requests at once at most", w.rel.most)
	}
	if most := 2*files + 10; w.rel.requests > most {
		t.Fatalf("%d requests for %d files", w.rel.requests, files)
	}
	w.rel.requests = 0
	w.settled = true
	w.startAgain(t)
	if w.rel.requests != 0 {
		t.Fatalf("%d requests although the container has everything", w.rel.requests)
	}
}

func TestReadAhead_WhatCameOfItIsHandedOutOnce(t *testing.T) {
	a := testReadAhead(t, 10)
	away := errors.New("away")
	a.start("0x1", 0, func() ([]byte, error) { return nil, away })
	a.start("0x2", 0, func() ([]byte, error) { return []byte("two"), nil })
	if _, err, was := a.take(context.Background(), "0x1"); !was || err != away {
		t.Fatalf("a read that failed after all its tries is made again: %v %v", err, was)
	}
	if got, err, was := a.take(context.Background(), "0x2"); !was || err != nil || string(got) != "two" {
		t.Fatalf("%q %v %v", got, err, was)
	}
	if _, _, was := a.take(context.Background(), "0x2"); was {
		t.Fatal("handed out twice")
	}
	if _, _, was := (*readAhead)(nil).take(context.Background(), "0x2"); was {
		t.Fatal("nothing was read ahead")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.start("0x3", 0, func() ([]byte, error) { <-a.ctx.Done(); return nil, a.ctx.Err() })
	if got, err, was := a.take(ctx, "0x3"); !was || err == nil || got != nil {
		t.Fatalf("took what never came: %q %v %v", got, err, was)
	}
	a.start("0x4", 0, func() ([]byte, error) { <-a.ctx.Done(); return nil, a.ctx.Err() })
	a.end()
	if _, _, was := a.take(context.Background(), "0x4"); was {
		t.Fatal("what the end of the reading cut off is not read any more")
	}
}

func TestReadAhead_HoldsNoMoreThanItsRoom(t *testing.T) {
	a := testReadAhead(t, 100)
	m := manifest.New()
	add := func(i, size int) {
		m.Entries = append(m.Entries, manifest.Entry{Path: fmt.Sprint(i), Size: size, StoragePtr: manifest.StoragePtr{RootHash: "0x" + hex.EncodeToString([]byte{byte(i)})}})
	}
	add(1, 60)
	add(2, 60)
	add(3, 30)
	add(4, 0)
	content, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	a.end()
	a.files(content, map[string]string{"3": "", "4": "another version"}, nil, dataplane.Location{V2: true})
	a.mu.Lock()
	var got []string
	for i := 1; i <= 4; i++ {
		if a.runs["0x"+hex.EncodeToString([]byte{byte(i)})] != nil {
			got = append(got, fmt.Sprint(i))
		}
	}
	a.mu.Unlock()
	if fmt.Sprint(got) != "[1 4]" {
		t.Fatalf("ahead: %v", got)
	}
	a.take(context.Background(), "0x01")
	if !a.room.TryAcquire(60) {
		t.Fatal("what was taken still holds its room")
	}
}

func TestReadAhead_EndsWithTheBoot(t *testing.T) {
	a := testReadAhead(t, 10)
	began, ended := make(chan struct{}), make(chan struct{})
	a.start("0x1", 0, func() ([]byte, error) { close(began); <-a.ctx.Done(); close(ended); return nil, a.ctx.Err() })
	<-began
	a.close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("a read goes on after the boot")
	}
	if !a.room.TryAcquire(5) {
		t.Fatal("no room")
	}
	a.start("0x2", 5, func() ([]byte, error) { t.Error("a read began after the end"); return nil, nil })
	if _, _, was := a.take(context.Background(), "0x2"); was {
		t.Fatal("took from what is closed")
	}
	if !a.room.TryAcquire(10) {
		t.Fatal("what never began holds its room")
	}
}

func TestReadAhead_ReadsOnlyWhatTheDiskDoesNotHave(t *testing.T) {
	inAHurry(t)
	const n = 40
	requests := func(w *modelWorld) int {
		w.rel.mu.Lock()
		defer w.rel.mu.Unlock()
		return w.rel.requests
	}
	whole := worldOfManyFiles(t, n)
	already := requests(whole)
	if whole.boot(0, false); whole.proc == nil {
		t.Fatal("it does not start")
	}
	all := requests(whole) - already
	most, each := all*4/5, all/n+1
	for try := range 10 {
		w := worldOfManyFiles(t, n)
		if w.boot(most, false); w.proc != nil {
			t.Fatalf("%d of %d requests were enough", most, all)
		}
		had, before := len(w.memories()), requests(w)
		if had < n/8 && try < 9 {
			continue
		}
		if w.boot(0, false); w.proc == nil || len(w.memories()) != n {
			t.Fatalf("%d files of %d", len(w.memories()), n)
		}
		if asked := requests(w) - before; had < n/8 || asked > each*(n-had)+3*each {
			t.Fatalf("%d files were there, %d requests for the other %d, %d for all", had, asked, n-had, all)
		}
		return
	}
}

func TestReadAhead_ReadsInOrderAndTellsWhatCame(t *testing.T) {
	a := newReadAhead(context.Background(), 1, 10)
	defer a.close()
	var order []string
	came := 0
	a.tells(func() { a.mu.Lock(); came++; a.mu.Unlock() })
	hold := make(chan struct{})
	a.start("0x0", 0, func() ([]byte, error) { <-hold; return nil, nil })
	for _, root := range []string{"0x1", "0x2", "0x3", "0x4"} {
		a.start(root, 0, func() ([]byte, error) {
			order = append(order, root)
			if root == "0x3" {
				return nil, errors.New("away")
			}
			return []byte(root), nil
		})
	}
	close(hold)
	if got, err, was := a.take(context.Background(), "0x4"); !was || err != nil || string(got) != "0x4" {
		t.Fatalf("%q %v %v", got, err, was)
	}
	if fmt.Sprint(order) != "[0x1 0x2 0x3 0x4]" {
		t.Fatalf("read in the order %v", order)
	}
	for i := 0; ; i++ {
		a.mu.Lock()
		told := came
		a.mu.Unlock()
		if told == 4 {
			break
		}
		if i > 1000 {
			t.Fatalf("told %d times of 4 that came", told)
		}
		time.Sleep(time.Millisecond)
	}
}
