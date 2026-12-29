package dataplane

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-storage-client/core"
)

func rootOf(t *testing.T, blob []byte) string {
	t.Helper()
	data, err := core.NewDataInMemory(blob)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := core.MerkleTree(data)
	if err != nil {
		t.Fatal(err)
	}
	return tree.Root().Hex()
}

func TestDownload_AsksWhoKeepsItFirst(t *testing.T) {
	record := fakeCLI(t)
	t.Cleanup(func() { Kept(nil, nil) })
	blob := []byte(strings.Repeat("the first persona ", 40))
	root := rootOf(t, blob)
	asked := 0
	answer, fails := blob, error(nil)
	Kept([]string{strings.ToUpper(root[2:]), root}, func(_ context.Context, r string) ([]byte, error) {
		asked++
		if r != root {
			t.Fatalf("asked for %s", r)
		}
		return answer, fails
	})
	readsStorage := func() bool {
		t.Helper()
		_ = os.Remove(record)
		got, err := Download(context.Background(), root, Location{Indexer: "http://indexer"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = os.Stat(record)
		if err != nil && string(got) != string(blob) {
			t.Fatalf("%q", got)
		}
		return err == nil
	}
	if readsStorage() || asked != 1 {
		t.Fatalf("the storage was read although the attestor has it; asked %d times", asked)
	}
	answer = append([]byte{1}, blob...)
	if !readsStorage() {
		t.Fatal("content of another root was taken")
	}
	answer, fails = nil, errors.New("away")
	if !readsStorage() {
		t.Fatal("no answer, and the storage was not read")
	}
	Kept(nil, nil)
	if !readsStorage() || asked != 3 {
		t.Fatalf("nobody keeps it any more; asked %d times", asked)
	}
}
