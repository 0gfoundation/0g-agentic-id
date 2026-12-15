package dataplane

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/datahash"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const testChainID = 16602

var testPayouts = common.HexToAddress("0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b")

func v2World(t *testing.T) (*fakeRelayer, *fakeAttestor, V2) {
	t.Helper()
	r := newFakeRelayer(t, relayauth.Domain{ChainID: testChainID, VerifyingContract: testPayouts})
	a := newFakeAttestor(t, r)
	return r, a, V2{Relayer: r.srv.URL, ChainID: testChainID, Payouts: testPayouts, Attestor: a.srv.URL}
}

func useV2For(t *testing.T, v *V2) {
	t.Helper()
	prev := ActiveV2()
	UseV2(v)
	t.Cleanup(func() { UseV2(prev) })
}

func blob(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func dataHashOf(t *testing.T, data []byte) [32]byte {
	t.Helper()
	sum, err := datahash.Compute(bytes.NewReader(data), int64(len(data)), fakeChunk)
	if err != nil {
		t.Fatal(err)
	}
	return [32]byte(sum.DataHash)
}

func TestAdvertisedV2(t *testing.T) {
	r, a, _ := v2World(t)
	full := fmt.Sprintf(`{"clone_gate_addr":"0x01","storage_v2":{"relayer":%q,"chain_id":16602,"payouts":%q}}`, r.srv.URL, testPayouts.Hex())
	for _, c := range []struct {
		name, config string
		want         *V2
		err          string
	}{
		{"absent", `{"clone_gate_addr":"0x01"}`, nil, ""},
		{"null", `{"storage_v2":null}`, nil, ""},
		{"advertised", full, &V2{Relayer: r.srv.URL, ChainID: testChainID, Payouts: testPayouts, Attestor: a.srv.URL}, ""},
		{"no chain", fmt.Sprintf(`{"storage_v2":{"relayer":%q,"chain_id":0,"payouts":%q}}`, r.srv.URL, testPayouts.Hex()), nil, "no chain_id"},
		{"bad payouts", fmt.Sprintf(`{"storage_v2":{"relayer":%q,"chain_id":16602,"payouts":"0x0"}}`, r.srv.URL), nil, "is not an address"},
		{"plain http relayer", fmt.Sprintf(`{"storage_v2":{"relayer":"http://relayer.example","chain_id":16602,"payouts":%q}}`, testPayouts.Hex()), nil, "https"},
		{"not json", `<html>`, nil, "attestor /config"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a.config = c.config
			got, err := AdvertisedV2(context.Background(), a.srv.URL)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err = %v, want one naming %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
				t.Fatalf("AdvertisedV2 = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestUploadV2_RegistersTheKeyOnceThenUploads(t *testing.T) {
	r, a, v := v2World(t)
	priv, _ := testKey(t)
	data := blob(t, 5*fakeChunk+17)

	h, err := UploadV2(context.Background(), data, v, priv)
	if err != nil {
		t.Fatalf("UploadV2: %v", err)
	}
	if h != dataHashOf(t, data) {
		t.Fatalf("UploadV2 = %x, want the v2 data hash %x", h, dataHashOf(t, data))
	}
	if !bytes.Equal(r.files[common.Hash(h)], data) {
		t.Fatal("the relayer does not hold the uploaded bytes under the returned hash")
	}
	if r.called("standing") != 1 || a.called("nonce") != 1 || a.called("key") != 1 {
		t.Fatalf("standing %d, nonce %d, key %d; want one of each", r.called("standing"), a.called("nonce"), a.called("key"))
	}
	addr := "0x" + hex.EncodeToString(crypto.PubkeyToAddress(priv.PublicKey).Bytes())
	for _, b := range a.bodies {
		if b["agent_seal"] != addr {
			t.Errorf("attestor body names agent_seal %q, want %q", b["agent_seal"], addr)
		}
	}

	if _, err := UploadV2(context.Background(), blob(t, 10), v, priv); err != nil {
		t.Fatalf("second UploadV2: %v", err)
	}
	if r.called("standing") != 1 || a.called("nonce") != 1 || a.called("key") != 1 {
		t.Fatalf("a second upload asked again: standing %d, nonce %d, key %d", r.called("standing"), a.called("nonce"), a.called("key"))
	}
}

func TestUploadV2_KnownKeyRegistersNothing(t *testing.T) {
	r, a, v := v2World(t)
	priv, addr := testKey(t)
	r.registered[addr] = true
	if _, err := UploadV2(context.Background(), blob(t, 100), v, priv); err != nil {
		t.Fatalf("UploadV2: %v", err)
	}
	if r.called("standing") != 1 || a.called("nonce") != 0 || a.called("key") != 0 {
		t.Fatalf("standing %d, nonce %d, key %d; want a standing and no registration", r.called("standing"), a.called("nonce"), a.called("key"))
	}
}

func TestUploadV2_KeyTakenCountsAsRegistered(t *testing.T) {
	r, a, v := v2World(t)
	priv, addr := testKey(t)
	r.registered[addr] = true
	r.staleStanding = true
	a.keyTaken = true
	if _, err := UploadV2(context.Background(), blob(t, 100), v, priv); err != nil {
		t.Fatalf("UploadV2 after 409 key_taken: %v", err)
	}
	if a.called("key") != 1 || r.called("begin") == 0 {
		t.Fatalf("key %d, begin %d; want the registration answered 409 and the upload made", a.called("key"), r.called("begin"))
	}
}

func TestUploadV2_RegistrationRefusedIsOneLine(t *testing.T) {
	r, a, v := v2World(t)
	priv, _ := testKey(t)
	a.nonceStatus = http.StatusNotFound
	a.nonceBody = "{\"error\":\"no live deployment\nholds this agent_seal\"}"
	_, err := UploadV2(context.Background(), blob(t, 100), v, priv)
	if err == nil {
		t.Fatal("UploadV2 succeeded with a refused registration")
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "0g-storage upload: storage key: register: attestor POST /storage/v2/nonce: HTTP 404: ") || strings.Contains(msg, "\n") {
		t.Fatalf("err = %q, want one line naming the refused nonce", msg)
	}
	assertNoKey(t, "error", msg)
	if r.called("begin") != 0 {
		t.Fatal("an upload began without a registered key")
	}
	a.nonceStatus = 0
	if _, err := UploadV2(context.Background(), blob(t, 100), v, priv); err != nil {
		t.Fatalf("UploadV2 once the attestor answers: %v", err)
	}
	if r.called("standing") != 2 {
		t.Fatalf("standing asked %d times; a failed registration is tried again on the next upload", r.called("standing"))
	}
}

func TestUploadV2_OtherStandingRefusalRegistersNothing(t *testing.T) {
	r, a, v := v2World(t)
	priv, _ := testKey(t)
	r.standingRefuse = &relaywire.Error{Code: "PermissionDenied", Reason: "ACCOUNT", Message: "not a storage key", AccountReason: "key_not_storage"}
	_, err := UploadV2(context.Background(), blob(t, 100), v, priv)
	if err == nil || !strings.HasPrefix(err.Error(), "0g-storage upload: storage key: standing: ") || !strings.Contains(err.Error(), "key_not_storage") {
		t.Fatalf("err = %v, want the standing refusal", err)
	}
	if a.called("nonce") != 0 {
		t.Fatal("registered a key the relayer knows")
	}
}

func TestUploadV2_NoSigner(t *testing.T) {
	_, _, v := v2World(t)
	if _, err := UploadV2(context.Background(), []byte("x"), v, nil); err == nil || err.Error() != "0g-storage upload: no signing key" {
		t.Fatalf("err = %v", err)
	}
}

func TestUploadV2_DomainMismatchIsRefused(t *testing.T) {
	_, _, v := v2World(t)
	priv, _ := testKey(t)
	v.ChainID = 1
	_, err := UploadV2(context.Background(), []byte("ciphertext"), v, priv)
	if err == nil || !strings.HasPrefix(err.Error(), "0g-storage upload: ") || !strings.Contains(err.Error(), "signing domain") {
		t.Fatalf("err = %v, want the relayer's signing domain refused", err)
	}
}

func TestDownload_V2ByHashAndThroughTheMap(t *testing.T) {
	r, a, v := v2World(t)
	useV2For(t, &v)
	data := blob(t, 3*fakeChunk+5)
	h := r.put(data)

	got, err := Download(context.Background(), h.Hex(), Location{})
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Download by v2 hash = %d bytes, %v", len(got), err)
	}

	old := blob(t, 700)
	root, err := v1Root(old)
	if err != nil {
		t.Fatal(err)
	}
	h2 := r.put(old)
	a.mapping["0x"+hex.EncodeToString(root[:])] = map[string]any{"data_hash": h2.Hex(), "size": len(old)}
	got, err = Download(context.Background(), "0x"+hex.EncodeToString(root[:]), Location{})
	if err != nil || !bytes.Equal(got, old) {
		t.Fatalf("Download of a mapped v1 root = %d bytes, %v", len(got), err)
	}
	if a.called("map ") != 1 {
		t.Fatalf("map asked %d times", a.called("map "))
	}
}

func TestDownload_V2PointerReadsWithoutAdvertisedV2(t *testing.T) {
	r, a, _ := v2World(t)
	useV2For(t, nil)
	data := blob(t, 300)
	h := r.put(data)
	got, err := Download(context.Background(), h.Hex(), Location{Relayer: r.srv.URL})
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Download = %d bytes, %v", len(got), err)
	}
	if a.called("") != 0 {
		t.Fatal("asked the attestor's map without v2 advertised")
	}
}

func TestDownload_V2MissFallsToTheV1CLI(t *testing.T) {
	record := fakeCLI(t)
	_, a, v := v2World(t)
	useV2For(t, &v)
	body, err := Download(context.Background(), testRoot, Location{Indexer: "http://indexer.invalid"})
	if err != nil || string(body) != "blob-bytes" {
		t.Fatalf("Download = %q, %v; want the CLI's output", body, err)
	}
	if file, _ := recorded(t, record); file == "" {
		t.Fatal("the CLI did not run")
	}
	if a.called("map ") != 0 {
		t.Fatal("asked the map although v1 answered")
	}
}

type stepLog []string

func (l *stepLog) add(s string) { *l = append(*l, s) }

func TestReads_Order(t *testing.T) {
	old := []byte("an old v1 blob, migrated to v2")
	root, err := v1Root(old)
	if err != nil {
		t.Fatal(err)
	}
	rootHex := "0x" + hex.EncodeToString(root[:])
	migrated := [32]byte{0xaa}
	other := [32]byte{0xbb}
	v2Files := map[[32]byte][]byte{migrated: old, other: []byte("other bytes")}
	answers := []byte("the answer")

	for _, c := range []struct {
		name     string
		v2Has    bool
		v1OK     bool
		indexer  string
		mapTo    *[32]byte
		noMap    bool
		want     []byte
		err      string
		steps    []string
		attempts int
	}{
		{name: "v2 answers", v2Has: true, indexer: "idx", want: answers, steps: []string{"v2"}, attempts: 1},
		{name: "v1 answers after a v2 miss", v1OK: true, indexer: "idx", want: answers, steps: []string{"v2", "v1"}, attempts: 1},
		{name: "map answers after v2 and v1", indexer: "idx", mapTo: &migrated, want: old, steps: []string{"v2", "v1", "map", "v2 mapped"}, attempts: 1},
		{name: "no indexer skips v1", mapTo: &migrated, want: old, steps: []string{"v2", "map", "v2 mapped"}, attempts: 1},
		{name: "map mismatch is refused", indexer: "idx", mapTo: &other, err: "refused: v2 file", attempts: downloadAttempts},
		{name: "not mapped", indexer: "idx", err: "map: not in the attestor's v1-to-v2 map", attempts: downloadAttempts},
		{name: "no map without advertised v2", indexer: "idx", noMap: true, err: "v1: cli failed", attempts: downloadAttempts},
	} {
		t.Run(c.name, func(t *testing.T) {
			var steps stepLog
			pauses := 0
			r := reads{
				v2: func(_ context.Context, relayer string, h [32]byte) ([]byte, error) {
					if relayer != "https://relayer.example" {
						t.Errorf("v2 read from %q", relayer)
					}
					if h == root {
						steps.add("v2")
						if c.v2Has {
							return answers, nil
						}
						return nil, fmt.Errorf("relayclient: 404: %w", transfer.ErrNoSuchFile)
					}
					steps.add("v2 mapped")
					return v2Files[h], nil
				},
				v1: func(_ context.Context, r, indexer string) ([]byte, error) {
					steps.add("v1")
					if r != rootHex || indexer != c.indexer {
						t.Errorf("v1 read %s from %q", r, indexer)
					}
					if c.v1OK {
						return answers, nil
					}
					return nil, errors.New("cli failed:\nfile not found")
				},
				mapped: func(_ context.Context, r [32]byte) (mapEntry, error) {
					steps.add("map")
					if c.mapTo == nil {
						return mapEntry{}, errNotMapped
					}
					return mapEntry{DataHash: *c.mapTo, Size: int64(len(v2Files[*c.mapTo]))}, nil
				},
				pause: func(context.Context, int) error { pauses++; return nil },
			}
			if c.noMap {
				r.mapped = nil
			}
			got, err := r.download(context.Background(), rootHex, "https://relayer.example", c.indexer)
			if pauses != c.attempts-1 {
				t.Errorf("%d pauses, want %d", pauses, c.attempts-1)
			}
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), "\n") {
					t.Fatalf("err = %v, want one line naming %q", err, c.err)
				}
				return
			}
			if err != nil || !bytes.Equal(got, c.want) {
				t.Fatalf("download = %q, %v; want %q", got, err, c.want)
			}
			if strings.Join(steps, ",") != strings.Join(c.steps, ",") {
				t.Fatalf("steps = %v, want %v", steps, c.steps)
			}
		})
	}
}

func TestFromMap_SizeMismatchIsRefused(t *testing.T) {
	old := []byte("bytes")
	root, _ := v1Root(old)
	r := reads{
		v2:     func(context.Context, string, [32]byte) ([]byte, error) { return old, nil },
		mapped: func(context.Context, [32]byte) (mapEntry, error) { return mapEntry{Size: 9}, nil },
	}
	if _, err := r.fromMap(context.Background(), "https://relayer.example", root); err == nil || !strings.Contains(err.Error(), "the map says 9") {
		t.Fatalf("err = %v", err)
	}
}

func TestReads_StopWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := reads{
		v2: func(context.Context, string, [32]byte) ([]byte, error) { cancel(); return nil, errors.New("down") },
		v1: func(context.Context, string, string) ([]byte, error) { return nil, errors.New("down") },
		pause: func(ctx context.Context, _ int) error {
			return ctx.Err()
		},
	}
	if _, err := r.download(ctx, testRoot, "https://relayer.example", "idx"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the context's", err)
	}
}

func TestUploadV2Path_NamesNoProcessAPI(t *testing.T) {
	ix := indexPackage(t)
	up := ix.reach("UploadV2")
	for _, want := range []string{"UploadV2", "ensureKey", "relayerFor", "V2.keyNonce", "V2.registerKey", "attestorCall"} {
		if !up[want] {
			t.Fatalf("UploadV2 does not reach %s; the reachability walk is broken (reached %v)", want, keys(up))
		}
	}
	if found := ix.processCalls(up); len(found) > 0 {
		t.Fatalf("the v2 upload path can start a process:\n%s", strings.Join(found, "\n"))
	}
}
