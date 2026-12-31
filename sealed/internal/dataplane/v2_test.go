package dataplane

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relayauth"
	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const testChainID = 16602

var testPayouts = common.HexToAddress("0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b")

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func addrOf(k StorageKey) common.Address { return crypto.PubkeyToAddress(k.Key.PublicKey) }

func v2World(t *testing.T, readers ...string) (*fakeRelayer, V2) {
	t.Helper()
	r := newFakeRelayer(t, relayauth.Domain{ChainID: testChainID, VerifyingContract: testPayouts})
	v := V2{Relayer: r.srv.URL, ChainID: testChainID, Payouts: testPayouts, Write: StorageKey{Account: "mine", Key: newKey(t)}}
	for _, account := range readers {
		v.Read = append(v.Read, StorageKey{Account: account, Key: newKey(t)})
	}
	for _, k := range v.keys() {
		r.accounts[addrOf(k)] = k.Account
	}
	prev := ActiveV2()
	UseV2(&v)
	t.Cleanup(func() { UseV2(prev) })
	return r, v
}

func blob(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseStorage(t *testing.T) {
	key := "0x" + strings.Repeat("11", 32)
	good := `{"version":1,"relayer":"https://relayer.example","chain_id":16602,"payouts":"` + testPayouts.Hex() + `","write":{"account":"a","key":"` + key + `","max_bytes":4096,"held_bytes":17},"read":[{"account":"b","key":"` + key + `"}]}`
	v, err := ParseStorage([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if v.Relayer != "https://relayer.example" || v.ChainID != 16602 || v.Payouts != testPayouts || v.Write.Account != "a" || v.MaxBytes != 4096 || v.HeldBytes != 17 || len(v.Read) != 1 || v.Read[0].Account != "b" {
		t.Fatalf("ParseStorage = %+v", v)
	}
	for _, c := range []struct{ name, from, to, err string }{
		{"not json", good, "<html>", "not the JSON object"},
		{"another version", `"version":1`, `"version":2`, "version 2"},
		{"no chain", `16602`, `0`, "no chain_id"},
		{"payouts", testPayouts.Hex(), "0x0", "is not an address"},
		{"payouts zero", testPayouts.Hex(), "0x" + strings.Repeat("0", 40), "is not an address"},
		{"no write account", `"account":"a"`, `"account":""`, "write: a key without an account"},
		{"write key", `"account":"a","key":"` + key, `"account":"a","key":"0x12`, "write: the key of account a"},
		{"read key", `"account":"b","key":"` + key, `"account":"b","key":"0x12`, "read: the key of account b"},
		{"plain http", "https://relayer.example", "http://relayer.example", "https"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseStorage([]byte(strings.Replace(good, c.from, c.to, 1)))
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Fatalf("err = %v, want one naming %q", err, c.err)
			}
			if strings.Contains(err.Error(), strings.Repeat("11", 8)) {
				t.Fatalf("the error shows a key: %v", err)
			}
		})
	}
}

func TestUploadV2_StoresUnderTheWriteKeyOnly(t *testing.T) {
	r, v := v2World(t, "former")
	data := blob(t, 5*fakeChunk+3)
	h, err := UploadV2(context.Background(), data, v)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.files[common.Hash(h)], data) || r.owners[common.Hash(h)] != "mine" {
		t.Fatalf("stored %d bytes for %q", len(r.files[common.Hash(h)]), r.owners[common.Hash(h)])
	}
	if a, ok := AccountOf(h); !ok || a != "mine" {
		t.Fatalf("AccountOf = %q, %v", a, ok)
	}
	got, err := Download(context.Background(), common.Hash(h).Hex(), Location{V2: true})
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Download = %d bytes, %v", len(got), err)
	}
}

func TestUploadV2_ARefusalNamesItsReason(t *testing.T) {
	r, v := v2World(t)
	r.beginRefuse = &relaywire.Error{Code: "PermissionDenied", Reason: "ACCOUNT", AccountReason: "no_funds", Message: "no"}
	_, err := UploadV2(context.Background(), []byte("x"), v)
	var refused *Refused
	if !errors.As(err, &refused) || refused.Reason != "no_funds" || err.Error() != "0g-storage upload: storage refused: no_funds" {
		t.Fatalf("err = %v", err)
	}
	r.beginRefuse = nil
	delete(r.accounts, addrOf(v.Write))
	if _, err = UploadV2(context.Background(), []byte("x"), v); !errors.As(err, &refused) || refused.Reason != "key_unknown" {
		t.Fatalf("err = %v, want the unknown key", err)
	}
}

func TestDownload_V2AsksOneAccountAfterTheOther(t *testing.T) {
	r, v := v2World(t, "former", "older")
	mine, former, older := blob(t, 300), blob(t, 301), blob(t, 302)
	for _, c := range []struct {
		account string
		data    []byte
		asked   []StorageKey
	}{
		{"mine", mine, []StorageKey{v.Write}},
		{"former", former, []StorageKey{v.Write, v.Read[0]}},
		{"older", older, []StorageKey{v.Write, v.Read[0], v.Read[1]}},
	} {
		h := r.put(c.account, c.data)
		r.tickets = nil
		got, err := Download(context.Background(), h.Hex(), Location{V2: true})
		if err != nil || !bytes.Equal(got, c.data) {
			t.Fatalf("%s: Download = %d bytes, %v", c.account, len(got), err)
		}
		if len(r.tickets) != len(c.asked) {
			t.Fatalf("%s: %d asked, want %d", c.account, len(r.tickets), len(c.asked))
		}
		for i, k := range c.asked {
			if r.tickets[i] != addrOf(k) {
				t.Fatalf("%s: ask %d went out under another key", c.account, i)
			}
		}
		if a, _ := AccountOf(h); a != c.account {
			t.Fatalf("AccountOf = %q, want %q", a, c.account)
		}
	}
}

func TestDownload_FromAnotherAgentsStorageAsksThereOnly(t *testing.T) {
	r, v := v2World(t)
	source := StorageKey{Account: "source", Key: newKey(t)}
	r.accounts[addrOf(source)] = "source"
	data := blob(t, 64)
	h := r.put("source", data)
	from := &V2{Relayer: v.Relayer, ChainID: v.ChainID, Payouts: v.Payouts, Read: []StorageKey{source}}
	for _, own := range []*V2{&v, nil} {
		UseV2(own)
		r.tickets = nil
		got, err := Download(context.Background(), h.Hex(), Location{V2: true, From: from})
		if err != nil || !bytes.Equal(got, data) || len(r.tickets) != 1 || r.tickets[0] != addrOf(source) {
			t.Fatalf("own storage %v: Download = %d bytes, %v, asked %v", own != nil, len(got), err, r.tickets)
		}
	}
}

func TestParseSource_NeedsNoKeyToWrite(t *testing.T) {
	raw := `{"version":1,"relayer":"https://relayer.example","chain_id":16602,"payouts":"` + testPayouts.Hex() + `","read":[{"account":"b","key":"0x` + strings.Repeat("11", 32) + `"}]}`
	v, err := ParseSource([]byte(raw))
	if err != nil || v.Write.Key != nil || len(v.Read) != 1 || v.Read[0].Account != "b" {
		t.Fatalf("ParseSource = %+v, %v", v, err)
	}
	if _, err := ParseStorage([]byte(raw)); err == nil {
		t.Fatal("a boot without a key to write is taken")
	}
}

func TestDownload_V2WithoutKeysSaysSo(t *testing.T) {
	prev := ActiveV2()
	UseV2(nil)
	t.Cleanup(func() { UseV2(prev) })
	_, err := Download(context.Background(), "0x"+strings.Repeat("ab", 32), Location{V2: true})
	if err == nil || !strings.Contains(err.Error(), "gave this boot no storage key") {
		t.Fatalf("err = %v", err)
	}
}

func TestDownload_V1PointerNeverAsksV2(t *testing.T) {
	fakeCLI(t)
	r, _ := v2World(t)
	body, err := Download(context.Background(), testRoot, Location{Indexer: "http://indexer.invalid"})
	if err != nil || string(body) != "blob-bytes" {
		t.Fatalf("Download = %q, %v; want the CLI's output", body, err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("the relayer was asked: %v", r.calls)
	}
}

func TestDownloadV2_StopsAtTheFirstAnswerThatIsNotMissing(t *testing.T) {
	r, v := v2World(t, "former")
	h := r.put("former", []byte("data"))
	r.hotStatus, r.hotRefuse = 402, &relaywire.Error{Code: "PermissionDenied", Reason: "ACCOUNT", AccountReason: "sponsor_cap", Message: "no"}
	pauses := 0
	_, err := downloadV2(context.Background(), v, v.keys(), h, downloadAttempts, func(context.Context, int) error { pauses++; return nil })
	var refused *Refused
	if !errors.As(err, &refused) || refused.Reason != "sponsor_cap" || err.Error() != "storage refused: sponsor_cap" {
		t.Fatalf("err = %v", err)
	}
	if pauses != refusedReads-1 || len(r.tickets) != refusedReads {
		t.Fatalf("%d pauses and %d asks, want %d tries under the first key", pauses, len(r.tickets), refusedReads)
	}
	for _, a := range r.tickets {
		if a != addrOf(v.Write) {
			t.Fatal("another key was tried after a refusal")
		}
	}
}

func TestDownloadV2_WaitsForAServiceThatCannotSayNow(t *testing.T) {
	wait := busyWait
	busyWait = 50 * time.Millisecond
	t.Cleanup(func() { busyWait = wait })
	for _, e := range []relaywire.Error{
		{Code: "Unavailable", Reason: "ACCOUNT", AccountReason: "account_unavailable", Message: "later", Retry: true},
		{Code: "ResourceExhausted", Reason: "ACCOUNT", AccountReason: "limit_hot_tickets_per_minute", Message: "later", Retry: true},
		{Code: "Unavailable", Reason: "ACCOUNT", AccountReason: "lookup_rate", Message: "later"},
	} {
		r, v := v2World(t, "former")
		h := r.put("mine", []byte("data"))
		r.hotStatus, r.hotRefuse = 503, &e
		pauses := 0
		got, err := downloadV2(context.Background(), v, v.keys(), h, downloadAttempts, func(context.Context, int) error {
			if pauses++; pauses == refusedReads+2 {
				r.hotStatus, r.hotRefuse = 0, nil
			}
			return nil
		})
		if err != nil || string(got) != "data" {
			t.Fatalf("%s: %q, %v after %d pauses", e.AccountReason, got, err, pauses)
		}
		var refused *Refused
		r.hotStatus, r.hotRefuse = 503, &e
		if _, err := v.Holds(context.Background(), common.Hash{8}); err == nil || errors.As(err, &refused) {
			t.Fatalf("%s: %v", e.AccountReason, err)
		}
	}
}

func TestDownloadV2_TriesAgainWhatIsMissingEverywhere(t *testing.T) {
	r, v := v2World(t, "former")
	pauses := 0
	_, err := downloadV2(context.Background(), v, v.keys(), [32]byte{1}, downloadAttempts, func(context.Context, int) error { pauses++; return nil })
	if !errors.Is(err, transfer.ErrNoSuchFile) || strings.Contains(err.Error(), "\n") {
		t.Fatalf("err = %v", err)
	}
	if pauses != absentReads-1 || len(r.tickets) != 2*absentReads {
		t.Fatalf("%d pauses, %d asks", pauses, len(r.tickets))
	}
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := downloadV2(ctx, v, v.keys(), [32]byte{1}, downloadAttempts, func(ctx context.Context, _ int) error { cancel(); return ctx.Err() }); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the context's", err)
	}
}

func TestHolds(t *testing.T) {
	r, v := v2World(t, "former")
	mine, former := r.put("mine", []byte("one")), r.put("former", []byte("two"))
	for _, c := range []struct {
		h    common.Hash
		want bool
	}{{mine, true}, {former, false}, {common.Hash{9}, false}} {
		got, err := v.Holds(context.Background(), c.h)
		if err != nil || got != c.want {
			t.Fatalf("Holds(%x) = %v, %v", c.h[:2], got, err)
		}
	}
	asks := len(r.tickets)
	if got, _ := v.Holds(context.Background(), mine); !got || len(r.tickets) != asks {
		t.Fatal("what is known was asked again")
	}
	if _, err := Download(context.Background(), former.Hex(), Location{V2: true}); err != nil {
		t.Fatal(err)
	}
	asks = len(r.tickets)
	if got, _ := v.Holds(context.Background(), former); got || len(r.tickets) != asks {
		t.Fatal("a file served by another account counts as held")
	}
	r.hotStatus, r.hotRefuse = 402, &relaywire.Error{Code: "PermissionDenied", Reason: "ACCOUNT", AccountReason: "no_funds", Message: "no"}
	if _, err := v.Holds(context.Background(), common.Hash{8}); err == nil {
		t.Fatal("a refusal counts as an answer")
	}
}

func TestDownload_V2TakesNoFileLargerThanAnyBlob(t *testing.T) {
	r, _ := v2World(t)
	most := maxV2File
	t.Cleanup(func() { maxV2File = most })
	maxV2File = 10
	for size, want := range map[int]bool{10: true, 11: false} {
		h := r.put("mine", blob(t, size))
		_, err := ActiveV2().read(context.Background(), ActiveV2().keys(), h)
		if (err == nil) != want {
			t.Fatalf("%d bytes: %v", size, err)
		}
	}
}

func TestUseV2_ForgetsWhatTheOldKeysFound(t *testing.T) {
	_, v := v2World(t)
	h, err := UploadV2(context.Background(), []byte("x"), v)
	if err != nil {
		t.Fatal(err)
	}
	UseV2(&v)
	if a, ok := AccountOf(h); ok {
		t.Fatalf("still known to be in %q", a)
	}
}

func TestPointer_Location(t *testing.T) {
	for _, c := range []struct {
		p    Pointer
		want string
	}{
		{Pointer{Storage: StorageV2, Indexer: "https://relayer.example"}, "v2"},
		{Pointer{Indexer: "https://own"}, "https://own"},
		{Pointer{}, "https://fallback"},
		{Pointer{Storage: "another-storage", Indexer: "https://own"}, "https://own"},
	} {
		got := c.p.Location("https://fallback")
		if name := map[bool]string{true: "v2", false: got.Indexer}[got.V2]; name != c.want {
			t.Fatalf("Location(%+v) = %+v", c.p, got)
		}
	}
}

func TestUploadV2Path_NamesNoProcessAPI(t *testing.T) {
	ix := indexPackage(t)
	up := ix.reach("UploadV2")
	for _, want := range []string{"UploadV2", "V2.client", "refusal", "remember"} {
		if !up[want] {
			t.Fatalf("UploadV2 does not reach %s; the reachability walk is broken (reached %v)", want, keys(up))
		}
	}
	if found := ix.processCalls(up); len(found) > 0 {
		t.Fatalf("the v2 upload path can start a process:\n%s", strings.Join(found, "\n"))
	}
}

func TestPointer_JSON(t *testing.T) {
	for want, p := range map[string]Pointer{
		`{"root_hash":"0x01","indexer":"https://i","size":3}`:                           {RootHash: "0x01", Indexer: "https://i", Size: 3},
		`{"root_hash":"0x01","indexer":"https://r","size":3,"storage":"0g-storage-v2"}`: {RootHash: "0x01", Indexer: "https://r", Size: 3, Storage: StorageV2},
	} {
		if got, err := json.Marshal(p); err != nil || string(got) != want {
			t.Fatalf("Marshal = %s, %v; want %s", got, err, want)
		}
	}
}

func TestRefusal_SaysWhoseAccountAndForgetsTheOwn(t *testing.T) {
	r, v := v2World(t, "former")
	mine, former := r.put("mine", []byte("one")), r.put("former", []byte("two"))
	for _, h := range []common.Hash{mine, former} {
		if _, err := Download(context.Background(), h.Hex(), Location{V2: true}); err != nil {
			t.Fatal(err)
		}
	}
	doubts := Doubts()
	from := V2{Relayer: v.Relayer, ChainID: v.ChainID, Payouts: v.Payouts, Read: v.Read}
	r.hotStatus, r.hotRefuse = 402, &relaywire.Error{Code: "PermissionDenied", Reason: "ACCOUNT", AccountReason: "no_funds", Message: "no"}
	_, err := Download(context.Background(), former.Hex(), Location{V2: true, From: &from, Brief: true})
	var refused *Refused
	if !errors.As(err, &refused) || !refused.Source || refused.Error() != "storage refused: no_funds (the source's account)" || Doubts() != doubts {
		t.Fatalf("the source's: %v, %d doubts", err, Doubts()-doubts)
	}
	if held, err := v.Holds(context.Background(), mine); err != nil || !held {
		t.Fatalf("a refusal of the source's account says something about the own: %v, %v", held, err)
	}
	refused = nil
	if _, err = v.Look(context.Background(), mine); !errors.As(err, &refused) || refused.Source || refused.Error() != "storage refused: no_funds" || Doubts() != doubts+1 {
		t.Fatalf("the own: %v, %d doubts", err, Doubts()-doubts)
	}
	r.hotRefuse = nil
	r.mu.Lock()
	delete(r.files, mine)
	r.mu.Unlock()
	if held, err := v.Holds(context.Background(), mine); err != nil || held {
		t.Fatalf("what was held before the refusal still counts: %v, %v", held, err)
	}
	if a, ok := AccountOf(former); !ok || a != "former" {
		t.Fatal("where the source's files are is forgotten")
	}
}

func TestLook_AsksThoughItIsKnown(t *testing.T) {
	r, v := v2World(t)
	h, err := UploadV2(context.Background(), blob(t, 300), v)
	if err != nil {
		t.Fatal(err)
	}
	asks := len(r.tickets)
	if held, err := v.Look(context.Background(), h); err != nil || !held || len(r.tickets) != asks+1 {
		t.Fatalf("%v, %v after %d asks", held, err, len(r.tickets)-asks)
	}
	r.mu.Lock()
	delete(r.files, common.Hash(h))
	r.mu.Unlock()
	if held, err := v.Look(context.Background(), h); err != nil || held {
		t.Fatalf("%v, %v", held, err)
	}
}

func TestDownload_AMergesReadsSayNothingAboutWhereTheAgentsFilesAre(t *testing.T) {
	r, v := v2World(t, "source")
	h := r.put("source", []byte("in both"))
	from := V2{Relayer: v.Relayer, ChainID: v.ChainID, Payouts: v.Payouts, Read: v.Read}
	if _, err := Download(context.Background(), h.Hex(), Location{V2: true, From: &from}); err != nil {
		t.Fatal(err)
	}
	if a, ok := AccountOf(h); ok {
		t.Fatalf("remembered as in %s", a)
	}
}

func TestDownload_BriefGivesUpSoon(t *testing.T) {
	r, _ := v2World(t)
	unit := ReadBackoff
	ReadBackoff = time.Millisecond
	t.Cleanup(func() { ReadBackoff = unit })
	_, err := Download(context.Background(), common.Hash{1}.Hex(), Location{V2: true, Brief: true})
	if !NotThere(err) || len(r.tickets) != briefAttempts {
		t.Fatalf("%v after %d tries", err, len(r.tickets))
	}
	r.tickets = nil
	if _, err = Download(context.Background(), common.Hash{1}.Hex(), Location{V2: true}); !NotThere(err) || len(r.tickets) != absentReads {
		t.Fatalf("%v after %d tries", err, len(r.tickets))
	}
	if NotThere(errors.New("connection reset")) {
		t.Fatal("a broken connection counts as an answer")
	}
}
