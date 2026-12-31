package commit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/uploader"
)

type fakeChain struct {
	mu      sync.Mutex
	entries []chain.IntelligentData
	reads   int
	landsAt int
	next    []chain.IntelligentData
	err     error
	floor   uint64
}

func (c *fakeChain) NotBefore(block uint64) { c.floor = max(c.floor, block) }

func (c *fakeChain) IntelligentDatasOf(_ context.Context, id *big.Int) ([]chain.IntelligentData, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id.Int64() != 42 {
		return nil, fmt.Errorf("asked about agent %s", id)
	}
	c.reads++
	if c.err != nil {
		return nil, c.err
	}
	if c.landsAt > 0 && c.reads >= c.landsAt {
		c.entries = c.next
	}
	return c.entries, nil
}

func entryOf(role string, b byte) chain.IntelligentData {
	return chain.IntelligentData{DataDescription: `{"role":"` + role + `"}`, DataHash: [32]byte{b}}
}

type desk struct {
	t      *testing.T
	status int
	body   string
	header map[string]string
	hangUp bool
	got    []map[string]string
}

func (d *desk) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/agent/commit" || r.Header.Get("Content-Type") != "application/json" {
		d.t.Errorf("%s %s (%s)", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]string
	if err := json.Unmarshal(raw, &body); err != nil {
		d.t.Errorf("body: %v", err)
	}
	d.got = append(d.got, body)
	if d.hangUp {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			d.t.Error(err)
			return
		}
		_ = conn.Close()
		return
	}
	for k, v := range d.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(d.status)
	_, _ = io.WriteString(w, d.body)
}

func world(t *testing.T, d *desk) (*Attestor, *fakeChain, uploader.Commit) {
	t.Helper()
	t.Setenv(attestorhttp.DevEnv, "true")
	d.t = t
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c := uploader.Commit{
		AgentID:    big.NewInt(42),
		Base:       []chain.IntelligentData{entryOf("a", 1), entryOf("b", 2)},
		Entries:    []chain.IntelligentData{entryOf("a", 3), entryOf("b", 2)},
		SealedKeys: [][]byte{{0xaa}, {0xbb}},
		Files:      []uploader.File{{Account: "acc", Hash: "0x" + strings.Repeat("03", 32), Size: 9}},
	}
	fc := &fakeChain{entries: c.Base, next: c.Entries}
	a := &Attestor{URL: srv.URL + "/", SealID: strings.Repeat("AB", 32), Priv: crypto.FromECDSA(key),
		Token: func() string { return "tok" }, Chain: fc, watchFor: 40 * time.Millisecond, watchEvery: 2 * time.Millisecond}
	return a, fc, c
}

func TestCommit_SendsWhatTheContractSays(t *testing.T) {
	d := &desk{status: 200, body: `{"commit":7,"tx_hash":"0x` + strings.Repeat("0f", 32) + `","block":812,"held_bytes":12,"max_bytes":34}`}
	a, fc, c := world(t, d)
	room, err := a.Commit(context.Background(), c)
	if err != nil || room != (uploader.Room{Held: 12, Max: 34}) || fc.reads != 0 || fc.floor != 812 {
		t.Fatalf("Commit = %+v, %v, %d chain reads, not before block %d", room, err, fc.reads, fc.floor)
	}
	body := d.got[0]
	seal := "0x" + strings.Repeat("ab", 32)
	base := crypto.Keccak256(append(append([]byte{}, c.Base[0].DataHash[:]...), c.Base[1].DataHash[:]...))
	want := `{"v":1,"seal_id":"` + seal + `","agent_id":"42","base":"0x` + hex.EncodeToString(base) + `",` +
		`"entries":[{"description":"{\"role\":\"a\"}","hash":"0x03` + strings.Repeat("00", 31) + `"},{"description":"{\"role\":\"b\"}","hash":"0x02` + strings.Repeat("00", 31) + `"}],` +
		`"sealed_keys":["0xaa","0xbb"],"files":[{"account":"acc","hash":"0x` + strings.Repeat("03", 32) + `","size":9}]}`
	if body["payload"] != want {
		t.Fatalf("payload\n%s\nwant\n%s", body["payload"], want)
	}
	if len(body) != 3 || body["status_binding"] != "tok" {
		t.Fatalf("body %v", body)
	}
	message := fmt.Sprintf("AgentCommit.v1:%s:%x:%x", seal, sha256.Sum256([]byte("tok")), sha256.Sum256([]byte(want)))
	sig, err := hex.DecodeString(strings.TrimPrefix(body["agent_seal_signature"], "0x"))
	if err != nil || len(sig) != 65 || sig[64] < 27 {
		t.Fatalf("signature %q", body["agent_seal_signature"])
	}
	sig[64] -= 27
	pub, err := crypto.SigToPub(crypto.Keccak256([]byte(message)), sig)
	key, _ := crypto.ToECDSA(a.Priv)
	if err != nil || crypto.PubkeyToAddress(*pub) != crypto.PubkeyToAddress(key.PublicKey) {
		t.Fatalf("signed by another key or over another text (%v)", err)
	}
}

func TestCommit_NoFilesIsAnEmptyListAndLooseOnesAreTold(t *testing.T) {
	d := &desk{status: 200, body: `{"commit":1}`}
	a, _, c := world(t, d)
	c.Files = nil
	if _, err := a.Commit(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	c.Loose = []uploader.File{{Account: "acc", Hash: "0x05", Size: 3}}
	if _, err := a.Commit(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(d.got[0]["payload"], `"files":[]}`) || !strings.HasSuffix(d.got[1]["payload"], `"files":[],"loose":[{"account":"acc","hash":"0x05","size":3}]}`) {
		t.Fatalf("payloads %s\n%s", d.got[0]["payload"], d.got[1]["payload"])
	}
}

func TestAsk(t *testing.T) {
	d := &desk{status: 200, body: `{"next_in":420,"block":77,"held_bytes":12,"max_bytes":34}`}
	a, fc, _ := world(t, d)
	s, err := a.Ask(context.Background(), big.NewInt(42), false, "")
	if err != nil || s.Wait != 7*time.Minute || s.Room != (uploader.Room{Held: 12, Max: 34}) || fc.floor != 77 || fc.reads != 0 {
		t.Fatalf("%+v, %v, not before block %d", s, err, fc.floor)
	}
	busy, _, _ := world(t, &desk{status: 200, body: `{"next_in":0,"open":true}`})
	if later, err := busy.Ask(context.Background(), big.NewInt(42), true, ""); err != nil || !later.Open || s.Open {
		t.Fatalf("%+v, %v", later, err)
	}
	seal := "0x" + strings.Repeat("ab", 32)
	if want := `{"v":1,"seal_id":"` + seal + `","agent_id":"42","ask":true}`; d.got[0]["payload"] != want || len(d.got[0]) != 3 {
		t.Fatalf("asked %v", d.got[0])
	}
	if _, err = a.Ask(context.Background(), big.NewInt(42), true, "no_funds"); err != nil || !strings.HasSuffix(d.got[1]["payload"], `"ask":true,"last":true,"left":"no_funds"}`) {
		t.Fatalf("asked %v, %v", d.got[1], err)
	}
	long, cut := "x"+strings.Repeat("没存上", 100), "x"+strings.Repeat("没存上", 33)
	if _, err = a.Ask(context.Background(), big.NewInt(42), true, long); err != nil || !strings.HasSuffix(d.got[2]["payload"], `"last":true,"left":"`+cut+`"}`) {
		t.Fatalf("asked %v, %v", d.got[2], err)
	}
	d.got = d.got[:2]
	if err = a.NoMore(context.Background(), big.NewInt(42), uploader.LastWord{Stored: map[string][]string{"memory/": {}}}, ""); err != nil || !strings.HasSuffix(d.got[2]["payload"], `"ask":true,"last":true,"over":{"stored":{"memory/":[]}}}`) {
		t.Fatalf("said %v, %v", d.got[2], err)
	}
	word := uploader.LastWord{Stored: map[string][]string{"skills/": {"", "0x03"}, "memory/": {"0x01"}}}
	if err = a.NoMore(context.Background(), big.NewInt(42), word, long); err != nil || !strings.HasSuffix(d.got[3]["payload"], `"last":true,"left":"`+cut+`","over":{"stored":{"memory/":["0x01"],"skills/":["","0x03"]}}}`) {
		t.Fatalf("said %v, %v", d.got[3], err)
	}

	var closed *uploader.Closed
	var answered *uploader.Answered
	for _, c := range []struct {
		status int
		code   string
	}{{409, "commits_off"}, {403, "not_the_current_boot"}} {
		a, _, _ := world(t, &desk{status: c.status, body: `{"error":{"code":"` + c.code + `","message":"m"},"held_bytes":1,"max_bytes":2}`})
		if s, err := a.Ask(context.Background(), big.NewInt(42), false, ""); !errors.As(err, &closed) || closed.Code != c.code || !errors.As(err, &answered) || s.Room.Max != 2 {
			t.Fatalf("%s: %+v, %v", c.code, s, err)
		}
		if err := a.NoMore(context.Background(), big.NewInt(42), uploader.LastWord{}, ""); !errors.As(err, &closed) {
			t.Fatalf("%s: %v", c.code, err)
		}
	}
	for _, d := range []*desk{{hangUp: true}, {status: 502, body: "bad gateway"}} {
		a, _, _ := world(t, d)
		if _, err := a.Ask(context.Background(), big.NewInt(42), false, ""); err == nil || errors.As(err, &answered) || errors.Is(err, uploader.ErrUnsettled) {
			t.Fatalf("no answer: %v", err)
		}
	}
}

func TestCommit_TakenIsWaitedForOnChain(t *testing.T) {
	d := &desk{status: 202, body: `{"commit":3}`}
	a, fc, c := world(t, d)
	fc.landsAt = 4
	if _, err := a.Commit(context.Background(), c); err != nil || fc.reads != 4 {
		t.Fatalf("Commit = %v after %d reads", err, fc.reads)
	}
	a, fc, c = world(t, d)
	if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) || !strings.Contains(err.Error(), "commit 3 is not on chain") {
		t.Fatalf("err = %v", err)
	}
	if fc.reads < 2 {
		t.Fatalf("%d reads", fc.reads)
	}
	a, fc, c = world(t, d)
	stop := make(chan struct{})
	close(stop)
	a.Hurry, a.watchFor = stop, 20*time.Second
	if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) || fc.reads > 2 {
		t.Fatalf("a stop does not end the wait: %v after %d reads", err, fc.reads)
	}
}

func TestCommit_AListOfFilesThatChangesNoEntryIsNeverSeenOnChain(t *testing.T) {
	for _, d := range []*desk{{hangUp: true}, {status: 202, body: `{"commit":3}`}} {
		a, fc, c := world(t, d)
		c.Entries = c.Base
		if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) || fc.reads != 0 {
			t.Fatalf("err = %v after %d reads; the chain cannot tell whether the list was taken", err, fc.reads)
		}
	}
}

func TestCommit_AListAloneIsNotWaitedFor(t *testing.T) {
	a, _, c := world(t, &desk{status: 202, body: `{"commit":3}`})
	a.watchFor, a.watchEvery = time.Minute, time.Millisecond
	c.Entries = c.Base
	began := time.Now()
	if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) || time.Since(began) > 10*time.Second {
		t.Fatalf("%v after %s", err, time.Since(began))
	}
}

func TestCommit_LaterAndStale(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
		retry  string
		after  time.Duration
	}{
		{429, "commit_pace", "420", 7 * time.Minute},
		{409, "commit_running", "8", 8 * time.Second},
		{409, "commit_running", "0", minLater},
		{429, "commit_pace", "999999", maxLater},
		{429, "commit_pace", "", time.Minute},
	} {
		d := &desk{status: c.status, body: `{"error":{"code":"` + c.code + `","message":"m"}}`, header: map[string]string{"Retry-After": c.retry}}
		a, _, commit := world(t, d)
		_, err := a.Commit(context.Background(), commit)
		var later *uploader.Later
		if !errors.As(err, &later) || later.After != c.after || later.Why != c.code || !settled(err) {
			t.Fatalf("%+v: %v", c, err)
		}
	}
	a, _, c := world(t, &desk{status: 409, body: `{"error":{"code":"stale_commit"}}`})
	if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrStale) || !settled(err) {
		t.Fatalf("err = %v", err)
	}
}

func settled(err error) bool {
	var answered *uploader.Answered
	return errors.As(err, &answered) && !errors.Is(err, uploader.ErrUnsettled)
}

func TestCommit_OneThatWasGivenUpIsNotAStaleOne(t *testing.T) {
	for _, code := range []string{"commit_failed", "commits_off"} {
		a, _, c := world(t, &desk{status: 409, body: `{"error":{"code":"` + code + `","message":"m"}}`})
		_, err := a.Commit(context.Background(), c)
		var later *uploader.Later
		if !settled(err) || errors.Is(err, uploader.ErrStale) || errors.As(err, &later) || !strings.Contains(err.Error(), code) {
			t.Fatalf("%s: %v", code, err)
		}
	}
}

func TestCommit_WhatARefusalSaysOfTheCommit(t *testing.T) {
	for _, c := range []struct {
		status      int
		body        string
		over, taken bool
	}{
		{409, `{"error":{"code":"stale_commit"}}`, true, true},
		{409, `{"error":{"code":"commit_failed"}}`, true, true},
		{409, `{"error":{"code":"files_gone"},"gone":[{"hash":"0x01","mark":5}]}`, true, false},
		{400, `{"error":{"code":"malformed_commit"}}`, true, false},
		{400, `{"error":{"code":"files_missing"}}`, true, false},
		{404, `{"error":{"code":"not_found"}}`, true, false},
		{413, `{"error":{"code":"commit_too_large"}}`, true, false},
		{413, `{"error":{"code":"storage_full"}}`, true, false},
		{429, `{"error":{"code":"commit_pace"}}`, true, false},
		{400, `<html>bad request</html>`, false, false},
		{404, `not found`, false, false},
		{413, `payload too large`, false, false},
		{401, `{"error":{"code":"unauthorized"}}`, false, false},
		{403, `{"error":{"code":"not_the_current_boot"}}`, false, false},
		{409, `{"error":{"code":"commits_off"}}`, false, false},
	} {
		a, _, commit := world(t, &desk{status: c.status, body: c.body})
		_, err := a.Commit(context.Background(), commit)
		var answered *uploader.Answered
		if !errors.As(err, &answered) || answered.Over != c.over || answered.Taken != c.taken {
			t.Errorf("HTTP %d %s: %+v", c.status, c.body, answered)
		}
	}
}

func TestCommit_SaysWhichFilesAreDeleted(t *testing.T) {
	many := strings.Repeat(`{"hash":"0x`+strings.Repeat("ab", 32)+`","mark":1766966400000000},`, 30_000)
	a, _, c := world(t, &desk{status: 409, body: `{"error":{"code":"files_gone","message":"m"},"gone":[` + many + `{"hash":"0x01","mark":7}],"going":["0x02"]}`})
	_, err := a.Commit(context.Background(), c)
	var deleted *uploader.Deleted
	if !errors.As(err, &deleted) || len(deleted.Gone) != 30_001 || deleted.Gone[30_000] != (uploader.Mark{Hash: "0x01", Mark: 7}) || !slices.Equal(deleted.Going, []string{"0x02"}) {
		t.Fatalf("%.200v", err)
	}
}

func TestCommit_AnUnknownOutcomeIsNotARefusal(t *testing.T) {
	a, fc, c := world(t, &desk{hangUp: true})
	if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) || fc.reads != 1 {
		t.Fatalf("err = %v after %d reads", err, fc.reads)
	}
	a, fc, c = world(t, &desk{hangUp: true})
	fc.landsAt = 1
	if _, err := a.Commit(context.Background(), c); err != nil {
		t.Fatalf("the commit is on chain, err = %v", err)
	}
	a, _, c = world(t, &desk{status: 502, body: "bad gateway"})
	if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) {
		t.Fatalf("err = %v", err)
	}
	a, _, c = world(t, &desk{status: 400, body: `{"error":{"code":"files_missing","message":"m"}}`})
	if _, err := a.Commit(context.Background(), c); !settled(err) || !strings.Contains(err.Error(), "files_missing") {
		t.Fatalf("err = %v", err)
	}
}

func TestCommit_AnAnswerThatNamesNoCommitSettlesNothing(t *testing.T) {
	for _, status := range []int{200, 202} {
		for _, body := range []string{`{}`, `<html>back soon</html>`, ``} {
			for _, last := range []bool{false, true} {
				a, _, c := world(t, &desk{status: status, body: body})
				c.Last = last
				if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) || settled(err) {
					t.Fatalf("HTTP %d %q: %v", status, body, err)
				}
			}
		}
	}
}

func TestCommit_AFullAccountSaysSoAndHowFull(t *testing.T) {
	a, _, c := world(t, &desk{status: 413, body: `{"error":{"code":"storage_full","message":"m"},"held_bytes":90,"max_bytes":100}`})
	room, err := a.Commit(context.Background(), c)
	var refused *dataplane.Refused
	if !errors.As(err, &refused) || !settled(err) || err.Error() != "storage refused: full" || room != (uploader.Room{Held: 90, Max: 100}) {
		t.Fatalf("%+v, %v", room, err)
	}
	a, _, c = world(t, &desk{status: 413, body: `{"error":{"code":"commit_too_large","message":"m"}}`})
	if _, err = a.Commit(context.Background(), c); err == nil || errors.As(err, &refused) && refused.Reason == "full" && strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}
}

func TestCommit_TheLastOneThatIsOnlyTakenIsNotSettled(t *testing.T) {
	d := &desk{status: 202, body: `{"commit":3}`}
	a, fc, c := world(t, d)
	c.Last, a.watchFor = true, 20*time.Second
	if _, err := a.Commit(context.Background(), c); !errors.Is(err, uploader.ErrUnsettled) || fc.reads > 1 {
		t.Fatalf("Commit = %v after %d reads", err, fc.reads)
	}
	if !strings.HasSuffix(d.got[0]["payload"], `,"last":true}`) {
		t.Fatalf("payload %s", d.got[0]["payload"])
	}
}

func TestCommit_NothingLeavesWithoutAToken(t *testing.T) {
	d := &desk{status: 200}
	a, _, c := world(t, d)
	a.Token = func() string { return "" }
	if _, err := a.Commit(context.Background(), c); err == nil || settled(err) || errors.Is(err, uploader.ErrUnsettled) || len(d.got) != 0 {
		t.Fatalf("err = %v, %d requests", err, len(d.got))
	}
	if _, err := a.Ask(context.Background(), c.AgentID, false, ""); err == nil || len(d.got) != 0 {
		t.Fatalf("err = %v, %d requests", err, len(d.got))
	}
}
