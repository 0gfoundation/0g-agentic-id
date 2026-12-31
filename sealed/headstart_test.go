package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/chain/chaintest"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/layers"
	"seal-verify/internal/provision"
)

func chainBootstrap(rpcURL, contractHex, sealIDHex string, agentSealPriv []byte, agentKEM *hybridkem.Key, fallbackIndexer string, notBefore uint64, onOpen func(context.Context, *chain.Client, chain.View)) (*chainBootstrapResult, error) {
	ctx, cancel := context.WithCancel(context.Background())
	from := openAhead(ctx, rpcURL, contractHex, sealIDHex, "")
	defer func() {
		cancel()
		_, _ = from.wait(context.Background())
	}()
	return bootstrapFrom(from, agentSealPriv, agentKEM, fallbackIndexer, bootWants{notBefore: notBefore}, onOpen)
}

const aSealID = "0x00000000000000000000000000000000000000000000000000000000000000a1"

var seller, buyer = common.Address{1}, common.Address{2}

type bootNode struct {
	mu       sync.Mutex
	abi      abi.ABI
	block    uint64
	mintedAt uint64
	soldAt   uint64
	grows    uint64
	fails    int
	asked    int
	hangs    time.Duration
}

func (n *bootNode) one(_ common.Address, data []byte) ([]byte, bool) {
	m, err := n.abi.MethodById(data[:4])
	if err != nil {
		return nil, false
	}
	var out []byte
	switch m.Name {
	case "getAgentIdBySealId":
		id := big.NewInt(42)
		if n.block < n.mintedAt {
			id = new(big.Int)
		}
		out, err = m.Outputs.Pack(id)
	case "ownerOf":
		owner := common.BigToAddress(new(big.Int).SetUint64(n.block))
		if n.soldAt > 0 {
			owner = seller
			if n.block >= n.soldAt {
				owner = buyer
			}
		}
		out, err = m.Outputs.Pack(owner)
	case "intelligentDatasOf":
		out, err = m.Outputs.Pack([]chain.IntelligentData{})
	case "sealedKeysOf":
		out, err = m.Outputs.Pack([][]byte{})
	default:
		return nil, false
	}
	return out, err == nil
}

func (n *bootNode) reply(raw json.RawMessage) any {
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(raw, &req)
	said := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	switch req.Method {
	case "eth_chainId":
		said["result"] = "0x40da"
	case "eth_call":
		var call struct {
			To    common.Address
			Input string
		}
		_ = json.Unmarshal(req.Params[0], &call)
		data, _ := hex.DecodeString(strings.TrimPrefix(call.Input, "0x"))
		out, ok := chaintest.Answer(data, n.block, n.one)
		if call.To != chaintest.Multicall || !ok {
			said["error"] = map[string]any{"code": 3, "message": "execution reverted"}
			return said
		}
		said["result"] = "0x" + hex.EncodeToString(out)
	default:
		said["error"] = map[string]any{"code": -32601, "message": "method not found"}
	}
	return said
}

func (n *bootNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked++
	n.block += n.grows
	time.Sleep(n.hangs)
	if n.fails > 0 {
		n.fails--
		http.Error(w, "away", http.StatusBadGateway)
		return
	}
	var many []json.RawMessage
	if json.Unmarshal(body, &many) != nil {
		_ = json.NewEncoder(w).Encode(n.reply(body))
		return
	}
	said := make([]any, len(many))
	for i := range many {
		said[i] = n.reply(many[i])
	}
	_ = json.NewEncoder(w).Encode(said)
}

func (n *bootNode) serve(t *testing.T) string {
	t.Helper()
	var err error
	if n.abi, err = abi.JSON(strings.NewReader(chain.AgenticIDABI)); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	return srv.URL
}

func quickly(t *testing.T) {
	t.Helper()
	pause, look, floor, within, fresh := chain.ReadPause, mintLook, floorTimeout, openWithin, viewStaysFresh
	chain.ReadPause, mintLook = time.Millisecond, time.Millisecond
	t.Cleanup(func() {
		chain.ReadPause, mintLook, floorTimeout, openWithin, viewStaysFresh = pause, look, floor, within, fresh
	})
}

func openFor(t *testing.T, url string) *opening {
	ctx, cancel := context.WithCancel(context.Background())
	from := openAhead(ctx, url, modelContract, aSealID, "")
	t.Cleanup(func() {
		cancel()
		_, _ = from.wait(context.Background())
	})
	return from
}

func (n *bootNode) boot(t *testing.T, notBefore uint64) (*chainBootstrapResult, error) {
	t.Helper()
	return bootstrapFrom(openFor(t, n.serve(t)), make([]byte, 32), nil, "http://indexer", bootWants{notBefore: notBefore}, nil)
}

func TestBootstrap_WaitsForTheMint(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 100, mintedAt: 130, grows: 1}
	res, err := n.boot(t, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.agentID.Int64() != 42 || res.view.Block < 130 || res.client.ChainID().Int64() != 16602 {
		t.Fatalf("%+v", res)
	}
	if res.owner != common.BigToAddress(new(big.Int).SetUint64(res.view.Block)).Hex() {
		t.Fatalf("the owner %s is not of block %d", res.owner, res.view.Block)
	}
	if n.asked > 40 {
		t.Fatalf("%d requests until the mint: a look before the mint must be one request", n.asked)
	}
}

func TestBootstrap_NeverStartsFromBeforeTheLastSave(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 100, grows: 1}
	res, err := n.boot(t, 120)
	if err != nil || res.view.Block < 120 {
		t.Fatalf("block %v: %v", res, err)
	}
	floorTimeout = 20 * time.Millisecond
	n = &bootNode{block: 100}
	if res, err = n.boot(t, 120); !errors.Is(err, chain.ErrBehind) || !isTransient(err) || res != nil {
		t.Fatalf("%v, %v", res, err)
	}
}

func TestBootstrap_WaitsForTheOwnerItWasStartedFor(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 100, soldAt: 140, grows: 1}
	bootFor := func(owner string) (*chainBootstrapResult, error) {
		return bootstrapFrom(openFor(t, n.serve(t)), make([]byte, 32), nil, "http://indexer", bootWants{owner: owner}, nil)
	}
	if res, err := bootFor(strings.ToLower(buyer.Hex())); err != nil || res.owner != buyer.Hex() || res.view.Block < 140 {
		t.Fatalf("%v, %v", res, err)
	}
	floorTimeout = 20 * time.Millisecond
	if res, err := bootFor(seller.Hex()); !errors.Is(err, chain.ErrBehind) || !isTransient(err) || res != nil || !strings.Contains(err.Error(), buyer.Hex()) {
		t.Fatalf("%v, %v", res, err)
	}
}

func TestBootstrap_ReadsAgainWhatGotOldWhileItWaited(t *testing.T) {
	quickly(t)
	for _, isOld := range []bool{true, false} {
		n := &bootNode{block: 100, grows: 1, soldAt: 1 << 40}
		from := openFor(t, n.serve(t))
		first, err := from.wait(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if isOld {
			from.got.view.At = time.Now().Add(-viewStaysFresh)
		}
		want := wantsOf(provision.Result{Owner: seller.Hex()}, aSealID)
		res, err := bootstrapFrom(from, make([]byte, 32), nil, "http://indexer", want, nil)
		if err != nil || (res.view.Block > first.view.Block) != isOld {
			t.Fatalf("old %v: block %d after %d: %v", isOld, res.view.Block, first.view.Block, err)
		}
	}
}

func TestBootstrap_AnAttestorThatNamesNoOwnerGetsAReadingFromAfterItsAnswer(t *testing.T) {
	quickly(t)
	for named, block := range map[string]uint64{common.BigToAddress(big.NewInt(100)).Hex(): 100, "": 101} {
		n := &bootNode{block: 100}
		from := openFor(t, n.serve(t))
		if _, err := from.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		n.block = 101
		n.mu.Unlock()
		want := wantsOf(provision.Result{Owner: named}, aSealID)
		res, err := bootstrapFrom(from, make([]byte, 32), nil, "http://indexer", want, nil)
		if err != nil || res.view.Block != block {
			t.Fatalf("owner %q: %+v, %v", named, res, err)
		}
	}
}

func TestBootstrap_AnOutageThatEndsBeforeTheKeyComesCostsNothing(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 100, fails: 3 * readsThatMayFail}
	from := openFor(t, n.serve(t))
	if _, err := from.wait(context.Background()); err != nil {
		t.Fatalf("it gave up: %v", err)
	}
	if res, err := bootstrapFrom(from, make([]byte, 32), nil, "http://indexer", bootWants{}, nil); err != nil || res.agentID.Int64() != 42 {
		t.Fatalf("%v, %v", res, err)
	}
}

func TestBootstrap_TakesTheAnswerOfASlowNode(t *testing.T) {
	quickly(t)
	viewStaysFresh = 20 * time.Millisecond
	for _, owner := range []string{common.BigToAddress(big.NewInt(100)).Hex(), ""} {
		n := &bootNode{block: 100, hangs: 30 * time.Millisecond}
		from := openFor(t, n.serve(t))
		if _, err := from.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(viewStaysFresh)
		n.mu.Lock()
		n.asked = 0
		n.mu.Unlock()
		res, err := bootstrapFrom(from, make([]byte, 32), nil, "http://indexer", wantsOf(provision.Result{Owner: owner}, aSealID), nil)
		if err != nil || res.agentID.Int64() != 42 || n.asked != 2 {
			t.Fatalf("%v; the chain was asked %d times", err, n.asked)
		}
	}
}

func TestOwnerOf_AsksAgainWhileTheNodeIsBehind(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 150, soldAt: 140}
	res, err := bootstrapFrom(openFor(t, n.serve(t)), make([]byte, 32), nil, "http://indexer", bootWants{owner: buyer.Hex()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.block, n.grows, n.asked = 147, 1, 0
	n.mu.Unlock()
	if owner, err := res.client.OwnerOf(context.Background(), res.agentID); err != nil || owner != buyer || n.asked != 3 {
		t.Fatalf("%s, %v after %d questions", owner, err, n.asked)
	}
}

func TestOwnerOf_BelievesNoNodeFromBeforeTheBoot(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 150, soldAt: 140}
	want := bootWants{owner: buyer.Hex()}
	res, err := bootstrapFrom(openFor(t, n.serve(t)), make([]byte, 32), nil, "http://indexer", want, nil)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(block uint64) (common.Address, error) {
		n.mu.Lock()
		n.block = block
		n.mu.Unlock()
		return res.client.OwnerOf(context.Background(), res.agentID)
	}
	if owner, err := ask(139); !errors.Is(err, chain.ErrBehind) {
		t.Fatalf("a node from before the sale says %s, %v", owner, err)
	}
	if owner, err := ask(150); err != nil || owner != buyer {
		t.Fatalf("%s, %v", owner, err)
	}
}

func TestBootstrap_OutlastsANodeThatFails(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 100, fails: 40}
	if _, err := n.boot(t, 0); err != nil {
		t.Fatal(err)
	}
	openWithin = 50 * time.Millisecond
	n = &bootNode{block: 100, fails: 1 << 20}
	if res, err := n.boot(t, 0); err == nil || res != nil || !isTransient(err) || !strings.Contains(err.Error(), "502") {
		t.Fatalf("%v, %v", res, err)
	}
}

func TestBootstrap_ANodeThatFailsWhileTheMintIsAwaitedIsAskedOn(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 100, mintedAt: 101}
	url := n.serve(t)
	from := openFor(t, url)
	if _, err := from.wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.fails, n.grows = 4*readsThatMayFail, 1
	n.mu.Unlock()
	if res, err := bootstrapFrom(from, make([]byte, 32), nil, "http://indexer", bootWants{}, nil); err != nil || res.agentID.Int64() != 42 {
		t.Fatalf("%v, %v", res, err)
	}
}

func TestBootstrap_ASealIDThatIsNoneEndsItForGood(t *testing.T) {
	res, err := chainBootstrap("http://127.0.0.1:1", modelContract, "not-a-seal-id", nil, nil, "", 0, nil)
	if err == nil || res != nil || isTransient(err) {
		t.Fatalf("%v, %v", res, err)
	}
}

func TestProvenValidator_TakesTheAnswerOfTheView(t *testing.T) {
	quickly(t)
	n := &bootNode{block: 100}
	c, view, err := chain.Open(context.Background(), n.serve(t), modelContract, chain.Subject{Seal: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const v = "0x00000000000000000000000000000000000000B7"
	asked := n.asked
	view.Unproven, view.Identity = nil, c.ContractAddr()
	if got := provenValidator(context.Background(), c, view, v); got != v {
		t.Fatalf("%q", got)
	}
	view.Identity = common.Address{9}
	if got := provenValidator(context.Background(), c, view, v); got != "" {
		t.Fatalf("a validator of another registry passed: %q", got)
	}
	if n.asked != asked {
		t.Fatalf("the chain was asked %d times again", n.asked-asked)
	}
}

func TestInstalls_OneDownloadForAllWhoWait(t *testing.T) {
	newLayeredEnv(t)
	var i installs
	var runs atomic.Int32
	open := make(chan struct{})
	install := func(context.Context, string) error { runs.Add(1); <-open; return nil }
	hash := strings.Repeat("ab", 32)
	errs := make(chan error, 5)
	for range 5 {
		go func() { errs <- i.ensure(context.Background(), hash, install) }()
	}
	time.Sleep(20 * time.Millisecond)
	close(open)
	for range 5 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if runs.Load() != 1 {
		t.Fatalf("%d downloads", runs.Load())
	}
}

func TestInstalls_WhoJoinedOneThatFailedTriesItself(t *testing.T) {
	newLayeredEnv(t)
	var i installs
	var runs atomic.Int32
	open, started := make(chan struct{}), make(chan struct{})
	broken := func(context.Context, string) error { close(started); <-open; return errors.New("away") }
	good := func(context.Context, string) error { runs.Add(1); return nil }
	hash := strings.Repeat("ab", 32)
	first := make(chan error, 1)
	go func() { first <- i.ensure(context.Background(), hash, broken) }()
	<-started
	second := make(chan error, 1)
	go func() { second <- i.ensure(context.Background(), hash, good) }()
	time.Sleep(20 * time.Millisecond)
	close(open)
	if err := <-first; err == nil {
		t.Fatal("the failure was swallowed")
	}
	if err := <-second; err != nil || runs.Load() != 1 {
		t.Fatalf("%v after %d tries of its own", err, runs.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	never := func(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() }
	if err := i.ensure(ctx, hash, never); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestPackageToPrepare(t *testing.T) {
	newLayeredEnv(t)
	h := func(b byte) [32]byte { return [32]byte{b} }
	name := func(b byte) string { v := h(b); return hex.EncodeToString(v[:]) }
	listed := [][32]byte{h(1), h(2), h(3)}
	for _, c := range []struct {
		ran, want string
	}{{"", name(3)}, {name(1), name(1)}, {name(9), name(3)}} {
		if got := packageToPrepare(listed, c.ran); got != c.want {
			t.Fatalf("ran %q: %q", c.ran, got)
		}
	}
	layers.MarkHarnessFailed(name(3))
	layers.MarkHarnessFailed(name(1))
	if got := packageToPrepare(listed, name(1)); got != name(2) {
		t.Fatalf("a package that failed here is prepared: %q", got)
	}
	if got := packageToPrepare(nil, name(1)); got != "" {
		t.Fatalf("an unlisted package is prepared: %q", got)
	}
}

func TestBootLists_AnswerFromTheViewOnlyWhileItIsFresh(t *testing.T) {
	ctx := context.Background()
	live := fakeLists{harness: []string{strings.Repeat("cc", 32)}}
	view := chain.View{At: time.Now(), Harness: [][32]byte{{1}, {2}}}
	if got, err := (bootLists{view: view, live: live}).Versions(ctx, kindHarness); err != nil || len(got) != 2 {
		t.Fatalf("%x %v", got, err)
	}
	old, unread := view, view
	old.At = time.Now().Add(-viewStaysFresh)
	unread.Unlisted = errors.New("no")
	for _, v := range []chain.View{old, unread, {}} {
		if got, err := (bootLists{view: v, live: live}).Versions(ctx, kindHarness); err != nil || len(got) != 1 {
			t.Fatalf("%x %v", got, err)
		}
	}
}

func TestLater_EndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	never := ahead(func() (int, error) { select {} })
	if _, err := never.wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got, err := ahead(func() (int, error) { return 7, nil }).wait(context.Background()); got != 7 || err != nil {
		t.Fatal(got, err)
	}
}
