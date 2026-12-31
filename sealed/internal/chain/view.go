package chain

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"

	"seal-verify/internal/logger"
)

const multicallABI = `[
  {"type":"function","name":"tryBlockAndAggregate","stateMutability":"payable","inputs":[{"name":"requireSuccess","type":"bool"},{"name":"calls","type":"tuple[]","components":[{"name":"target","type":"address"},{"name":"callData","type":"bytes"}]}],"outputs":[{"name":"blockNumber","type":"uint256"},{"name":"blockHash","type":"bytes32"},{"name":"returnData","type":"tuple[]","components":[{"name":"success","type":"bool"},{"name":"returnData","type":"bytes"}]}]}
]`

var (
	multicallAt = common.HexToAddress("0xcA11bde05977b3631167028862bE2a173976CA11")
	multicall   = parsed(multicallABI)
	errReverted = errors.New("the call reverted")
	errNotAsked = errors.New("the trust registry was not asked")
)

func parsed(source string) abi.ABI {
	a, err := abi.JSON(strings.NewReader(source))
	if err != nil {
		panic(err)
	}
	return a
}

type question struct {
	Target   common.Address
	CallData []byte
}

type reply struct {
	Success    bool
	ReturnData []byte
}

func (r reply) data() ([]byte, error) {
	if !r.Success {
		return nil, errReverted
	}
	return r.ReturnData, nil
}

type View struct {
	At       time.Time
	Block    uint64
	AgentID  *big.Int
	Owner    common.Address
	Entries  []IntelligentData
	Keys     [][]byte
	Identity common.Address
	Unproven error
	Sealed   [][32]byte
	Harness  [][32]byte
	Unlisted error
}

func (v View) Minted() bool { return v.AgentID != nil }

func (v View) FreshOwner(within time.Duration) (common.Address, bool) {
	return v.Owner, v.Minted() && time.Since(v.At) < within
}

func (v View) versions(kind [32]byte) ([][32]byte, error) {
	switch {
	case v.Unlisted != nil:
		return nil, v.Unlisted
	case kind == [32]byte(KindSealed):
		return v.Sealed, nil
	case kind == [32]byte(KindHarness):
		return v.Harness, nil
	}
	return nil, fmt.Errorf("the view holds no list of the kind %x", kind)
}

func (v View) Listed(_ context.Context, kind, hash [32]byte) (bool, error) {
	all, err := v.versions(kind)
	return slices.Contains(all, hash), err
}

func (v View) Latest(_ context.Context, kind [32]byte) (last [32]byte, err error) {
	all, err := v.versions(kind)
	if len(all) > 0 {
		last = all[len(all)-1]
	}
	return last, err
}

func (v View) Versions(_ context.Context, kind [32]byte) ([][32]byte, error) {
	return v.versions(kind)
}

type Subject struct {
	Seal      [32]byte
	Validator common.Address
}

func Open(ctx context.Context, rpcURL, contractHex string, of Subject) (*Client, View, error) {
	conn, err := rpc.DialOptions(ctx, rpcURL, rpc.WithHTTPClient(&http.Client{Timeout: oneCall}))
	if err != nil {
		return nil, View{}, fmt.Errorf("dial rpc: %w", err)
	}
	c := &Client{eth: ethclient.NewClient(conn), abi: parsed(AgenticIDABI), contract: common.HexToAddress(contractHex)}
	if first, err := c.openAtOnce(ctx, conn, of); err == nil {
		v, err := c.rest(ctx, of, first)
		if err == nil {
			return c, v, nil
		}
	}
	id, err := c.eth.ChainID(ctx)
	if err != nil {
		c.Close()
		return nil, View{}, fmt.Errorf("chain id: %w", err)
	}
	c.chainID = id
	v, err := c.lookOneByOne(ctx, of)
	if err != nil {
		c.Close()
		return nil, View{}, err
	}
	return c, v, nil
}

func (c *Client) openAtOnce(ctx context.Context, conn *rpc.Client, of Subject) (facts, error) {
	asked, err := c.firstQuestions(of)
	if err != nil {
		return facts{}, err
	}
	call, err := multicall.Pack("tryBlockAndAggregate", false, asked)
	if err != nil {
		return facts{}, err
	}
	var id hexutil.Big
	var out hexutil.Bytes
	batch := []rpc.BatchElem{
		{Method: "eth_chainId", Result: &id},
		{Method: "eth_call", Args: []any{map[string]any{"to": multicallAt, "input": hexutil.Bytes(call)}, "latest"}, Result: &out},
	}
	if err := conn.BatchCallContext(ctx, batch); err != nil {
		return facts{}, err
	}
	if err := errors.Join(batch[0].Error, batch[1].Error); err != nil {
		return facts{}, err
	}
	if (*big.Int)(&id).Sign() <= 0 {
		return facts{}, errors.New("the node names no chain id")
	}
	_, replies, err := unpackReplies(out, len(asked))
	if err != nil {
		return facts{}, err
	}
	c.chainID = (*big.Int)(&id)
	return c.factsOf(replies)
}

func (c *Client) Look(ctx context.Context, of Subject) (View, error) {
	asked := time.Now()
	first, err := c.first(ctx, of)
	if err == nil && first.agentID == nil {
		return View{At: asked, Unlisted: errNotAsked}, nil
	}
	if err == nil {
		var v View
		if v, err = c.rest(ctx, of, first); err == nil {
			return v, nil
		}
	}
	if ctx.Err() != nil {
		return View{}, err
	}
	return c.lookOneByOne(ctx, of)
}

type facts struct {
	agentID  *big.Int
	registry common.Address
	unlisted error
	identity common.Address
	unproven error
}

func (c *Client) firstQuestions(of Subject) ([]question, error) {
	id, err := c.abi.Pack("getAgentIdBySealId", of.Seal)
	if err != nil {
		return nil, err
	}
	return []question{
		{Target: c.contract, CallData: id},
		{Target: c.contract, CallData: trustRegistrySelector},
		{Target: of.Validator, CallData: getIdentityRegistrySelector},
	}, nil
}

func (c *Client) factsOf(replies []reply) (f facts, err error) {
	out, err := replies[0].data()
	if err != nil {
		return f, fmt.Errorf("getAgentIdBySealId: %w", err)
	}
	if len(out) != 32 {
		return f, fmt.Errorf("getAgentIdBySealId: the answer has %d bytes", len(out))
	}
	if id := new(big.Int).SetBytes(out); id.Sign() > 0 {
		f.agentID = id
	}
	if out, err = replies[1].data(); err == nil {
		f.registry, err = addressIn(out, "trustRegistry()")
	}
	if err == nil && f.registry == (common.Address{}) {
		err = fmt.Errorf("trustRegistry(): AgenticID names no trust registry")
	}
	f.unlisted = err
	if out, err = replies[2].data(); err == nil {
		f.identity, err = addressIn(out, "getIdentityRegistry()")
	}
	f.unproven = err
	return f, nil
}

func addressIn(out []byte, of string) (common.Address, error) {
	if len(out) != 32 || new(big.Int).SetBytes(out[:12]).Sign() != 0 {
		return common.Address{}, fmt.Errorf("%s: return is not an address (%d bytes)", of, len(out))
	}
	return common.BytesToAddress(out[12:]), nil
}

func (c *Client) first(ctx context.Context, of Subject) (facts, error) {
	asked, err := c.firstQuestions(of)
	if err != nil {
		return facts{}, err
	}
	_, replies, err := c.askAtOnce(ctx, asked)
	if err != nil {
		return facts{}, err
	}
	return c.factsOf(replies)
}

func (c *Client) rest(ctx context.Context, of Subject, f facts) (View, error) {
	v := View{AgentID: f.agentID, Identity: f.identity, Unproven: f.unproven, Unlisted: f.unlisted}
	var asked []question
	if v.Minted() {
		for _, name := range []string{"sealedKeysOf", "intelligentDatasOf", "ownerOf"} {
			data, err := c.abi.Pack(name, f.agentID)
			if err != nil {
				return View{}, err
			}
			asked = append(asked, question{Target: c.contract, CallData: data})
		}
	}
	lists := len(asked)
	if f.unlisted == nil {
		for _, kind := range [][32]byte{[32]byte(KindSealed), [32]byte(KindHarness)} {
			asked = append(asked, question{Target: f.registry, CallData: append(slices.Clone(listedSelector), kind[:]...)})
		}
	}
	v.At = time.Now()
	block, replies, err := c.askAtOnce(ctx, asked)
	if err != nil {
		return View{}, err
	}
	v.Block = block
	if v.Minted() {
		if err := c.takeAgent(&v, replies[:lists]); err != nil {
			return View{}, err
		}
		c.note(v.AgentID, new(big.Int).SetUint64(block), v.Entries)
	}
	if f.unlisted == nil {
		v.Sealed, v.Harness, v.Unlisted = listsIn(replies[lists:])
	}
	return v, nil
}

func listsIn(replies []reply) (sealed, harness [][32]byte, err error) {
	var lists [2][][32]byte
	for i := range lists {
		out, err := replies[i].data()
		if err == nil {
			lists[i], err = decodeBytes32Array(out)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("the lists of the trust registry: %w", err)
		}
	}
	return lists[0], lists[1], nil
}

func (c *Client) takeAgent(v *View, replies []reply) error {
	out, err := replies[0].data()
	if err != nil {
		return fmt.Errorf("sealedKeysOf: %w", err)
	}
	res, err := c.abi.Unpack("sealedKeysOf", out)
	if err != nil || len(res) == 0 {
		return fmt.Errorf("unpack sealedKeysOf: %v", err)
	}
	keys, ok := res[0].([][]byte)
	if !ok {
		return fmt.Errorf("sealedKeysOf return type: %T", res[0])
	}
	if out, err = replies[1].data(); err != nil {
		return fmt.Errorf("intelligentDatasOf: %w", err)
	}
	var entries []IntelligentData
	if err := c.abi.UnpackIntoInterface(&entries, "intelligentDatasOf", out); err != nil {
		return fmt.Errorf("unpack intelligentDatasOf: %w", err)
	}
	if len(entries) != len(keys) {
		return fmt.Errorf("positional pair length mismatch: iDatas=%d sealedKeys=%d", len(entries), len(keys))
	}
	if out, err = replies[2].data(); err != nil {
		return fmt.Errorf("ownerOf(%s): %w", v.AgentID, err)
	}
	if v.Owner, err = addressIn(out, "ownerOf"); err != nil {
		return err
	}
	v.Entries, v.Keys = entries, keys
	return nil
}

func (c *Client) askAtOnce(ctx context.Context, asked []question) (uint64, []reply, error) {
	data, err := multicall.Pack("tryBlockAndAggregate", false, asked)
	if err != nil {
		return 0, nil, err
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &multicallAt, Data: data}, nil)
	if err != nil {
		return 0, nil, err
	}
	return unpackReplies(out, len(asked))
}

func unpackReplies(out []byte, want int) (uint64, []reply, error) {
	var got struct {
		BlockNumber *big.Int
		BlockHash   [32]byte
		ReturnData  []reply
	}
	if err := multicall.UnpackIntoInterface(&got, "tryBlockAndAggregate", out); err != nil {
		return 0, nil, fmt.Errorf("the answers in one: %w", err)
	}
	if len(got.ReturnData) != want || got.BlockNumber == nil || !got.BlockNumber.IsUint64() {
		return 0, nil, fmt.Errorf("the answers in one: %d of %d", len(got.ReturnData), want)
	}
	return got.BlockNumber.Uint64(), got.ReturnData, nil
}

var toldOneByOne atomic.Bool

func (c *Client) lookOneByOne(ctx context.Context, of Subject) (v View, err error) {
	if toldOneByOne.CompareAndSwap(false, true) {
		logger.Logf("the chain node does not answer everything at once; asking one by one")
	}
	asked := time.Now()
	id, err := c.GetAgentIdBySealId(ctx, of.Seal)
	if err != nil {
		return View{}, fmt.Errorf("getAgentIdBySealId: %w", err)
	}
	if of.Validator != (common.Address{}) {
		v.Identity, v.Unproven = c.IdentityRegistryOf(ctx, of.Validator)
	}
	if v.Sealed, v.Unlisted = c.Versions(ctx, [32]byte(KindSealed)); v.Unlisted == nil {
		v.Harness, v.Unlisted = c.Versions(ctx, [32]byte(KindHarness))
	}
	if id.Sign() > 0 {
		v.AgentID = id
		read := func(block *big.Int) (err error) {
			if v.Keys, err = c.SealedKeysListAt(ctx, id, block); err != nil {
				return err
			}
			if v.Entries, err = c.IntelligentDatasOfAt(ctx, id, block); err != nil {
				return fmt.Errorf("intelligentDatasOf for its sealedKeys: %w", err)
			}
			if len(v.Entries) != len(v.Keys) {
				return fmt.Errorf("positional pair length mismatch: iDatas=%d sealedKeys=%d", len(v.Entries), len(v.Keys))
			}
			if v.Owner, err = c.ownerAt(ctx, id, block); err != nil {
				return fmt.Errorf("ownerOf(%s): %w", id, err)
			}
			v.Block = block.Uint64()
			c.note(id, block, v.Entries)
			return nil
		}
		head, err := c.eth.BlockNumber(ctx)
		if err != nil {
			return View{}, fmt.Errorf("block number: %w", err)
		}
		if err := read(new(big.Int).SetUint64(head)); err != nil {
			return View{}, err
		}
	}
	v.At = asked
	return v, nil
}
