// Package chain wraps AgenticID contract reads used by the bootstrap pipeline:
// resolve agentId from sealId, list intelligent data, scan ITransferred for
// the latest sealedKey set, and fetch ownerOf.
//
// All functions take an ABI-bound *Client, dialled once at startup.
package chain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"

	"seal-verify/internal/logger"
)

// AgenticIDABI is the minimal subset bootstrap + uploader need.
//
// SealedKeys live in contract state since the storage upgrade; sealedKeysOf
// returns them directly so we don't have to scan ITransferred / Updated
// events at boot anymore. The event is still in the ABI for completeness /
// future indexer use, but is not parsed by sealed today.
const AgenticIDABI = `[
  {"type":"function","name":"getAgentIdBySealId","stateMutability":"view","inputs":[{"name":"sealId","type":"bytes32"}],"outputs":[{"name":"","type":"uint256"}]},
  {"type":"function","name":"ownerOf","stateMutability":"view","inputs":[{"name":"tokenId","type":"uint256"}],"outputs":[{"name":"","type":"address"}]},
  {"type":"function","name":"intelligentDatasOf","stateMutability":"view","inputs":[{"name":"tokenId","type":"uint256"}],"outputs":[{"name":"","type":"tuple[]","components":[{"name":"dataDescription","type":"string"},{"name":"dataHash","type":"bytes32"}]}]},
  {"type":"function","name":"sealedKeysOf","stateMutability":"view","inputs":[{"name":"tokenId","type":"uint256"}],"outputs":[{"name":"","type":"bytes[]"}]},
  {"type":"function","name":"update","stateMutability":"nonpayable","inputs":[{"name":"tokenId","type":"uint256"},{"name":"newDatas","type":"tuple[]","components":[{"name":"dataDescription","type":"string"},{"name":"dataHash","type":"bytes32"}]},{"name":"sealedKeys","type":"bytes[]"}],"outputs":[]},
  {"type":"event","name":"ITransferred","anonymous":false,"inputs":[{"name":"from","type":"address","indexed":true},{"name":"to","type":"address","indexed":true},{"name":"tokenId","type":"uint256","indexed":true},{"name":"entries","type":"tuple[]","indexed":false,"components":[{"name":"dataHash","type":"bytes32"},{"name":"sealedKey","type":"bytes"}]}]}
]`

// transferScanChunk is the backward-scan window for ITransferred. 0G testnet
// RPC rejects spans larger than 1000 with "query set is too large".
const transferScanChunk = 1000

// mintPollEvery is the polling interval for waitForMint.
const mintPollEvery = 5 * time.Second

// IntelligentData mirrors the on-chain struct returned by intelligentDatasOf.
type IntelligentData struct {
	DataDescription string
	DataHash        [32]byte
}

// SealedKeyEntry is one element of the ITransferred event's entries[] tuple.
type SealedKeyEntry struct {
	DataHash  [32]byte
	SealedKey []byte
}

// Client wraps an ethclient + parsed ABI + contract address. Construct once
// per process via Dial.
type Client struct {
	eth      *ethclient.Client
	abi      abi.ABI
	contract common.Address
	chainID  *big.Int
	floor    atomic.Uint64
	patient  atomic.Bool

	mu   sync.Mutex
	seen map[string][32]byte
}

var (
	ErrBehind  = errors.New("the chain node is behind")
	ErrMayLand = errors.New("the transaction may still be mined")
)

type mayLand struct{ error }

func (mayLand) Is(target error) bool { return target == ErrMayLand }
func (m mayLand) Unwrap() error      { return m.error }

const (
	readTries  = 4
	patientFor = 60
)

var (
	ReadPause = time.Second
	oneCall   = time.Minute
)

func (c *Client) BePatient(on bool) { c.patient.Store(on) }

func (c *Client) NotBefore(block uint64) {
	for {
		now := c.floor.Load()
		if block <= now || c.floor.CompareAndSwap(now, block) {
			return
		}
	}
}

func (c *Client) Floor() uint64 { return c.floor.Load() }

func (c *Client) WaitForFloor(ctx context.Context) error {
	for told := false; ; {
		head, err := c.eth.BlockNumber(ctx)
		if err == nil && head >= c.floor.Load() {
			return nil
		}
		if !told {
			told = true
			logger.Logf("waiting for the chain node: it is at block %d (%v), and the agent's last save is in block %d", head, err, c.floor.Load())
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: at block %d, and the agent's last save is in block %d", ErrBehind, head, c.floor.Load())
		case <-time.After(ReadPause):
		}
	}
}

func (c *Client) note(agentID, block *big.Int, entries []IntelligentData) {
	all := make([]byte, 0, 32*len(entries))
	for _, e := range entries {
		all = append(all, e.DataHash[:]...)
	}
	version, id := sha256.Sum256(all), agentID.String()
	c.mu.Lock()
	defer c.mu.Unlock()
	if known, ok := c.seen[id]; ok && known == version {
		return
	}
	if c.seen == nil {
		c.seen = map[string][32]byte{}
	}
	c.seen[id] = version
	c.NotBefore(block.Uint64())
}

func (c *Client) atHead(ctx context.Context, read func(block *big.Int) error) error {
	var err error
	tries := readTries
	if c.patient.Load() {
		tries = patientFor
	}
	for i := range tries {
		if i > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w: %w", ctx.Err(), err)
			case <-time.After(ReadPause):
			}
		}
		var head uint64
		if head, err = c.eth.BlockNumber(ctx); err != nil {
			err = fmt.Errorf("block number: %w", err)
			continue
		}
		if floor := c.floor.Load(); head < floor {
			err = fmt.Errorf("%w: at block %d, and what is asked for is in block %d", ErrBehind, head, floor)
			continue
		}
		if err = read(new(big.Int).SetUint64(head)); err == nil {
			return nil
		}
	}
	return err
}

func DialPatiently(ctx context.Context, rpcURL, contractHex string) (c *Client, err error) {
	for range patientFor {
		if c, err = Dial(ctx, rpcURL, contractHex); err == nil {
			return c, nil
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(ReadPause):
		}
	}
	return nil, err
}

// Dial connects to rpcURL and binds the AgenticID ABI at contractHex.
// Caller is responsible for c.Close() when done.
func Dial(ctx context.Context, rpcURL, contractHex string) (*Client, error) {
	conn, err := rpc.DialOptions(ctx, rpcURL, rpc.WithHTTPClient(&http.Client{Timeout: oneCall}))
	if err != nil {
		return nil, fmt.Errorf("dial rpc: %w", err)
	}
	eth := ethclient.NewClient(conn)
	// Fetch the chain id once at dial. It's part of the serve-proof digest
	// (domain separation), so the runtime must know it without a per-request
	// round-trip.
	chainID, err := eth.ChainID(ctx)
	if err != nil {
		eth.Close()
		return nil, fmt.Errorf("chain id: %w", err)
	}
	parsedABI, err := abi.JSON(strings.NewReader(AgenticIDABI))
	if err != nil {
		eth.Close()
		return nil, fmt.Errorf("parse ABI: %w", err)
	}
	return &Client{
		eth:      eth,
		abi:      parsedABI,
		contract: common.HexToAddress(contractHex),
		chainID:  chainID,
	}, nil
}

// ChainID returns the chain id fetched at dial (nil only if never dialed).
func (c *Client) ChainID() *big.Int { return c.chainID }

// ContractAddr returns the bound AgenticID (identity registry) address.
func (c *Client) ContractAddr() common.Address { return c.contract }

// Close releases the underlying RPC connection.
func (c *Client) Close() {
	if c.eth != nil {
		c.eth.Close()
	}
}

// WaitForMint polls getAgentIdBySealId(sealId) until non-zero or ctx is done.
// Returns the minted agentId.
func (c *Client) WaitForMint(ctx context.Context, sealID32 [32]byte) (*big.Int, error) {
	if id, err := c.GetAgentIdBySealId(ctx, sealID32); err == nil && id.Sign() > 0 {
		return id, nil
	}
	logger.Logf("waiting for mint (poll every %s)...", mintPollEvery)
	ticker := time.NewTicker(mintPollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
		if id, err := c.GetAgentIdBySealId(ctx, sealID32); err == nil && id.Sign() > 0 {
			return id, nil
		}
	}
}

// GetAgentIdBySealId returns the agentId bound to sealId, or zero if none.
func (c *Client) GetAgentIdBySealId(ctx context.Context, sealID32 [32]byte) (*big.Int, error) {
	data, err := c.abi.Pack("getAgentIdBySealId", sealID32)
	if err != nil {
		return nil, err
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &c.contract, Data: data}, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.abi.Unpack("getAgentIdBySealId", out)
	if err != nil || len(res) == 0 {
		return nil, fmt.Errorf("unpack")
	}
	return res[0].(*big.Int), nil
}

// IntelligentDatasOf reads the agent's iData array, never from a block before
// the one NotBefore names.
func (c *Client) IntelligentDatasOf(ctx context.Context, agentID *big.Int) (entries []IntelligentData, err error) {
	err = c.atHead(ctx, func(block *big.Int) (err error) {
		if entries, err = c.IntelligentDatasOfAt(ctx, agentID, block); err == nil {
			c.note(agentID, block, entries)
		}
		return err
	})
	return entries, err
}

// IntelligentDatasOfAt reads the agent's iData array as it was at block (nil:
// the latest block). A block in the past needs a node that keeps that
// block's state.
func (c *Client) IntelligentDatasOfAt(ctx context.Context, agentID, block *big.Int) ([]IntelligentData, error) {
	data, err := c.abi.Pack("intelligentDatasOf", agentID)
	if err != nil {
		return nil, err
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &c.contract, Data: data}, block)
	if err != nil {
		return nil, err
	}
	var arr []IntelligentData
	if err := c.abi.UnpackIntoInterface(&arr, "intelligentDatasOf", out); err != nil {
		return nil, err
	}
	return arr, nil
}

// OwnerOf returns the ERC-721 NFT owner of agentID.
func (c *Client) OwnerOf(ctx context.Context, agentID *big.Int) (common.Address, error) {
	return c.ownerAt(ctx, agentID, nil)
}

func (c *Client) OwnerAtHead(ctx context.Context, agentID *big.Int) (owner common.Address, err error) {
	err = c.atHead(ctx, func(block *big.Int) (err error) {
		owner, err = c.ownerAt(ctx, agentID, block)
		return err
	})
	return owner, err
}

func (c *Client) ownerAt(ctx context.Context, agentID, block *big.Int) (common.Address, error) {
	data, err := c.abi.Pack("ownerOf", agentID)
	if err != nil {
		return common.Address{}, err
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &c.contract, Data: data}, block)
	if err != nil {
		return common.Address{}, err
	}
	res, err := c.abi.Unpack("ownerOf", out)
	if err != nil || len(res) == 0 {
		return common.Address{}, fmt.Errorf("unpack ownerOf")
	}
	addr, ok := res[0].(common.Address)
	if !ok {
		return common.Address{}, fmt.Errorf("ownerOf return type")
	}
	return addr, nil
}

// SealedKeysOf reads sealedKeys[] directly from contract state — one view
// call, no event scanning. Result is positional (sealedKeysOf[i] pairs
// with intelligentDatasOf[i].dataHash). Returns a map keyed by dataHash
// for legacy callers that prefer the lookup shape; ordering can be
// recovered from intelligentDatasOf if needed.
func (c *Client) SealedKeysOf(ctx context.Context, tokenID *big.Int) (map[[32]byte][]byte, error) {
	iDatas, keys, err := c.StateOf(ctx, tokenID)
	if err != nil {
		return nil, err
	}
	m := make(map[[32]byte][]byte, len(keys))
	for i, d := range iDatas {
		m[d.DataHash] = keys[i]
	}
	return m, nil
}

// StateOf reads the agent's iData array and its sealed keys as of one block:
// element i of both belong together.
func (c *Client) StateOf(ctx context.Context, tokenID *big.Int) (iDatas []IntelligentData, keys [][]byte, err error) {
	err = c.atHead(ctx, func(block *big.Int) (err error) {
		if keys, err = c.SealedKeysListAt(ctx, tokenID, block); err != nil {
			return err
		}
		if iDatas, err = c.IntelligentDatasOfAt(ctx, tokenID, block); err != nil {
			return fmt.Errorf("intelligentDatasOf for its sealedKeys: %w", err)
		}
		if len(iDatas) != len(keys) {
			return fmt.Errorf("positional pair length mismatch: iDatas=%d sealedKeys=%d", len(iDatas), len(keys))
		}
		c.note(tokenID, block, iDatas)
		return nil
	})
	return iDatas, keys, err
}

// SealedKeysListAt reads sealedKeysOf(tokenID) as it was at block (nil: the
// latest block), positionally: element i pairs with intelligentDatasOf[i]
// read at the same block.
func (c *Client) SealedKeysListAt(ctx context.Context, tokenID, block *big.Int) ([][]byte, error) {
	data, err := c.abi.Pack("sealedKeysOf", tokenID)
	if err != nil {
		return nil, fmt.Errorf("pack sealedKeysOf: %w", err)
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &c.contract, Data: data}, block)
	if err != nil {
		return nil, fmt.Errorf("call sealedKeysOf: %w", err)
	}
	res, err := c.abi.Unpack("sealedKeysOf", out)
	if err != nil || len(res) == 0 {
		return nil, fmt.Errorf("unpack sealedKeysOf: %v", err)
	}
	keys, ok := res[0].([][]byte)
	if !ok {
		return nil, fmt.Errorf("sealedKeysOf return type: %T", res[0])
	}
	return keys, nil
}

// Update calls AgenticID.update(tokenId, newDatas, sealedKeys) using
// signerPriv (the agent_seal_priv — only address allowed by the contract's
// authz check) to sign. Returns the tx hash once the transaction has been
// mined and the receipt indicates success.
//
// Arrays are positional: newDatas[i].DataHash pairs with sealedKeys[i].
// Caller is expected to have constructed both arrays with matching length
// and consistent label ordering.
func (c *Client) Update(
	ctx context.Context,
	tokenID *big.Int,
	newDatas []IntelligentData,
	sealedKeys [][]byte,
	signerPriv []byte,
) (common.Hash, error) {
	if len(newDatas) != len(sealedKeys) {
		return common.Hash{}, fmt.Errorf("chain.Update: arity mismatch (newDatas=%d sealedKeys=%d)",
			len(newDatas), len(sealedKeys))
	}

	priv, err := crypto.ToECDSA(signerPriv)
	if err != nil {
		return common.Hash{}, fmt.Errorf("parse signer priv: %w", err)
	}
	from := crypto.PubkeyToAddress(priv.PublicKey)

	data, err := c.abi.Pack("update", tokenID, newDatas, sealedKeys)
	if err != nil {
		return common.Hash{}, fmt.Errorf("pack update: %w", err)
	}

	chainID, err := c.eth.ChainID(ctx)
	if err != nil {
		return common.Hash{}, fmt.Errorf("ChainID: %w", err)
	}
	nonce, err := c.eth.PendingNonceAt(ctx, from)
	if err != nil {
		return common.Hash{}, fmt.Errorf("nonce: %w", err)
	}
	gasPrice, err := c.eth.SuggestGasPrice(ctx)
	if err != nil {
		return common.Hash{}, fmt.Errorf("suggest gas price: %w", err)
	}
	gas, err := c.eth.EstimateGas(ctx, ethereum.CallMsg{
		From: from,
		To:   &c.contract,
		Data: data,
	})
	if err != nil {
		return common.Hash{}, fmt.Errorf("estimate gas: %w", err)
	}
	// 25% headroom — chain update touches variable-length storage; estimate
	// can underestimate when the slot was previously zeroed.
	gas = gas * 5 / 4

	tx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		GasPrice: gasPrice,
		Gas:      gas,
		To:       &c.contract,
		Value:    big.NewInt(0),
		Data:     data,
	})
	signed, err := types.SignTx(tx, types.NewEIP155Signer(chainID), priv)
	if err != nil {
		return common.Hash{}, fmt.Errorf("sign tx: %w", err)
	}
	if err := c.eth.SendTransaction(ctx, signed); err != nil {
		var answered rpc.Error
		if err = fmt.Errorf("send tx: %w", err); errors.As(err, &answered) && !strings.Contains(err.Error(), "already known") {
			return common.Hash{}, err
		}
		return signed.Hash(), mayLand{err}
	}

	receipt, err := bind.WaitMined(ctx, c.eth, signed)
	if err != nil {
		return signed.Hash(), mayLand{fmt.Errorf("wait mined: %w", err)}
	}
	if receipt.Status != types.ReceiptStatusSuccessful {
		return signed.Hash(), fmt.Errorf("update tx reverted: status=%d hash=%s",
			receipt.Status, signed.Hash().Hex())
	}
	logger.Logf("chain.Update OK: tokenId=%s tx=%s gas_used=%d", tokenID.String(), signed.Hash().Hex(), receipt.GasUsed)
	if receipt.BlockNumber != nil {
		c.NotBefore(receipt.BlockNumber.Uint64())
	}
	return signed.Hash(), nil
}

// The trust registry's code-list kinds sealed reads (TrustRegistry.SEALED and
// TrustRegistry.HARNESS; sealed/LAYERS.md §10).
var (
	KindSealed  = crypto.Keccak256Hash([]byte("sealed"))
	KindHarness = crypto.Keccak256Hash([]byte("harness"))
)

var (
	trustRegistrySelector = crypto.Keccak256([]byte("trustRegistry()"))[:4]
	isListedSelector      = crypto.Keccak256([]byte("isListed(bytes32,bytes32)"))[:4]
	latestSelector        = crypto.Keccak256([]byte("latest(bytes32)"))[:4]
	listedSelector        = crypto.Keccak256([]byte("listed(bytes32)"))[:4]
)

// maxListedVersions bounds the versions one listed(kind) answer may name.
const maxListedVersions = 4096

// BalanceAndGasPrice returns addr's balance and the gas price the chain
// suggests now (what Update would pay), for telling a commit the seal wallet
// cannot pay from another failure.
func (c *Client) BalanceAndGasPrice(ctx context.Context, addr common.Address) (*big.Int, *big.Int, error) {
	balance, err := c.eth.BalanceAt(ctx, addr, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("balance of %s: %w", addr.Hex(), err)
	}
	price, err := c.eth.SuggestGasPrice(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("suggest gas price: %w", err)
	}
	return balance, price, nil
}

// HasPendingTx reports whether addr has a transaction the node holds but
// has not mined: its pending nonce is past its mined one.
func (c *Client) HasPendingTx(ctx context.Context, addr common.Address) (bool, error) {
	pending, err := c.eth.PendingNonceAt(ctx, addr)
	if err != nil {
		return false, fmt.Errorf("pending nonce of %s: %w", addr.Hex(), err)
	}
	mined, err := c.eth.NonceAt(ctx, addr, nil)
	if err != nil {
		return false, fmt.Errorf("nonce of %s: %w", addr.Hex(), err)
	}
	return pending > mined, nil
}

// TrustRegistry reads AgenticID.trustRegistry(): the contract that holds the
// deployer's trust decisions, the code lists among them. An AgenticID before
// 1.4.0 has no such function; that, and the zero address, are errors.
func (c *Client) TrustRegistry(ctx context.Context) (common.Address, error) {
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &c.contract, Data: trustRegistrySelector}, nil)
	if err != nil {
		return common.Address{}, fmt.Errorf("trustRegistry(): %w", err)
	}
	if len(out) != 32 || new(big.Int).SetBytes(out[:12]).Sign() != 0 {
		return common.Address{}, fmt.Errorf("trustRegistry(): return is not an address (%d bytes)", len(out))
	}
	registry := common.BytesToAddress(out[12:])
	if registry == (common.Address{}) {
		return common.Address{}, fmt.Errorf("trustRegistry(): AgenticID names no trust registry")
	}
	return registry, nil
}

// Listed reads the trust registry's isListed(kind, hash): whether the
// deployer lists this code hash under kind.
func (c *Client) Listed(ctx context.Context, kind, hash [32]byte) (bool, error) {
	out, err := c.callTrustRegistry(ctx, "isListed", isListedSelector, kind[:], hash[:])
	if err != nil {
		return false, err
	}
	if len(out) != 32 || new(big.Int).SetBytes(out[:31]).Sign() != 0 || out[31] > 1 {
		return false, fmt.Errorf("isListed: return is not a bool (%d bytes)", len(out))
	}
	return out[31] == 1, nil
}

// Latest reads the trust registry's latest(kind): the last hash listed under
// kind that is still listed, zero when none is.
func (c *Client) Latest(ctx context.Context, kind [32]byte) ([32]byte, error) {
	var h [32]byte
	out, err := c.callTrustRegistry(ctx, "latest", latestSelector, kind[:])
	if err != nil {
		return h, err
	}
	if len(out) != 32 {
		return h, fmt.Errorf("latest: return is not a bytes32 (%d bytes)", len(out))
	}
	copy(h[:], out)
	return h, nil
}

// Versions reads the trust registry's listed(kind): every hash listed under
// kind, oldest first.
func (c *Client) Versions(ctx context.Context, kind [32]byte) ([][32]byte, error) {
	out, err := c.callTrustRegistry(ctx, "listed", listedSelector, kind[:])
	if err != nil {
		return nil, err
	}
	return decodeBytes32Array(out)
}

// decodeBytes32Array decodes the ABI encoding of one bytes32[] return: the
// offset of the array (32), its length, then the elements.
func decodeBytes32Array(out []byte) ([][32]byte, error) {
	if len(out) < 64 || len(out)%32 != 0 {
		return nil, fmt.Errorf("listed: return of %d bytes is not a bytes32[]", len(out))
	}
	if offset := new(big.Int).SetBytes(out[:32]); offset.Cmp(big.NewInt(32)) != 0 {
		return nil, fmt.Errorf("listed: return is not a bytes32[] (offset %s)", offset)
	}
	n := new(big.Int).SetBytes(out[32:64])
	if !n.IsInt64() || n.Int64() > maxListedVersions || int64(len(out)) != 64+32*n.Int64() {
		return nil, fmt.Errorf("listed: return of %d bytes does not hold %s bytes32", len(out), n)
	}
	hashes := make([][32]byte, 0, n.Int64())
	for i := 64; i < len(out); i += 32 {
		var h [32]byte
		copy(h[:], out[i:i+32])
		hashes = append(hashes, h)
	}
	return hashes, nil
}

// callTrustRegistry calls a view of the trust registry AgenticID names now.
// The address is read on every call: a new AgenticID implementation may name
// another one.
func (c *Client) callTrustRegistry(ctx context.Context, method string, selector []byte, words ...[]byte) ([]byte, error) {
	registry, err := c.TrustRegistry(ctx)
	if err != nil {
		return nil, err
	}
	data := append([]byte{}, selector...)
	for _, w := range words {
		data = append(data, w...)
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &registry, Data: data}, nil)
	if err != nil {
		return nil, fmt.Errorf("%s on %s: %w", method, registry.Hex(), err)
	}
	return out, nil
}

// getIdentityRegistrySelector is VerifiedFeedbackRegistry.getIdentityRegistry()
// — the AgenticID (identity registry) the registry verifies serve-proofs
// against.
var getIdentityRegistrySelector = crypto.Keccak256([]byte("getIdentityRegistry()"))[:4]

// IdentityRegistryOf reads getIdentityRegistry() from the
// VerifiedFeedbackRegistry at validator. An address with no code, a reverted
// call or a return that is not one ABI-encoded address is an error — the
// caller then treats the validator as unanchored.
func (c *Client) IdentityRegistryOf(ctx context.Context, validator common.Address) (common.Address, error) {
	code, err := c.eth.CodeAt(ctx, validator, nil)
	if err != nil {
		return common.Address{}, fmt.Errorf("getCode(%s): %w", validator.Hex(), err)
	}
	if len(code) == 0 {
		return common.Address{}, fmt.Errorf("no contract code at %s", validator.Hex())
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &validator, Data: getIdentityRegistrySelector}, nil)
	if err != nil {
		return common.Address{}, fmt.Errorf("getIdentityRegistry() on %s: %w", validator.Hex(), err)
	}
	if len(out) != 32 || new(big.Int).SetBytes(out[:12]).Sign() != 0 {
		return common.Address{}, fmt.Errorf("getIdentityRegistry() on %s: return is not an address (%d bytes)", validator.Hex(), len(out))
	}
	return common.BytesToAddress(out[12:]), nil
}

// HexSealID parses a hex-encoded (with or without 0x prefix) seal_id to a
// fixed-size [32]byte. Convenience helper used at startup.
func HexSealID(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return out, fmt.Errorf("decode seal_id: %w", err)
	}
	if len(b) != 32 {
		return out, fmt.Errorf("seal_id must be 32 bytes, got %d", len(b))
	}
	copy(out[:], b)
	return out, nil
}
