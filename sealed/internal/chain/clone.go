package chain

// Reads an upstream merge needs (docs/clone-merge.md): CloneGate's merge
// verdict, and the block a token was minted at.

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// mergeAllowedSelector is CloneGate.mergeAllowed(uint256).
var mergeAllowedSelector = crypto.Keccak256([]byte("mergeAllowed(uint256)"))[:4]

// MergeAllowed reads CloneGate.mergeAllowed(cloneAgentID) at gate: the
// clone's recorded source (zero when none) and whether the clone may merge
// that source's later versions now. An address with no code, a reverted call
// or a return that is not (uint256, bool) is an error.
func (c *Client) MergeAllowed(ctx context.Context, gate common.Address, cloneAgentID *big.Int) (*big.Int, bool, error) {
	code, err := c.eth.CodeAt(ctx, gate, nil)
	if err != nil {
		return nil, false, fmt.Errorf("getCode(%s): %w", gate.Hex(), err)
	}
	if len(code) == 0 {
		return nil, false, fmt.Errorf("no contract code at the CloneGate address %s", gate.Hex())
	}
	data := append(append([]byte{}, mergeAllowedSelector...), common.LeftPadBytes(cloneAgentID.Bytes(), 32)...)
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &gate, Data: data}, nil)
	if err != nil {
		return nil, false, fmt.Errorf("mergeAllowed(%s) on %s: %w", cloneAgentID, gate.Hex(), err)
	}
	return decodeMergeAllowed(out)
}

// decodeMergeAllowed decodes mergeAllowed's (uint256 sourceAgentId, bool
// allowed) return.
func decodeMergeAllowed(out []byte) (*big.Int, bool, error) {
	if len(out) != 64 || new(big.Int).SetBytes(out[32:63]).Sign() != 0 || out[63] > 1 {
		return nil, false, fmt.Errorf("mergeAllowed: return is not (uint256, bool) (%d bytes)", len(out))
	}
	return new(big.Int).SetBytes(out[:32]), out[63] == 1, nil
}

// BlockNumber returns the latest block number.
func (c *Client) BlockNumber(ctx context.Context) (uint64, error) {
	return c.eth.BlockNumber(ctx)
}

// TokenExistsAt reports whether AgenticID's ownerOf(tokenID) named an owner
// at block: false when the call reverted (no such token yet), returned
// nothing (no contract at that block yet) or named the zero address. Any
// other failure — a node that does not keep that block's state, say — is an
// error, never a false.
func (c *Client) TokenExistsAt(ctx context.Context, tokenID *big.Int, block uint64) (bool, error) {
	data, err := c.abi.Pack("ownerOf", tokenID)
	if err != nil {
		return false, err
	}
	out, err := c.eth.CallContract(ctx, ethereum.CallMsg{To: &c.contract, Data: data}, new(big.Int).SetUint64(block))
	if err != nil {
		if isRevert(err) {
			return false, nil
		}
		return false, fmt.Errorf("ownerOf(%s) at block %d: %w", tokenID, block, err)
	}
	if len(out) == 0 {
		return false, nil
	}
	if len(out) != 32 || new(big.Int).SetBytes(out[:12]).Sign() != 0 {
		return false, fmt.Errorf("ownerOf(%s) at block %d: return is not an address (%d bytes)", tokenID, block, len(out))
	}
	return common.BytesToAddress(out[12:]) != (common.Address{}), nil
}

// isRevert reports whether an eth_call error is the call reverting, as
// opposed to the node failing to run it.
func isRevert(err error) bool {
	var de interface{ ErrorCode() int }
	if errors.As(err, &de) && de.ErrorCode() == 3 {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "execution reverted")
}
