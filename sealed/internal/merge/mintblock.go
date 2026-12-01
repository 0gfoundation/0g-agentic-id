package merge

import (
	"context"
	"fmt"
)

// FindMintBlock returns the earliest block in [0, head] at which exists
// reports the token, by binary search: exists must be false before the mint
// block and true from it on (an ERC-721 ownerOf that reverts until the mint;
// TokenExistsAt). The token must exist at head. Any error from exists ends
// the search with that error.
func FindMintBlock(ctx context.Context, head uint64, exists func(context.Context, uint64) (bool, error)) (uint64, error) {
	ok, err := exists(ctx, head)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("the token does not exist at block %d", head)
	}
	lo, hi := uint64(0), head
	for lo < hi {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		mid := lo + (hi-lo)/2
		ok, err := exists(ctx, mid)
		if err != nil {
			return 0, err
		}
		if ok {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return hi, nil
}
