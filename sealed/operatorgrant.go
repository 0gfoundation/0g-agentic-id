package main

import (
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/logger"
	"seal-verify/internal/opgrant"
)

func bootOperatorGrant(w *opgrant.Wire, chainID *big.Int, contract common.Address, sealID, bootOwner string, agentSeal common.Address) *opgrant.Grant {
	if w == nil {
		return nil
	}
	if chainID == nil || !chainID.IsUint64() {
		logger.Logf("warn: operator grant v%d not taken: no chain to check it against; the owner alone controls this boot", w.Version)
		return nil
	}
	g, err := opgrant.Parse(*w, opgrant.Scope{ChainID: chainID.Uint64(), Contract: contract, SealID: sealID})
	if err != nil {
		logger.Logf("warn: operator grant v%d refused (%v); the owner alone controls this boot", w.Version, err)
		return nil
	}
	if agentSeal != (common.Address{}) && g.Operator == agentSeal {
		logger.Logf("warn: operator grant v%d refused (it names this agent's own agentSeal address); the owner alone controls this boot", w.Version)
		return nil
	}
	if bootOwner != "" && !strings.EqualFold(g.Owner.Hex(), bootOwner) {
		logger.Logf("warn: operator grant v%d was signed by %s, not the owner %s; the operator acts for nothing while that is so", w.Version, g.Owner.Hex(), bootOwner)
	}
	logger.Logf("OK   %s", g)
	return g
}
