package chaintest

import (
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
)

var Multicall = common.HexToAddress("0xcA11bde05977b3631167028862bE2a173976CA11")

var method = func() abi.Method {
	a, err := abi.JSON(strings.NewReader(`[{"type":"function","name":"tryBlockAndAggregate","stateMutability":"payable","inputs":[{"name":"requireSuccess","type":"bool"},{"name":"calls","type":"tuple[]","components":[{"name":"target","type":"address"},{"name":"callData","type":"bytes"}]}],"outputs":[{"name":"blockNumber","type":"uint256"},{"name":"blockHash","type":"bytes32"},{"name":"returnData","type":"tuple[]","components":[{"name":"success","type":"bool"},{"name":"returnData","type":"bytes"}]}]}]`))
	if err != nil {
		panic(err)
	}
	return a.Methods["tryBlockAndAggregate"]
}()

func Answer(data []byte, block uint64, one func(to common.Address, data []byte) (out []byte, ok bool)) ([]byte, bool) {
	if len(data) < 4 || string(data[:4]) != string(method.ID) {
		return nil, false
	}
	in, err := method.Inputs.Unpack(data[4:])
	if err != nil {
		return nil, false
	}
	type call struct {
		Target   common.Address
		CallData []byte
	}
	type result struct {
		Success    bool
		ReturnData []byte
	}
	calls := *abi.ConvertType(in[1], new([]call)).(*[]call)
	results := make([]result, len(calls))
	for i, c := range calls {
		results[i].ReturnData, results[i].Success = one(c.Target, c.CallData)
	}
	out, err := method.Outputs.Pack(new(big.Int).SetUint64(block), [32]byte{}, results)
	return out, err == nil
}
