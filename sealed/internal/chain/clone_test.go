package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

const stubGate = "0x00000000000000000000000000000000000000C1"

func TestMergeAllowed(t *testing.T) {
	// cast sig "mergeAllowed(uint256)"
	if got := hex.EncodeToString(mergeAllowedSelector); got != "3378f96a" {
		t.Fatalf("selector %s", got)
	}
	verdict := func(source int64, allowed bool) string {
		b := "0"
		if allowed {
			b = "1"
		}
		return "0x" + common.Bytes2Hex(common.LeftPadBytes(big.NewInt(source).Bytes(), 32)) + strings.Repeat("0", 63) + b
	}
	cases := []struct {
		name       string
		stub       rpcStub
		wantSource int64
		wantOK     bool
		wantErr    string
	}{
		{name: "allowed", stub: rpcStub{code: "0x6080", call: verdict(5, true)}, wantSource: 5, wantOK: true},
		{name: "refused", stub: rpcStub{code: "0x6080", call: verdict(5, false)}, wantSource: 5},
		{name: "no source", stub: rpcStub{code: "0x6080", call: verdict(0, false)}},
		{name: "no code", stub: rpcStub{code: "0x", call: verdict(5, true)}, wantErr: "no contract code"},
		{name: "reverts", stub: rpcStub{code: "0x6080"}, wantErr: "mergeAllowed(6)"},
		{name: "short", stub: rpcStub{code: "0x6080", call: "0x01"}, wantErr: "not (uint256, bool)"},
		{name: "not a bool", stub: rpcStub{code: "0x6080", call: "0x" + strings.Repeat("0", 64) + strings.Repeat("0", 63) + "2"}, wantErr: "not (uint256, bool)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := tc.stub
			c, err := Dial(context.Background(), stub.serve(t), stubIdentity)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			source, ok, err := c.MergeAllowed(context.Background(), common.HexToAddress(stubGate), big.NewInt(6))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if source.Int64() != tc.wantSource || ok != tc.wantOK {
				t.Fatalf("got (%s, %v), want (%d, %v)", source, ok, tc.wantSource, tc.wantOK)
			}
			var call struct {
				To    string `json:"to"`
				Input string `json:"input"`
				Data  string `json:"data"`
			}
			_ = json.Unmarshal(stub.gotCall, &call)
			in := call.Input + call.Data
			if !strings.EqualFold(call.To, stubGate) || !strings.HasPrefix(in, "0x"+hex.EncodeToString(mergeAllowedSelector)) || !strings.HasSuffix(in, "06") {
				t.Fatalf("eth_call to %s with %s", call.To, in)
			}
		})
	}
}

// A revert, an empty return (no contract yet) and the zero address mean "no
// token at that block"; a node that cannot run the call is an error.
func TestTokenExistsAt(t *testing.T) {
	cases := []struct {
		name    string
		stub    rpcStub
		want    bool
		wantErr bool
	}{
		{name: "owner", stub: rpcStub{call: word("0x00000000000000000000000000000000000000D4")}, want: true},
		{name: "reverts", stub: rpcStub{}},
		{name: "no contract yet", stub: rpcStub{call: "0x"}},
		{name: "zero owner", stub: rpcStub{call: word("0x0000000000000000000000000000000000000000")}},
		{name: "pruned state", stub: rpcStub{callErr: "missing trie node"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := tc.stub
			c, err := Dial(context.Background(), stub.serve(t), stubIdentity)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			got, err := c.TokenExistsAt(context.Background(), big.NewInt(6), 1234)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("got %v, %v; want %v (error %v)", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
