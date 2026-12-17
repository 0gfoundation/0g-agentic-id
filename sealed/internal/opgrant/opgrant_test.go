package opgrant

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const tablePath = "../../../docs/delegation-permissions.json"

type table struct {
	DirectiveDomains map[string]string   `json:"directive_domains"`
	Permissions      []string            `json:"permissions"`
	V1Permissions    map[string][]string `json:"v1_permissions"`
	SealedTags       map[string]string   `json:"sealed_tags"`
	SealedSignatures map[string]string   `json:"sealed_signatures"`
}

func loadTable(t *testing.T) table {
	t.Helper()
	b, err := os.ReadFile(tablePath)
	if err != nil {
		t.Fatalf("read %s (run the tests from a checkout holding the repository's docs/): %v", tablePath, err)
	}
	var tb table
	if err := json.Unmarshal(b, &tb); err != nil {
		t.Fatalf("parse %s: %v", tablePath, err)
	}
	return tb
}

func TestTableMatchesSharedJSON(t *testing.T) {
	tb := loadTable(t)
	if !reflect.DeepEqual(tb.Permissions, Permissions) {
		t.Errorf("permissions: table %v, sealed %v", tb.Permissions, Permissions)
	}
	if tb.DirectiveDomains["v1"] != DomainV1 || tb.DirectiveDomains["v2"] != DomainV2 {
		t.Errorf("domains: table %v, sealed %s / %s", tb.DirectiveDomains, DomainV1, DomainV2)
	}
	if got := v1Permissions(false); !reflect.DeepEqual(got, tb.V1Permissions["allow_recreate_false"]) {
		t.Errorf("v1 without recreate: table %v, sealed %v", tb.V1Permissions["allow_recreate_false"], got)
	}
	if got := v1Permissions(true); !reflect.DeepEqual(got, tb.V1Permissions["allow_recreate_true"]) {
		t.Errorf("v1 with recreate: table %v, sealed %v", tb.V1Permissions["allow_recreate_true"], got)
	}
	if !reflect.DeepEqual(tb.SealedTags, sealedTags) {
		t.Errorf("sealed tags: table %v, sealed %v", tb.SealedTags, sealedTags)
	}
	want := map[string]string{"CredentialSet": CredentialSetPermission, "Approval": ApprovalPermission}
	if !reflect.DeepEqual(tb.SealedSignatures, want) {
		t.Errorf("sealed signatures: table %v, sealed %v", tb.SealedSignatures, want)
	}
	known := map[string]bool{}
	for _, p := range tb.Permissions {
		known[p] = true
	}
	for tag, p := range tb.SealedTags {
		if !known[p] {
			t.Errorf("tag %s needs %q, which the table does not list", tag, p)
		}
	}
}

const (
	testChain = uint64(16602)
	testSeal  = "0x1111111111111111111111111111111111111111111111111111111111111111"
)

var testContract = common.HexToAddress("0x2222222222222222222222222222222222222222")

func key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func addr(k *ecdsa.PrivateKey) common.Address { return crypto.PubkeyToAddress(k.PublicKey) }

func scope() Scope {
	return Scope{ChainID: testChain, Contract: testContract, SealID: strings.TrimPrefix(testSeal, "0x")}
}

func v2(owner, operator common.Address, perms []string, edit func(map[string]any)) map[string]any {
	d := map[string]any{
		"domain": DomainV2, "chain_id": testChain, "contract": testContract.Hex(), "seal_id": testSeal,
		"owner": owner.Hex(), "base_version": 3, "operator": operator.Hex(), "permissions": perms,
		"expires_at": 0, "issued_at": 1765000000,
		"checkpoint": map[string]any{"number": 123, "hash": "0x" + strings.Repeat("ab", 32)},
	}
	if edit != nil {
		edit(d)
	}
	return d
}

func signed(t *testing.T, k *ecdsa.PrivateKey, d map[string]any) Wire {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return signedBytes(t, k, raw)
}

func signedBytes(t *testing.T, k *ecdsa.PrivateKey, raw []byte) Wire {
	t.Helper()
	sig, err := crypto.Sign(personalDigest(raw), k)
	if err != nil {
		t.Fatal(err)
	}
	sig[64] += 27
	return Wire{Version: 4, SignedMessageB64: base64.StdEncoding.EncodeToString(raw), Signature: "0x" + hex.EncodeToString(sig)}
}

func TestParseV2(t *testing.T) {
	owner, op := key(t), key(t)
	g, err := Parse(signed(t, owner, v2(addr(owner), addr(op), []string{Session, Start, "teleport", Stop}, nil)), scope())
	if err != nil {
		t.Fatal(err)
	}
	if g.Owner != addr(owner) || g.Operator != addr(op) || g.Version != 4 || g.Domain != DomainV2 {
		t.Fatalf("grant = %+v", g)
	}
	if !reflect.DeepEqual(g.Permissions, []string{Start, Stop, Session}) || !reflect.DeepEqual(g.Unknown, []string{"teleport"}) {
		t.Fatalf("permissions %v unknown %v", g.Permissions, g.Unknown)
	}
	if !strings.Contains(g.String(), addr(op).Hex()) || !strings.Contains(g.String(), "start,stop,session") {
		t.Fatalf("String() = %q", g.String())
	}
}

func TestParseV1(t *testing.T) {
	owner, op := key(t), key(t)
	for _, recreate := range []bool{false, true} {
		d := v2(addr(owner), addr(op), nil, func(d map[string]any) {
			d["domain"] = DomainV1
			delete(d, "permissions")
			d["allow_recreate"] = recreate
		})
		g, err := Parse(signed(t, owner, d), scope())
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(g.Permissions, v1Permissions(recreate)) {
			t.Fatalf("v1 allow_recreate=%v: %v", recreate, g.Permissions)
		}
		for tag := range sealedTags {
			p, _ := TagPermission(tag)
			if g.Has(p) {
				t.Fatalf("a v1 grant permits %s", tag)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	owner, op, other := key(t), key(t), key(t)
	cases := []struct {
		name string
		wire func() Wire
		want error
	}{
		{"signed by someone other than the owner it names", func() Wire {
			return signed(t, other, v2(addr(owner), addr(op), []string{Session}, nil))
		}, nil},
		{"another chain", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) { d["chain_id"] = 16661 }))
		}, nil},
		{"another contract", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) {
				d["contract"] = "0x3333333333333333333333333333333333333333"
			}))
		}, nil},
		{"another agent", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) { d["seal_id"] = "0x" + strings.Repeat("12", 32) }))
		}, nil},
		{"unknown domain", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) { d["domain"] = "AgenticID.Operator.v3" }))
		}, nil},
		{"v2 with allow_recreate", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) { d["allow_recreate"] = true }))
		}, nil},
		{"v2 without permissions", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), nil, func(d map[string]any) { delete(d, "permissions") }))
		}, nil},
		{"v1 with permissions", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) {
				d["domain"] = DomainV1
				d["allow_recreate"] = false
			}))
		}, nil},
		{"an unknown field", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) { d["all"] = true }))
		}, nil},
		{"a missing field", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{Session}, func(d map[string]any) { delete(d, "issued_at") }))
		}, nil},
		{"revoked", func() Wire {
			return signed(t, owner, v2(addr(owner), addr(op), []string{}, func(d map[string]any) {
				d["operator"] = nil
				d["checkpoint"] = nil
			}))
		}, ErrRevoked},
		{"zero operator", func() Wire {
			return signed(t, owner, v2(addr(owner), common.Address{}, []string{Session}, nil))
		}, nil},
		{"trailing data", func() Wire {
			raw, _ := json.Marshal(v2(addr(owner), addr(op), []string{Session}, nil))
			return signedBytes(t, owner, append(raw, []byte(" {}")...))
		}, nil},
		{"a stray bracket after the object", func() Wire {
			raw, _ := json.Marshal(v2(addr(owner), addr(op), []string{Session}, nil))
			return signedBytes(t, owner, append(raw, ']'))
		}, nil},
		{"signature over other bytes", func() Wire {
			w := signed(t, owner, v2(addr(owner), addr(op), []string{Session}, nil))
			raw, _ := json.Marshal(v2(addr(owner), addr(op), []string{Session, Credentials}, nil))
			w.SignedMessageB64 = base64.StdEncoding.EncodeToString(raw)
			return w
		}, nil},
		{"not base64", func() Wire {
			w := signed(t, owner, v2(addr(owner), addr(op), []string{Session}, nil))
			w.SignedMessageB64 = "%%%"
			return w
		}, nil},
		{"short signature", func() Wire {
			w := signed(t, owner, v2(addr(owner), addr(op), []string{Session}, nil))
			w.Signature = w.Signature[:20]
			return w
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g, err := Parse(c.wire(), scope())
			if err == nil {
				t.Fatalf("accepted: %+v", g)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestPermits(t *testing.T) {
	owner, op, other := key(t), key(t), key(t)
	now := time.Unix(1765000100, 0)
	g, err := Parse(signed(t, owner, v2(addr(owner), addr(op), []string{Session, Credentials}, func(d map[string]any) {
		d["expires_at"] = now.Unix() + 60
	})), scope())
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Permits(addr(op), addr(owner), Session, now); err != nil {
		t.Fatalf("operator with session: %v", err)
	}
	for _, c := range []struct {
		name         string
		signer, live common.Address
		perm         string
		at           time.Time
		want         error
		grant        *Grant
	}{
		{"not the operator", addr(other), addr(owner), Session, now, ErrNotOperator, g},
		{"the owner changed", addr(op), addr(other), Session, now, ErrPreviousOwner, g},
		{"expired", addr(op), addr(owner), Session, now.Add(time.Minute), ErrExpired, g},
		{"permission not listed", addr(op), addr(owner), Merge, now, ErrNotPermitted, g},
		{"no grant", addr(op), addr(owner), Session, now, ErrNoGrant, nil},
	} {
		if err := c.grant.Permits(c.signer, c.live, c.perm, c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	var none *Grant
	if none.Has(Session) || none.OperatorAddress() != (common.Address{}) || none.String() != "no operator grant" {
		t.Fatal("a nil grant must hold nothing")
	}
}

func TestTagPermission(t *testing.T) {
	if p, ok := TagPermission("0GSealAuth"); !ok || p != Session {
		t.Fatalf("0GSealAuth → %q %v", p, ok)
	}
	if _, ok := TagPermission("0GSealOperator"); ok {
		t.Fatal("an unknown tag must stay the owner's alone")
	}
}
