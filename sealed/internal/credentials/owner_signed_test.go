package credentials

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/credproxy"
)

func signerOf(key *ecdsa.PrivateKey) common.Address {
	return crypto.PubkeyToAddress(key.PublicKey)
}

func TestOwnerSignedNamesTheLiveOwnerOnly(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.store(t, nil, nil)
	doc := f.doc(t, 1, map[string]string{"g": "v"})
	if err := s.OwnerSigned(context.Background(), doc); err != nil {
		t.Fatalf("the owner's set: %v", err)
	}
	digest, err := doc.Set.Digest(f.domain)
	if err != nil {
		t.Fatal(err)
	}
	holder, _ := crypto.GenerateKey()
	for name, signature := range map[string]string{
		"a session holder's": f.sign(t, digest, holder),
		"not a signature":    "0x" + strings.Repeat("00", 65),
		"empty":              "",
	} {
		other := doc
		other.Signature = signature
		if err := s.OwnerSigned(context.Background(), other); !errors.Is(err, ErrWrongSigner) {
			t.Errorf("%s signature: want ErrWrongSigner, got %v", name, err)
		}
	}
	staleSignedByOwner := f.doc(t, 1, map[string]string{"g": "v"})
	if _, err := s.Load(context.Background(), f.doc(t, 5, map[string]string{"g": "newer"}), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.OwnerSigned(context.Background(), staleSignedByOwner); err != nil {
		t.Fatalf("the signature is the owner's whatever the version: %v", err)
	}
	failing := NewStore(Env{
		Domain: f.domain, SealID: testSeal, BootID: "boot-1",
		LiveOwner: func(context.Context) (common.Address, error) { return common.Address{}, errors.New("chain down") },
	}, credproxy.NewRegistry())
	if err := failing.OwnerSigned(context.Background(), doc); !errors.Is(err, ErrOwnerLookup) {
		t.Fatalf("owner unknown: want ErrOwnerLookup, got %v", err)
	}
}

func TestDecideTakesTheApprovalOfWhoeverSignedTheRequest(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.store(t, nil, nil)
	if _, err := s.Load(context.Background(), f.doc(t, 1, map[string]string{"g": "secret"}), 0); err != nil {
		t.Fatal(err)
	}
	holder, _ := crypto.GenerateKey()
	approve := func(id string, key *ecdsa.PrivateKey) (*Approval, string) {
		t.Helper()
		var p *Pending
		for _, q := range s.PendingList() {
			if q.AuthReqID == id {
				q := q
				p = &q
			}
		}
		if p == nil {
			t.Fatalf("no pending request %s", id)
		}
		a := &Approval{SealID: testSeal, BootID: p.BootID, AuthReqID: id, RequestDigest: p.RequestDigest, ExpiresAt: uint64(time.Now().Add(time.Hour).Unix())}
		digest, _ := a.Digest(f.domain)
		return a, f.sign(t, digest, key)
	}

	_, e := s.Reveal(context.Background(), "g", "")
	if e == nil || e.Code != CodePending {
		t.Fatalf("got %+v", e)
	}
	a, holderSig := approve(e.Message, holder)
	if err := s.Decide(context.Background(), signerOf(holder), e.Message, "once", a, holderSig); err != nil {
		t.Fatalf("a session holder's approval of its own request: %v", err)
	}
	if v, cerr := s.Reveal(context.Background(), "g", ""); cerr != nil || string(v) != "secret" {
		t.Fatalf("approved reveal for the holder: %v %q", cerr, v)
	}

	_, e = s.Reveal(context.Background(), "g", "again")
	if e == nil || e.Code != CodePending {
		t.Fatalf("got %+v", e)
	}
	a, ownerSig := approve(e.Message, f.owner)
	if err := s.Decide(context.Background(), signerOf(holder), e.Message, "once", a, ownerSig); !errors.Is(err, ErrWrongSigner) {
		t.Fatalf("the owner's approval under a holder's request: want ErrWrongSigner, got %v", err)
	}
	a, holderSig = approve(e.Message, holder)
	if err := s.Decide(context.Background(), signerOf(f.owner), e.Message, "once", a, holderSig); !errors.Is(err, ErrWrongSigner) {
		t.Fatalf("the holder's approval under the owner's request: want ErrWrongSigner, got %v", err)
	}
	if err := s.Decide(context.Background(), signerOf(holder), e.Message, "once", a, holderSig); err != nil {
		t.Fatalf("the holder's own approval after the refusals: %v", err)
	}
	if err := s.Decide(context.Background(), signerOf(f.owner), e.Message, "deny", nil, ""); !errors.Is(err, ErrUnknownRequest) {
		t.Fatalf("decided twice: %v", err)
	}
}
