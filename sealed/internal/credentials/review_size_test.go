package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Review of #286: a sealed value carries "&", "<" and ">" as they are (they
// grew six times over), and the web logins' writebacks together stay within
// what every boot's /provision answer can carry.
func TestWebLoginsTogetherStayWithinTheBootBudget(t *testing.T) {
	pt, err := valuePlaintextJSON(common.Address{}, "0xseal", 16602, "w", []byte(strings.Repeat("&<>", 100)))
	if err != nil || !bytes.Contains(pt, []byte(strings.Repeat("&<>", 100))) {
		t.Fatalf("plaintext %s, %v", pt, err)
	}
	f := newFixture(t)
	wbs := &wbLog{}
	s, _, _ := f.store(t, wbs.write, nil)
	ctx := context.Background()
	var defs []Definition
	for i := 0; i < 30; i++ {
		defs = append(defs, webDef(fmt.Sprintf("w%d", i), fmt.Sprintf("site%d.com", i)))
	}
	if _, err := s.Load(ctx, f.webDoc(t, 1, defs, nil), 0); err != nil {
		t.Fatal(err)
	}
	saved, refused := 0, ""
	for i := 0; i < 30; i++ {
		st := fmt.Sprintf(`{"cookies":[{"name":"a","value":"%s","domain":"site%d.com"}]}`, strings.Repeat("x", 15000), i)
		if _, cerr := s.SaveBrowser(ctx, fmt.Sprintf("w%d", i), json.RawMessage(st), "", nil); cerr != nil {
			if cerr.Code != "too_large" {
				t.Fatalf("save %d: %v", i, cerr)
			}
			refused = cerr.Message
			break
		}
		saved++
	}
	if refused == "" || !strings.Contains(refused, "every boot can carry") {
		t.Fatalf("%d near-cap logins saved, none refused (%q)", saved, refused)
	}
	if saved < 15 {
		t.Fatalf("only %d near-cap logins fit", saved)
	}
	if total := s.writebackTotal(crypto.PubkeyToAddress(f.owner.PublicKey), "w0", s.values["w0"]); total > writebackBudget {
		t.Fatalf("the kept logins take %d, over %d", total, writebackBudget)
	}
}
