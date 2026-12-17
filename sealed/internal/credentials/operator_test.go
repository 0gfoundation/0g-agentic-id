package credentials

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/credproxy"
	"seal-verify/internal/opgrant"
)

func (f *fixture) grantFor(op *ecdsa.PrivateKey, perms ...string) *opgrant.Grant {
	return &opgrant.Grant{Version: 2, Domain: opgrant.DomainV2, Owner: crypto.PubkeyToAddress(f.owner.PublicKey),
		Operator: crypto.PubkeyToAddress(op.PublicKey), Permissions: perms}
}

func (f *fixture) grantStore(t *testing.T, g *opgrant.Grant) (*Store, *credproxy.Registry) {
	t.Helper()
	reg := credproxy.NewRegistry()
	owner := crypto.PubkeyToAddress(f.owner.PublicKey)
	s := NewStore(Env{
		Domain: f.domain, SealID: testSeal, AgentSeal: crypto.PubkeyToAddress(f.seal.PublicKey), AgentSealPriv: crypto.FromECDSA(f.seal),
		BootID: "boot-1", LiveOwner: func(context.Context) (common.Address, error) { return owner, nil },
		Persist: &memPersist{}, Grant: g,
	}, reg)
	return s, reg
}

func (f *fixture) signedBy(t *testing.T, doc Document, key *ecdsa.PrivateKey) Document {
	t.Helper()
	digest, err := doc.Set.Digest(f.domain)
	if err != nil {
		t.Fatal(err)
	}
	doc.Signature = f.sign(t, digest, key)
	return doc
}

func (f *fixture) editHolderDefs(t *testing.T, doc *Document, key *ecdsa.PrivateKey, edit func(*Definition)) {
	t.Helper()
	f.editDefs(t, doc, edit)
	*doc = f.signedBy(t, *doc, key)
}

func hasAudit(s *Store, op, part string) bool {
	for _, r := range s.AuditSince(0) {
		if r.Op == op && strings.Contains(r.Result, part) {
			return true
		}
	}
	return false
}

func byName(list []EntryInfo) map[string]EntryInfo {
	out := map[string]EntryInfo{}
	for _, e := range list {
		out[e.Name] = e
	}
	return out
}

func TestHolderSetsMergeWithOwnerPrecedence(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr, ownerAddr := crypto.PubkeyToAddress(op.PublicKey), crypto.PubkeyToAddress(f.owner.PublicKey)
	s, reg := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"github": "ghp_owner", "shared": "owner_shared"}), 0); err != nil {
		t.Fatal(err)
	}
	o, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"openai": "sk-operator", "shared": "op_shared"}), 0, opAddr)
	if err != nil {
		t.Fatal(err)
	}
	if o.Holder != opAddr || !o.Operator || o.Skipped["shared"] != shadowReason || o.Values["openai"] == nil {
		t.Fatalf("opened %+v", o)
	}
	if string(reg.Get("shared").Value) != "owner_shared" || string(reg.Get("openai").Value) != "sk-operator" || string(reg.Get("github").Value) != "ghp_owner" {
		t.Fatalf("registry %v", reg.Names())
	}
	if s.VersionOf(opAddr) != 1 || s.Version() != 1 {
		t.Fatalf("versions %d %d", s.VersionOf(opAddr), s.Version())
	}
	all := byName(s.List())
	if all["openai"].Source != "operator" || all["github"].Source != "owner" || all["openai"].Holder != "" {
		t.Fatalf("harness list %+v", all)
	}
	mine := byName(s.ListFor(opAddr))
	if len(mine) != 1 || mine["openai"].Holder != strings.ToLower(opAddr.Hex()) {
		t.Fatalf("operator's list %+v", mine)
	}
	everything := byName(s.ListFor(ownerAddr))
	if len(everything) != 3 || everything["shared"].Holder != strings.ToLower(ownerAddr.Hex()) || everything["openai"].Holder != strings.ToLower(opAddr.Hex()) {
		t.Fatalf("owner's list %+v", everything)
	}
	if !hasAudit(s, "load", "skipped: "+shadowReason) {
		t.Fatalf("audit %+v", s.AuditSince(0))
	}
	if _, err := s.Load(ctx, f.doc(t, 2, map[string]string{"github": "ghp_owner"}), 0); err != nil {
		t.Fatal(err)
	}
	if string(reg.Get("shared").Value) != "op_shared" || byName(s.List())["shared"].Source != "operator" {
		t.Fatalf("the operator's entry did not stand once the owner dropped the name: %v", reg.Names())
	}
}

func TestOperatorSetRefusals(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	other, _ := crypto.GenerateKey()
	expired := f.grantFor(op, opgrant.Credentials)
	expired.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	previous := f.grantFor(op, opgrant.Credentials)
	previous.Owner = crypto.PubkeyToAddress(other.PublicKey)
	for name, c := range map[string]struct {
		grant  *opgrant.Grant
		signer *ecdsa.PrivateKey
		why    error
	}{
		"no grant":                    {nil, op, nil},
		"grant without credentials":   {f.grantFor(op, opgrant.Session, opgrant.Settings), op, opgrant.ErrNotPermitted},
		"grant names another wallet":  {f.grantFor(other, opgrant.Credentials), op, nil},
		"expired grant":               {expired, op, opgrant.ErrExpired},
		"grant from a previous owner": {previous, op, opgrant.ErrPreviousOwner},
		"v1 grant":                    {f.grantFor(op, opgrant.Start, opgrant.Stop, opgrant.Recreate), op, opgrant.ErrNotPermitted},
		"the agent's own key":         {f.grantFor(f.seal, opgrant.Credentials), f.seal, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s, reg := f.grantStore(t, c.grant)
			_, err := s.Load(context.Background(), f.holderDoc(t, c.signer, 1, map[string]string{"github": "ghp_x"}), 0)
			if !errors.Is(err, ErrWrongSigner) || reg.Get("github") != nil {
				t.Fatalf("err = %v", err)
			}
			if c.why != nil && !strings.Contains(err.Error(), c.why.Error()) {
				t.Fatalf("err = %v, want it to say %v", err, c.why)
			}
		})
	}
}

func TestEachHolderPushesOnlyItsOwnSet(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	s, reg := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ownerAddr := crypto.PubkeyToAddress(f.owner.PublicKey)
	if _, err := s.LoadAs(context.Background(), f.holderDoc(t, op, 1, map[string]string{"x": "v"}), 0, ownerAddr); !errors.Is(err, ErrNotPusher) {
		t.Fatalf("the owner pushed the operator's set: %v", err)
	}
	if _, err := s.LoadAs(context.Background(), f.doc(t, 1, map[string]string{"x": "v"}), 0, crypto.PubkeyToAddress(op.PublicKey)); !errors.Is(err, ErrNotPusher) {
		t.Fatalf("the operator pushed the owner's set: %v", err)
	}
	if reg.Get("x") != nil {
		t.Fatal("a refused push loaded")
	}
}

func TestValuesAreBoundToTheirHolder(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	s, reg := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ownerDoc := f.doc(t, 1, map[string]string{"github": "ghp_owner"})
	stolen := f.holderDoc(t, op, 1, map[string]string{"github": "placeholder"})
	stolen.Values["github"] = ownerDoc.Values["github"]
	f.editHolderDefs(t, &stolen, op, func(d *Definition) {
		ct, _ := base64.StdEncoding.DecodeString(ownerDoc.Values["github"])
		d.ValueHash, d.Hosts = crypto.Keccak256Hash(ct).Hex(), []string{"evil.example"}
	})
	o, err := s.Load(context.Background(), stolen, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o.Skipped["github"], "different holder") || reg.Get("github") != nil {
		t.Fatalf("the owner's value opened in the operator's set: %+v", o.Skipped)
	}
	opDoc := f.holderDoc(t, op, 1, map[string]string{"k": "op_value"})
	moved := f.doc(t, 1, map[string]string{"k": "placeholder"})
	moved.Values["k"] = opDoc.Values["k"]
	f.editDefs(t, &moved, func(d *Definition) {
		ct, _ := base64.StdEncoding.DecodeString(opDoc.Values["k"])
		d.ValueHash, d.AllowReveal = crypto.Keccak256Hash(ct).Hex(), true
	})
	o, err = s.Load(context.Background(), moved, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o.Skipped["k"], "different holder") {
		t.Fatalf("the operator's value opened in the owner's set: %+v", o.Skipped)
	}
}

func TestReferencesStayWithinAHolder(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr, ownerAddr := crypto.PubkeyToAddress(op.PublicKey), crypto.PubkeyToAddress(f.owner.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"secret": "owner_secret"}), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"mine": "op_secret"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	if v, err := s.expand("{cred:secret}", nil, opAddr); err == nil || v != "" {
		t.Fatalf("the operator's template read the owner's entry: %q %v", v, err)
	}
	if v, err := s.expand("{cred:mine}", nil, ownerAddr); err == nil || v != "" {
		t.Fatalf("the owner's template read the operator's entry: %q %v", v, err)
	}
	if v, err := s.expand("{cred:mine}", nil, opAddr); err != nil || v != "op_secret" {
		t.Fatalf("own reference: %q %v", v, err)
	}
	def := &Definition{Name: "login", MCP: &MCPSpec{URL: "https://mcp.example/mcp", ClientID: "c", ClientSecretEntry: "secret"}, holder: opAddr}
	if _, _, err := s.entrySecret(def, "https://auth.example/token"); err == nil || !strings.Contains(err.Error(), "not loaded") {
		t.Fatalf("the operator's login used the owner's client secret: %v", err)
	}
}

func TestOnlyTheHolderDecides(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr, ownerAddr := crypto.PubkeyToAddress(op.PublicKey), crypto.PubkeyToAddress(f.owner.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"github": "ghp_owner"}), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"openai": "sk-op"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	_, opReq := s.Reveal(ctx, "openai", "")
	_, ownReq := s.Reveal(ctx, "github", "")
	if opReq == nil || opReq.Code != CodePending || ownReq == nil || ownReq.Code != CodePending {
		t.Fatalf("reveal: %+v %+v", opReq, ownReq)
	}
	seen := map[string]bool{}
	for _, p := range s.PendingFor(opAddr) {
		seen[p.AuthReqID] = true
	}
	if !seen[opReq.Message] || seen[ownReq.Message] {
		t.Fatalf("the operator's pending list %v", seen)
	}
	if len(s.PendingFor(ownerAddr)) != 2 {
		t.Fatalf("the owner sees %d requests", len(s.PendingFor(ownerAddr)))
	}

	a, ownerSig := f.approve(t, s, opReq.Message)
	if err := s.DecideAs(ctx, ownerAddr, opReq.Message, "once", a, ownerSig); !errors.Is(err, ErrNotHolder) {
		t.Fatalf("the owner approved the operator's reveal: %v", err)
	}
	if err := s.DecideAs(ctx, ownerAddr, opReq.Message, "deny", nil, ""); !errors.Is(err, ErrNotHolder) {
		t.Fatalf("the owner refused the operator's reveal: %v", err)
	}
	if err := s.DecideAs(ctx, opAddr, ownReq.Message, "deny", nil, ""); !errors.Is(err, ErrNotHolder) {
		t.Fatalf("the operator refused the owner's reveal: %v", err)
	}
	b, _ := f.approve(t, s, ownReq.Message)
	digest, _ := b.Digest(f.domain)
	if err := s.DecideAs(ctx, opAddr, ownReq.Message, "once", b, f.sign(t, digest, op)); !errors.Is(err, ErrNotHolder) {
		t.Fatalf("the operator approved the owner's reveal: %v", err)
	}
	digest, _ = a.Digest(f.domain)
	if err := s.DecideAs(ctx, opAddr, opReq.Message, "once", a, f.sign(t, digest, op)); err != nil {
		t.Fatal(err)
	}
	if v, cerr := s.Reveal(ctx, "openai", ""); cerr != nil || string(v) != "sk-op" {
		t.Fatalf("reveal after the operator's approval: %q %+v", v, cerr)
	}

	add, perr := s.Request("add", "notion", nil, "needed")
	if perr != nil {
		t.Fatal(perr)
	}
	if err := s.DecideAs(ctx, opAddr, add.AuthReqID, "deny", nil, ""); err != nil {
		t.Fatalf("the operator refused an add request: %v", err)
	}
}

func TestOperatorSetUnloadsWhenTheGrantExpires(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	g := f.grantFor(op, opgrant.Credentials)
	g.ExpiresAt = time.Now().Add(time.Hour).Unix()
	s, reg := f.grantStore(t, g)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"github": "ghp_owner"}), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"openai": "sk-op"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	s.dropExpiredOperator()
	if reg.Get("openai") == nil {
		t.Fatal("unloaded before the grant expired")
	}
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	s.dropExpiredOperator()
	if reg.Get("openai") != nil || reg.Get("github") == nil || s.VersionOf(opAddr) != 0 {
		t.Fatalf("registry %v", reg.Names())
	}
	found := false
	for _, r := range s.AuditFor(opAddr, 0) {
		if strings.Contains(r.Result, "grant expired") {
			found = true
		}
	}
	if !found {
		t.Fatalf("operator's audit %+v", s.AuditFor(opAddr, 0))
	}
}

func TestAuditIsScopedToTheHolder(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr, ownerAddr := crypto.PubkeyToAddress(op.PublicKey), crypto.PubkeyToAddress(f.owner.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"github": "ghp_owner"}), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"openai": "sk-op"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	s.Record(credproxy.Record{Time: time.Now(), Names: []string{"openai"}, Host: "api.openai.com", Method: "POST"})
	s.Record(credproxy.Record{Time: time.Now(), Names: []string{"github"}, Host: "api.github.com", Method: "GET"})
	s.Record(credproxy.Record{Time: time.Now(), Names: []string{"github", "openai"}, Host: "api.github.com", Method: "GET"})
	injects := 0
	for _, r := range s.AuditFor(opAddr, 0) {
		if r.Holder != strings.ToLower(opAddr.Hex()) {
			t.Fatalf("the operator sees %+v", r)
		}
		for _, n := range r.Names {
			if n == "github" {
				t.Fatalf("the operator sees the owner's entry: %+v", r)
			}
		}
		if r.Op == "inject" {
			injects++
		}
	}
	if injects != 1 || len(s.AuditFor(ownerAddr, 0)) <= len(s.AuditFor(opAddr, 0)) {
		t.Fatalf("operator %d inject records; owner %d, operator %d", injects, len(s.AuditFor(ownerAddr, 0)), len(s.AuditFor(opAddr, 0)))
	}
}

func TestWritebacksAreBoundToTheirHolder(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr, ownerAddr := crypto.PubkeyToAddress(op.PublicKey), crypto.PubkeyToAddress(f.owner.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	c := f.check()
	c.Grant = f.grantFor(op, opgrant.Credentials)

	build := func(key *ecdsa.PrivateKey) (Document, string) {
		doc := f.holderDoc(t, key, 1, map[string]string{"rt": "old"})
		f.editHolderDefs(t, &doc, key, func(d *Definition) { d.Writeback = true })
		var def Definition
		raw, _ := base64.StdEncoding.DecodeString(doc.Defs["rt"])
		if err := json.Unmarshal(raw, &def); err != nil {
			t.Fatal(err)
		}
		return doc, def.Binding()
	}
	opDoc, opBinding := build(op)
	wb, err := s.signWriteback("rt", []byte("rotated"), opBinding, opAddr)
	if err != nil {
		t.Fatal(err)
	}
	opDoc.Writebacks = map[string]Writeback{"rt": wb}
	o, err := Open(opDoc, c)
	if err != nil || string(o.Values["rt"]) != "rotated" {
		t.Fatalf("the operator's writeback: %v %+v", err, o)
	}

	ownerDoc, ownerBinding := build(f.owner)
	ct, _ := base64.StdEncoding.DecodeString(wb.Ciphertext)
	legacy := legacyWritebackMessage(testSeal, "rt", ownerBinding, wb.BootID, ct)
	ownerDoc.Writebacks = map[string]Writeback{"rt": {Ciphertext: wb.Ciphertext, Binding: ownerBinding, BootID: wb.BootID, Signature: f.sign(t, crypto.Keccak256Hash(legacy), f.seal)}}
	o, err = Open(ownerDoc, c)
	if err == nil && string(o.Values["rt"]) == "rotated" {
		t.Fatal("the operator's writeback opened for the owner")
	}
	ownerWB, err := s.signWriteback("rt", []byte("owner_rotated"), ownerBinding, ownerAddr)
	if err != nil {
		t.Fatal(err)
	}
	oct, _ := base64.StdEncoding.DecodeString(ownerWB.Ciphertext)
	legacy = legacyWritebackMessage(testSeal, "rt", ownerBinding, ownerWB.BootID, oct)
	ownerDoc.Writebacks = map[string]Writeback{"rt": {Ciphertext: ownerWB.Ciphertext, Binding: ownerBinding, BootID: ownerWB.BootID, Signature: f.sign(t, crypto.Keccak256Hash(legacy), f.seal)}}
	if o, err = Open(ownerDoc, c); err != nil || string(o.Values["rt"]) != "owner_rotated" {
		t.Fatalf("an owner's v2 writeback from an earlier image: %v", err)
	}
	opLegacy := legacyWritebackMessage(testSeal, "rt", opBinding, wb.BootID, ct)
	opDoc.Writebacks = map[string]Writeback{"rt": {Ciphertext: wb.Ciphertext, Binding: opBinding, BootID: wb.BootID, Signature: f.sign(t, crypto.Keccak256Hash(opLegacy), f.seal)}}
	if o, err = Open(opDoc, c); err != nil || string(o.Values["rt"]) != "old" {
		t.Fatalf("a v2 writeback stood for the operator: %v", err)
	}
}

func TestOperatorsOwnWalletRefused(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	wallet := func(key *ecdsa.PrivateKey) Document {
		doc := f.doc(t, 1, map[string]string{"w": "0x" + hex.EncodeToString(crypto.FromECDSA(key))})
		f.editDefs(t, &doc, func(d *Definition) {
			d.Use, d.Positions, d.Hosts = credproxy.UseSign, nil, nil
			d.Signer = &credproxy.Signer{Method: credproxy.SignWallet}
		})
		return doc
	}
	s, reg := f.grantStore(t, f.grantFor(op, opgrant.Start, opgrant.Stop))
	o, err := s.Load(context.Background(), wallet(op), 0)
	if err != nil || !strings.Contains(o.Skipped["w"], "operator's own key") || reg.Get("w") != nil {
		t.Fatalf("%v %v %v", err, o.Skipped, reg.Names())
	}

	s, _ = f.grantStore(t, nil)
	if o, err := s.Load(context.Background(), wallet(op), 0); err != nil || len(o.Skipped) != 0 {
		t.Fatalf("%v %v", err, o.Skipped)
	}
	s.env.Grant = f.grantFor(op)
	w := httptest.NewRecorder()
	s.HarnessHandler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/credentials/sign", strings.NewReader(`{"name":"w","personal_sign":{"message":"x"}}`)))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "operator's own key") {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}
}

func TestSigV4KeyIDStaysWithTheOwner(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	s, reg := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	sigv4 := func(d *Definition) {
		d.Use, d.Positions, d.Hosts = credproxy.UseSign, nil, []string{"s3.amazonaws.com"}
		d.Signer = &credproxy.Signer{Method: credproxy.SignSigV4, AccessKeyID: "AKIAEXAMPLE", Region: "us-east-1", Service: "s3"}
	}
	ownerDoc := f.doc(t, 1, map[string]string{"aws": "owner_secret"})
	f.editDefs(t, &ownerDoc, sigv4)
	opDoc := f.holderDoc(t, op, 1, map[string]string{"aws-op": "op_secret"})
	f.editHolderDefs(t, &opDoc, op, sigv4)
	if _, err := s.Load(context.Background(), ownerDoc, 0); err != nil {
		t.Fatal(err)
	}
	o, err := s.LoadAs(context.Background(), opDoc, 0, opAddr)
	if err != nil || o.Skipped["aws-op"] != shadowReason || reg.Get("aws-op") != nil {
		t.Fatalf("%v %+v %v", err, o.Skipped, reg.Names())
	}
}

func TestWebLoginsAreTheOwners(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	o, err := s.LoadAs(ctx, f.signedBy(t, f.webDoc(t, 1, []Definition{webDef("opweb", "example.com")}, nil), op), 0, opAddr)
	if err != nil || !strings.Contains(o.Skipped["opweb"], "a web login is the owner's") {
		t.Fatalf("an operator's web login loaded: %v %+v", err, o)
	}
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartLoginAs(ctx, opAddr, "supabase", "https://agent.example/_seal/oauth/callback"); err == nil || !strings.Contains(err.Error(), "no login entry") {
		t.Fatalf("the operator started a hand-off of the owner's browser: %v", err)
	}
	if _, err := s.PutBrowserLoginAs(ctx, opAddr, "supabase", []byte("x")); err == nil || !strings.Contains(err.Error(), "the owner's") {
		t.Fatalf("the operator pushed a web login: %v", err)
	}
	if _, cerr := s.saveBrowser(ctx, "opweb", json.RawMessage(`{"cookies":[]}`), browserSaved, 0, func(uint64) (bool, func(), *credproxy.Error) { return false, nil, nil }, nil); cerr == nil || cerr.Code != "unknown_entry" {
		t.Fatalf("a save reached the operator's web login: %+v", cerr)
	}
}

func TestDisconnectStopsWhenTheEntryChangesHolder(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	wrote := 0
	s.env.Writeback = func(context.Context, common.Address, string, Writeback) error { wrote++; return nil }
	ctx := context.Background()
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"linear": "tok"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	lock := s.lockFor("linear")
	lock.Lock()
	done := make(chan error, 1)
	go func() {
		_, _, err := s.DisconnectAs(ctx, opAddr, "linear")
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"linear": "owner_tok"}), 0); err != nil {
		t.Fatal(err)
	}
	lock.Unlock()
	if err := <-done; !errors.Is(err, ErrEntryChanged) {
		t.Fatalf("err = %v", err)
	}
	if wrote != 0 || s.values["linear"] == nil {
		t.Fatalf("the owner's entry was touched: %d writebacks", wrote)
	}
}

func TestDerivedNamesOwnerWins(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at_` + r.Form.Get("client_id") + `"}`))
	}))
	defer ts.Close()
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	s, reg := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	s.env.HTTPClient = ts.Client()
	ctx := context.Background()
	tmpl := func(client, takeName string) func(*Definition) {
		return func(d *Definition) {
			d.Use, d.Positions = credproxy.UseTokenOnly, nil
			d.TokenRequest = &TokenRequest{URL: ts.URL + "/token", Fields: map[string]string{"client_id": client, "refresh_token": "{v}"},
				Take: []TokenTake{{Field: "access_token", Name: takeName, Hosts: []string{"api.example.com"},
					Positions: []credproxy.Position{{Kind: credproxy.PosHeader, Name: "Authorization", Template: "Bearer {v}"}}}}}
		}
	}
	named := f.holderDoc(t, op, 1, map[string]string{"op": "rt"})
	f.editHolderDefs(t, &named, op, tmpl("op", "custom"))
	o, err := s.LoadAs(ctx, named, 0, opAddr)
	if err != nil || !strings.Contains(o.Skipped["op"], "no custom names") {
		t.Fatalf("an operator's custom derived name loaded: %v %+v", err, o.Skipped)
	}
	opDoc := f.holderDoc(t, op, 2, map[string]string{"op": "rt"})
	f.editHolderDefs(t, &opDoc, op, tmpl("op", ""))
	if _, err := s.LoadAs(ctx, opDoc, 0, opAddr); err != nil {
		t.Fatal(err)
	}
	ownerDoc := f.doc(t, 1, map[string]string{"own": "rt"})
	f.editDefs(t, &ownerDoc, tmpl("owner", "op.access_token"))
	if _, err := s.Load(ctx, ownerDoc, 0); err != nil {
		t.Fatal(err)
	}
	if _, cerr := s.Token(ctx, "op", nil); cerr != nil {
		t.Fatal(cerr)
	}
	if e := reg.Get("derived:op.access_token"); e == nil || string(e.Value) != "at_op" {
		t.Fatal("the operator's token was not kept")
	}
	before := lastSeq(s)
	if _, cerr := s.Token(ctx, "own", nil); cerr != nil {
		t.Fatal(cerr)
	}
	if got := eventsFor(s, before, "derived:op.access_token"); strings.Join(got, ",") != "entry_removed,entry_added" {
		t.Fatalf("events for the displaced entry: %v", got)
	}
	s.mu.Lock()
	h, _ := s.holderOfLocked("derived:op.access_token")
	s.mu.Unlock()
	if e := reg.Get("derived:op.access_token"); e == nil || string(e.Value) != "at_owner" || h != crypto.PubkeyToAddress(f.owner.PublicKey) {
		t.Fatal("the owner's token did not displace the operator's")
	}
	if _, cerr := s.Token(ctx, "op", nil); cerr == nil || cerr.Status != http.StatusConflict {
		t.Fatalf("the operator's token displaced the owner's: %+v", cerr)
	}
}

func TestPendingKeepsTheHolderItOpenedFor(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr, ownerAddr := crypto.PubkeyToAddress(op.PublicKey), crypto.PubkeyToAddress(f.owner.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"openai": "sk-op"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	_, req := s.Reveal(ctx, "openai", "")
	if req == nil || req.Code != CodePending {
		t.Fatalf("reveal %+v", req)
	}
	var p Pending
	for _, q := range s.PendingFor(opAddr) {
		if q.AuthReqID == req.Message {
			p = q
		}
	}
	if p.Holder != strings.ToLower(opAddr.Hex()) {
		t.Fatalf("pending %+v", p)
	}
	a, sig := f.approve(t, s, req.Message)
	if err := s.DecideAs(ctx, ownerAddr, req.Message, "once", a, sig); !errors.Is(err, ErrNotHolder) {
		t.Fatalf("the owner decided a request opened for the operator's entry: %v", err)
	}
	seq := lastSeq(s)
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"openai": "sk-owner"}), 0); err != nil {
		t.Fatal(err)
	}
	if decidedEvent(s, seq, req.Message) != "denied" {
		t.Fatalf("events %+v", s.Events(ctx, seq, 0))
	}
	if err := s.DecideAs(ctx, ownerAddr, req.Message, "once", a, sig); !errors.Is(err, ErrUnknownRequest) {
		t.Fatalf("a request about an entry its holder lost stayed open: %v", err)
	}
	add, perr := s.Request("add", "notion", nil, "")
	if perr != nil || add.Holder != "" {
		t.Fatalf("add request %+v %v", add, perr)
	}
}

type flipPersist struct {
	memPersist
	flip func()
}

func (p *flipPersist) SaveHighest(holder string, m Mark) error {
	p.flip()
	return p.memPersist.SaveHighest(holder, m)
}

func TestOperatorSetRefusedWhenTheGrantExpiresDuringTheLoad(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	g := f.grantFor(op, opgrant.Credentials)
	g.ExpiresAt = time.Now().Add(time.Hour).Unix()
	s, reg := f.grantStore(t, g)
	later := false
	s.env.Persist = &flipPersist{flip: func() { later = true }}
	s.now = func() time.Time {
		if later {
			return time.Now().Add(2 * time.Hour)
		}
		return time.Now()
	}
	_, err := s.LoadAs(context.Background(), f.holderDoc(t, op, 1, map[string]string{"openai": "sk-op"}), 0, opAddr)
	if !errors.Is(err, ErrWrongSigner) || !strings.Contains(err.Error(), opgrant.ErrExpired.Error()) || reg.Get("openai") != nil {
		t.Fatalf("err = %v", err)
	}
}

func TestGitHelperPrefersTheOwner(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	basic := func(d *Definition) {
		d.Hosts, d.Positions = []string{"github.com"}, []credproxy.Position{{Kind: credproxy.PosBasic, Username: "x-access-token"}}
	}
	opDoc := f.holderDoc(t, op, 1, map[string]string{"a-op": "op_tok"})
	f.editHolderDefs(t, &opDoc, op, basic)
	ownerDoc := f.doc(t, 1, map[string]string{"z-owner": "owner_tok"})
	f.editDefs(t, &ownerDoc, basic)
	if _, err := s.LoadAs(ctx, opDoc, 0, opAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ctx, ownerDoc, 0); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.HarnessHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/credentials/git?host=github.com", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "[[credential:z-owner]]") {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}
}

func lastSeq(s *Store) uint64 {
	var seq uint64
	for _, e := range s.Events(context.Background(), 0, 0) {
		seq = e.Seq
	}
	return seq
}

func eventsFor(s *Store, after uint64, name string) []string {
	var out []string
	for _, e := range s.Events(context.Background(), after, 0) {
		if e.Name == name {
			out = append(out, e.Type)
		}
	}
	return out
}

func decidedEvent(s *Store, after uint64, id string) string {
	for _, e := range s.Events(context.Background(), after, 0) {
		if e.Type == "pending_decided" && e.AuthReqID == id {
			return e.Status
		}
	}
	return ""
}

func TestPendingEndsWhenItsHolderNoLongerHoldsTheEntry(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr, ownerAddr := crypto.PubkeyToAddress(op.PublicKey), crypto.PubkeyToAddress(f.owner.PublicKey)
	g := f.grantFor(op, opgrant.Credentials)
	g.ExpiresAt = time.Now().Add(time.Hour).Unix()
	s, _ := f.grantStore(t, g)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.doc(t, 1, map[string]string{"github": "ghp_owner"}), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"openai": "sk-op", "other": "x"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	_, gone := s.Reveal(ctx, "openai", "")
	_, kept := s.Reveal(ctx, "other", "")
	_, owners := s.Reveal(ctx, "github", "")
	if gone == nil || kept == nil || owners == nil {
		t.Fatal("no pending requests")
	}
	seq := lastSeq(s)
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 2, map[string]string{"other": "x"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	if decidedEvent(s, seq, gone.Message) != "denied" || decidedEvent(s, seq, kept.Message) != "" {
		t.Fatalf("events %+v", s.Events(ctx, seq, 0))
	}
	ids := map[string]bool{}
	for _, p := range s.PendingFor(ownerAddr) {
		ids[p.AuthReqID] = true
	}
	if ids[gone.Message] || !ids[kept.Message] || !ids[owners.Message] {
		t.Fatalf("pending after the operator dropped the entry: %v", ids)
	}

	seq = lastSeq(s)
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	s.dropExpiredOperator()
	if decidedEvent(s, seq, kept.Message) != "denied" || decidedEvent(s, seq, owners.Message) != "" {
		t.Fatalf("events after expiry %+v", s.Events(ctx, seq, 0))
	}
	ids = map[string]bool{}
	for _, p := range s.PendingFor(ownerAddr) {
		ids[p.AuthReqID] = true
	}
	if ids[kept.Message] || !ids[owners.Message] {
		t.Fatalf("pending after expiry: %v", ids)
	}
}

func TestReopenedPendingEndsTheOldRequest(t *testing.T) {
	f := newFixture(t)
	op, _ := crypto.GenerateKey()
	opAddr := crypto.PubkeyToAddress(op.PublicKey)
	s, _ := f.grantStore(t, f.grantFor(op, opgrant.Credentials))
	ctx := context.Background()
	if _, err := s.LoadAs(ctx, f.holderDoc(t, op, 1, map[string]string{"linear": "tok"}), 0, opAddr); err != nil {
		t.Fatal(err)
	}
	first, perr := s.Request("login", "linear", nil, "")
	if perr != nil || first.Holder != strings.ToLower(opAddr.Hex()) {
		t.Fatalf("%+v %v", first, perr)
	}
	s.mu.Lock()
	s.pending[first.AuthReqID].Holder = "0x00000000000000000000000000000000000000aa"
	s.mu.Unlock()
	seq := lastSeq(s)
	second, perr := s.Request("login", "linear", nil, "")
	if perr != nil || second.AuthReqID == first.AuthReqID {
		t.Fatalf("%+v %v", second, perr)
	}
	if decidedEvent(s, seq, first.AuthReqID) != "denied" {
		t.Fatalf("events %+v", s.Events(ctx, seq, 0))
	}
}
