package proxy

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/credentials"
	"seal-verify/internal/credproxy"
	"seal-verify/internal/delegation"
)

func signedSet(t *testing.T, domain credentials.Domain, sealID string, signer *ecdsa.PrivateKey, version uint64) credentials.Document {
	t.Helper()
	doc := credentials.Document{Defs: map[string]string{}, Values: map[string]string{}}
	doc.Set = credentials.CredentialSet{SealID: "0x" + sealID, Version: version}
	digest, err := doc.Set.Digest(domain)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.Sign(digest[:], signer)
	if err != nil {
		t.Fatal(err)
	}
	sig[64] += 27
	doc.Signature = "0x" + hex.EncodeToString(sig)
	return doc
}

func recordCredentialServer(t *testing.T, k *delegationKeys, f *fakeCredentials) (*Server, string) {
	t.Helper()
	k.agents = []string{"0x" + strings.Repeat("ab", 32)}
	s, sealID := delegationServer(t, k.owner)
	s.publicURL = credAudience
	s.SetCredentials(f)
	return s, sealID
}

func recordCredReq(t *testing.T, k *delegationKeys, s *Server, method, path, tag, body string, signer func(string) string) *http.Request {
	t.Helper()
	r := credReq(signer, method, path, tag, body)
	msg := strings.Replace(r.Header.Get("X-Auth-Message"), "0xdeadbeef", "0x"+strings.Repeat("ab", 32), 1)
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", signer(msg))
	raw, _ := json.Marshal(map[string]any{
		"owner": k.owner, "holder": k.holder, "kind": k.kind, "agents": k.agents, "permissions": k.permissions,
		"expires_at": k.expiresAt, "issued_at": k.issuedAt, "id": k.recordID,
	})
	r.Header.Set(DelegationRecordHeader, base64.StdEncoding.EncodeToString(raw))
	record, err := delegation.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := record.Digest(s.delegationDomain())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.Sign(digest[:], k.ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	sig[64] += 27
	r.Header.Set(DelegationSignatureHeader, "0x"+hex.EncodeToString(sig))
	return r
}

func TestCredentialSetUnderASessionRecordNeedsTheOwnersOwnSignature(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.publicURL = credAudience
	owner := common.HexToAddress(k.owner)
	domain := credentials.Domain{ChainID: 16602, Contract: delegationContract}
	store := credentials.NewStore(credentials.Env{
		Domain: domain, SealID: "0x" + sealID, BootID: "boot-1",
		LiveOwner: func(context.Context) (common.Address, error) { return owner, nil },
	}, credproxy.NewRegistry())
	s.SetCredentials(store)
	push := func(doc credentials.Document, signer func(string) string) *httptest.ResponseRecorder {
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.handleCredentials(w, recordCredReq(t, k, s, http.MethodPost, "/_seal/credentials", "0GSealCredentials", string(body), signer))
		return w
	}

	holderSet := signedSet(t, domain, sealID, k.holderKey, 1)
	w := push(holderSet, holderSigner(k.holderKey))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"owner_signature_required"`) ||
		!strings.Contains(w.Body.String(), "credential sets are signed by the owner's wallet") {
		t.Fatalf("a set the session holder signed: want 403 owner_signature_required, got %d: %s", w.Code, w.Body.String())
	}
	if store.Version() != 0 {
		t.Fatalf("a set signed by the holder was loaded as version %d", store.Version())
	}

	ownerSet := signedSet(t, domain, sealID, k.ownerKey, 2)
	w = push(ownerSet, holderSigner(k.holderKey))
	if w.Code != http.StatusOK || store.Version() != 2 {
		t.Fatalf("the owner's set pushed by the session holder: want 200 and version 2, got %d: %s (version %d)", w.Code, w.Body.String(), store.Version())
	}

	unsigned := ownerSet
	unsigned.Signature = "0x" + strings.Repeat("00", 65)
	w = push(unsigned, holderSigner(k.holderKey))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"owner_signature_required"`) {
		t.Fatalf("a set without a recovering signature: want 403 owner_signature_required, got %d: %s", w.Code, w.Body.String())
	}

	w = push(signedSet(t, domain, sealID, k.ownerKey, 3), holderSigner(k.ownerKey))
	if w.Code != http.StatusOK || store.Version() != 3 {
		t.Fatalf("the owner pushing its own set: want 200 and version 3, got %d: %s (version %d)", w.Code, w.Body.String(), store.Version())
	}

	otherSign, _ := mustKey(t)
	w = push(signedSet(t, domain, sealID, k.ownerKey, 4), otherSign)
	if w.Code != http.StatusUnauthorized || store.Version() != 3 {
		t.Fatalf("a stranger pushing the owner's set: want 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCredentialsTagsRefuseAnOperatorRecord(t *testing.T) {
	routes := []struct {
		tag     string
		method  string
		path    string
		body    string
		handler func(*Server, http.ResponseWriter, *http.Request)
	}{
		{"0GSealCredentials", http.MethodGet, "/_seal/credentials", "", (*Server).handleCredentials},
		{"0GSealCredentials", http.MethodPost, "/_seal/credentials", credDoc, (*Server).handleCredentials},
		{"0GSealCredAudit", http.MethodGet, "/_seal/credentials/audit", "", (*Server).handleCredentialAudit},
		{"0GSealCredPending", http.MethodGet, "/_seal/credentials/pending", "", (*Server).handleCredentialPending},
		{"0GSealCredDecide", http.MethodPost, "/_seal/credentials/decide", `{"auth_req_id":"0xaa","decision":"deny"}`, (*Server).handleCredentialDecide},
		{"0GSealCredLogin", http.MethodPost, "/_seal/credentials/login", `{"name":"linear"}`, (*Server).handleCredentialLogin},
		{"0GSealCredBrowser", http.MethodPost, "/_seal/credentials/browser", `{"name":"supabase","value":"ZWE="}`, (*Server).handleCredentialBrowser},
		{"0GSealCredDisconnect", http.MethodPost, "/_seal/credentials/disconnect", `{"name":"linear"}`, (*Server).handleCredentialDisconnect},
	}
	for _, listing := range []struct {
		name        string
		permissions []string
		want        string
	}{
		{"listing credentials", []string{"start", "credentials"}, "outside_operator_set"},
		{"without credentials", delegation.OperatorAllowed, "missing_permission"},
	} {
		t.Run(listing.name, func(t *testing.T) {
			k := newDelegationKeys(t)
			k.kind, k.permissions = delegation.KindOperator, listing.permissions
			f := &fakeCredentials{}
			s, _ := recordCredentialServer(t, k, f)
			for _, route := range routes {
				w := httptest.NewRecorder()
				route.handler(s, w, recordCredReq(t, k, s, route.method, route.path, route.tag, route.body, holderSigner(k.holderKey)))
				if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "delegation refused: "+listing.want) {
					t.Errorf("%s: want 401 delegation refused: %s, got %d: %s", route.tag, listing.want, w.Code, w.Body.String())
				}
			}
			if len(f.loaded)+len(f.decided)+len(f.ownerChecked)+len(f.logins) != 0 || f.pushed != nil {
				t.Fatalf("an operator record reached the store: loaded %d decided %v checked %d logins %v pushed %v",
					len(f.loaded), f.decided, len(f.ownerChecked), f.logins, f.pushed)
			}
		})
	}
}

func TestSessionHolderKeepsTheCredentialsRoutesBesidesTheSet(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	f := &fakeCredentials{}
	s, _ := recordCredentialServer(t, k, f)
	holder := common.HexToAddress(k.holder)
	for _, route := range []struct {
		name    string
		tag     string
		method  string
		path    string
		body    string
		handler func(*Server, http.ResponseWriter, *http.Request)
		reached func() bool
	}{
		{"list", "0GSealCredentials", http.MethodGet, "/_seal/credentials", "", (*Server).handleCredentials,
			func() bool { return true }},
		{"audit", "0GSealCredAudit", http.MethodGet, "/_seal/credentials/audit", "", (*Server).handleCredentialAudit,
			func() bool { return true }},
		{"pending", "0GSealCredPending", http.MethodGet, "/_seal/credentials/pending", "", (*Server).handleCredentialPending,
			func() bool { return true }},
		{"decide", "0GSealCredDecide", http.MethodPost, "/_seal/credentials/decide", `{"auth_req_id":"0xaa","decision":"deny"}`, (*Server).handleCredentialDecide,
			func() bool {
				return len(f.decided) == 1 && f.decided[0] == "0xaa:deny" && len(f.decidedBy) == 1 && f.decidedBy[0] == holder
			}},
		{"login", "0GSealCredLogin", http.MethodPost, "/_seal/credentials/login", `{"name":"linear"}`, (*Server).handleCredentialLogin,
			func() bool { return len(f.logins) == 1 }},
		{"browser", "0GSealCredBrowser", http.MethodPost, "/_seal/credentials/browser", `{"name":"supabase","value":"ZWE="}`, (*Server).handleCredentialBrowser,
			func() bool { return string(f.pushed["supabase"]) == "ea" }},
		{"disconnect", "0GSealCredDisconnect", http.MethodPost, "/_seal/credentials/disconnect", `{"name":"linear"}`, (*Server).handleCredentialDisconnect,
			func() bool { return len(f.disconnected) == 1 }},
	} {
		t.Run(route.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			route.handler(s, w, recordCredReq(t, k, s, route.method, route.path, route.tag, route.body, holderSigner(k.holderKey)))
			if w.Code != http.StatusOK {
				t.Fatalf("a session holder listing credentials: want 200 on %s, got %d: %s", route.tag, w.Code, w.Body.String())
			}
			if !route.reached() {
				t.Fatalf("%s did not reach the store for the session holder", route.tag)
			}
		})
	}
}

func TestOwnerSignedCredentialPushAnswersAsV062(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.publicURL = credAudience
	owner := common.HexToAddress(k.owner)
	domain := credentials.Domain{ChainID: 16602, Contract: delegationContract}
	store := credentials.NewStore(credentials.Env{
		Domain: domain, SealID: "0x" + sealID, BootID: "boot-1",
		LiveOwner: func(context.Context) (common.Address, error) { return owner, nil },
	}, credproxy.NewRegistry())
	s.SetCredentials(store)
	ownerReq := func(doc credentials.Document) *http.Request {
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		r := credReq(holderSigner(k.ownerKey), http.MethodPost, "/_seal/credentials", "0GSealCredentials", string(body))
		msg := strings.Replace(r.Header.Get("X-Auth-Message"), "0xdeadbeef", "0x"+sealID, 1)
		r.Header.Set("X-Auth-Message", msg)
		r.Header.Set("X-Auth-Signature", holderSigner(k.ownerKey)(msg))
		return r
	}
	push := func(doc credentials.Document) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleCredentials(w, ownerReq(doc))
		return w
	}
	want := func(why string, w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if w.Code != status || !strings.Contains(w.Body.String(), `"code":"`+code+`"`) {
			t.Fatalf("%s: want %d %s, got %d: %s", why, status, code, w.Code, w.Body.String())
		}
	}

	if w := push(signedSet(t, domain, sealID, k.ownerKey, 5)); w.Code != http.StatusOK || store.Version() != 5 {
		t.Fatalf("the owner's own set: want 200 and version 5, got %d: %s (version %d)", w.Code, w.Body.String(), store.Version())
	}
	want("a set signed by another key, pushed by the owner", push(signedSet(t, domain, sealID, k.holderKey, 6)), http.StatusBadRequest, "invalid_set")
	want("a stale set signed by another key, pushed by the owner", push(signedSet(t, domain, sealID, k.holderKey, 3)), http.StatusConflict, "stale_version")
	want("a set for another agent, pushed by the owner", push(signedSet(t, domain, strings.Repeat("ff", 32), k.holderKey, 7)), http.StatusBadRequest, "invalid_set")
	if store.Version() != 5 {
		t.Fatalf("version %d after three refused sets, want 5", store.Version())
	}

	body, err := json.Marshal(signedSet(t, domain, sealID, k.holderKey, 3))
	if err != nil {
		t.Fatal(err)
	}
	relayed := recordCredReq(t, k, s, http.MethodPost, "/_seal/credentials", "0GSealCredentials", string(body), holderSigner(k.holderKey))
	stamped := strings.SplitN(relayed.Header.Get("X-Auth-Message"), ":", 5)
	at, _ := strconv.ParseInt(stamped[2], 10, 64)
	stamped[2] = itoa(at + 1)
	relayed.Header.Set("X-Auth-Message", strings.Join(stamped, ":"))
	relayed.Header.Set("X-Auth-Signature", holderSigner(k.holderKey)(relayed.Header.Get("X-Auth-Message")))
	w := httptest.NewRecorder()
	s.handleCredentials(w, relayed)
	want("a stale set signed by the holder, relayed under a record", w, http.StatusForbidden, "owner_signature_required")
	if store.Version() != 5 {
		t.Fatalf("version %d after a relayed set the owner did not sign, want 5", store.Version())
	}
}
