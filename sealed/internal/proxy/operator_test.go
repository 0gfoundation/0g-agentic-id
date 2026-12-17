package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/opgrant"
)

const operatorTablePath = "../../../docs/delegation-permissions.json"

var ownerOnlyTags = map[string]bool{}

func loadSealedTags(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile(operatorTablePath)
	if err != nil {
		t.Fatalf("read %s (run the tests from a checkout holding the repository's docs/): %v", operatorTablePath, err)
	}
	var tb struct {
		Permissions []string          `json:"permissions"`
		SealedTags  map[string]string `json:"sealed_tags"`
	}
	if err := json.Unmarshal(b, &tb); err != nil {
		t.Fatal(err)
	}
	if len(tb.SealedTags) == 0 {
		t.Fatal("the table lists no sealed tags")
	}
	return tb.SealedTags
}

func operatorServer(owner, operator string, perms ...string) *Server {
	s := &Server{publicURL: credAudience}
	s.SetLiveOwner(func(context.Context) (string, error) { return owner, nil })
	s.SetOperatorGrant(&opgrant.Grant{Version: 2, Domain: opgrant.DomainV2, Owner: common.HexToAddress(owner),
		Operator: common.HexToAddress(operator), Permissions: perms})
	return s
}

func tagReq(sign func(string) string, tag string) *http.Request {
	msg := fmt.Sprintf("%s:0xdeadbeef:%d:%s", tag, time.Now().Unix(), credAudience)
	return authReq(msg, sign(msg))
}

func TestOperatorPerTag(t *testing.T) {
	tags := loadSealedTags(t)
	ownerSign, owner := mustKey(t)
	opSign, op := mustKey(t)
	for tag, perm := range tags {
		if got, ok := opgrant.TagPermission(tag); !ok || got != perm {
			t.Fatalf("%s: sealed needs %q (%v), the table %q", tag, got, ok, perm)
		}
		var others []string
		for _, p := range opgrant.Permissions {
			if p != perm {
				others = append(others, p)
			}
		}
		w := httptest.NewRecorder()
		by, ok := operatorServer(owner, op, perm).verifyOwnerSigAs(w, tagReq(opSign, tag), tag, "deadbeef", owner, "")
		if !ok || !by.operator || !strings.EqualFold(by.signer, op) || !strings.EqualFold(by.owner, owner) {
			t.Fatalf("%s with %s: HTTP %d %s (%+v)", tag, perm, w.Code, w.Body.String(), by)
		}
		w = httptest.NewRecorder()
		if _, ok := operatorServer(owner, op, others...).verifyOwnerSigAs(w, tagReq(opSign, tag), tag, "deadbeef", owner, ""); ok || w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without %s: HTTP %d", tag, perm, w.Code)
		}
		w = httptest.NewRecorder()
		if _, ok := operatorServer(owner, op, opgrant.Start, opgrant.Stop, opgrant.Recreate).verifyOwnerSigAs(w, tagReq(opSign, tag), tag, "deadbeef", owner, ""); ok {
			t.Fatalf("%s opened to a v1 grant", tag)
		}
		w = httptest.NewRecorder()
		by, ok = operatorServer(owner, op).verifyOwnerSigAs(w, tagReq(ownerSign, tag), tag, "deadbeef", owner, "")
		if !ok || by.operator || !strings.EqualFold(by.signer, owner) {
			t.Fatalf("%s by the owner: HTTP %d", tag, w.Code)
		}
	}
	w := httptest.NewRecorder()
	if _, ok := operatorServer(owner, op, opgrant.Permissions...).verifyOwnerSigAs(w, tagReq(opSign, "0GSealOperator"), "0GSealOperator", "deadbeef", owner, ""); ok || w.Code != http.StatusUnauthorized {
		t.Fatalf("an unlisted tag opened to the operator: HTTP %d", w.Code)
	}
}

func TestOperatorTagsCoverTheRoutes(t *testing.T) {
	tags := loadSealedTags(t)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`"(0GSeal[A-Za-z]+)"`)
	used := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			used[m[1]] = true
		}
	}
	var missing, unused []string
	for tag := range used {
		if _, ok := tags[tag]; !ok && !ownerOnlyTags[tag] {
			missing = append(missing, tag)
		}
	}
	for tag := range tags {
		if !used[tag] {
			unused = append(unused, tag)
		}
	}
	sort.Strings(missing)
	sort.Strings(unused)
	if len(missing) > 0 {
		t.Errorf("tags not in docs/delegation-permissions.json sealed_tags (add them, or to ownerOnlyTags): %v", missing)
	}
	if len(unused) > 0 {
		t.Errorf("table tags no route here uses: %v", unused)
	}
}

func TestOperatorRefusals(t *testing.T) {
	_, owner := mustKey(t)
	opSign, op := mustKey(t)
	strangerSign, _ := mustKey(t)

	w := httptest.NewRecorder()
	if _, ok := operatorServer(owner, op, opgrant.Logs).verifyOwnerSig(w, tagReq(strangerSign, "0GSealLog"), "0GSealLog", "deadbeef", owner, ""); ok || w.Code != http.StatusUnauthorized {
		t.Fatalf("a stranger: HTTP %d", w.Code)
	}

	s := &Server{publicURL: credAudience}
	s.SetLiveOwner(func(context.Context) (string, error) { return owner, nil })
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, tagReq(opSign, "0GSealLog"), "0GSealLog", "deadbeef", owner, ""); ok || w.Code != http.StatusUnauthorized {
		t.Fatalf("no grant: HTTP %d", w.Code)
	}

	s = operatorServer(owner, op, opgrant.Logs)
	s.grant.ExpiresAt = time.Now().Add(-time.Second).Unix()
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, tagReq(opSign, "0GSealLog"), "0GSealLog", "deadbeef", owner, ""); ok || w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), opgrant.ErrExpired.Error()) {
		t.Fatalf("expired grant: HTTP %d %s", w.Code, w.Body.String())
	}
	s.grant.ExpiresAt = time.Now().Add(time.Hour).Unix()
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, tagReq(opSign, "0GSealLog"), "0GSealLog", "deadbeef", owner, ""); !ok {
		t.Fatalf("grant before its expiry: HTTP %d %s", w.Code, w.Body.String())
	}

	_, previous := mustKey(t)
	s = operatorServer(owner, op, opgrant.Logs)
	s.grant.Owner = common.HexToAddress(previous)
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, tagReq(opSign, "0GSealLog"), "0GSealLog", "deadbeef", owner, ""); ok || !strings.Contains(w.Body.String(), opgrant.ErrPreviousOwner.Error()) {
		t.Fatalf("a previous owner's grant: HTTP %d %s", w.Code, w.Body.String())
	}

	s = operatorServer(owner, op, opgrant.Logs)
	s.SetLiveOwner(func(context.Context) (string, error) { return "", errors.New("rpc down") })
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, tagReq(opSign, "0GSealLog"), "0GSealLog", "deadbeef", owner, ""); ok || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("lookup failure: HTTP %d", w.Code)
	}
}

func TestOperatorTransferClosesAtOnce(t *testing.T) {
	_, seller := mustKey(t)
	_, buyer := mustKey(t)
	opSign, op := mustKey(t)
	s := operatorServer(seller, op, opgrant.Logs)
	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, tagReq(opSign, "0GSealLog"), "0GSealLog", "deadbeef", seller, ""); !ok {
		t.Fatalf("before the transfer: HTTP %d %s", w.Code, w.Body.String())
	}
	s.SetLiveOwner(func(context.Context) (string, error) { return buyer, nil })
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, tagReq(opSign, "0GSealLog"), "0GSealLog", "deadbeef", seller, ""); ok || w.Code != http.StatusLocked {
		t.Fatalf("after the transfer: HTTP %d %s", w.Code, w.Body.String())
	}
}

func TestOperatorCredentialRouteRecordsTheOwner(t *testing.T) {
	_, owner := mustKey(t)
	opSign, op := mustKey(t)
	s, f := credServer(t, owner)
	s.SetLiveOwner(func(context.Context) (string, error) { return owner, nil })
	s.SetOperatorGrant(&opgrant.Grant{Owner: common.HexToAddress(owner), Operator: common.HexToAddress(op), Permissions: []string{opgrant.Credentials}})

	w := httptest.NewRecorder()
	s.handleCredentials(w, credReq(opSign, http.MethodGet, "/_seal/credentials", "0GSealCredentials", ""))
	if w.Code != http.StatusOK || len(f.observed) != 1 || f.observed[0] != common.HexToAddress(owner) {
		t.Fatalf("HTTP %d %s, observed %v", w.Code, w.Body.String(), f.observed)
	}
	if strings.Contains(w.Body.String(), `"model"`) {
		t.Fatalf("the operator was shown a model key that is not its own: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	s.handleCredentials(w, credReq(opSign, http.MethodPost, "/_seal/credentials", "0GSealCredentials", credDoc))
	if w.Code != http.StatusOK || len(f.loaded) != 1 {
		t.Fatalf("operator push: HTTP %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.handleCredentialPending(w, credReq(opSign, http.MethodGet, "/_seal/credentials/pending", "0GSealCredPending", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("pending with credentials: HTTP %d", w.Code)
	}
	for _, signer := range f.signers {
		if signer != common.HexToAddress(op) {
			t.Fatalf("the store was handed %v, not the operator", f.signers)
		}
	}
	s.SetOperatorGrant(&opgrant.Grant{Owner: common.HexToAddress(owner), Operator: common.HexToAddress(op), Permissions: []string{opgrant.Session}})
	w = httptest.NewRecorder()
	s.handleCredentialPending(w, credReq(opSign, http.MethodGet, "/_seal/credentials/pending", "0GSealCredPending", ""))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("pending without credentials: HTTP %d", w.Code)
	}
}
