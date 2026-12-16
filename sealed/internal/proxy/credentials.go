package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/credentials"
	"seal-verify/internal/credproxy"
)

// CredentialService is the credential store the owner manages through
// /_seal/credentials* (internal/credentials.Store).
type CredentialService interface {
	LoadAs(ctx context.Context, doc credentials.Document, ownerEpoch uint64, pusher common.Address) (*credentials.Opened, error)
	VersionOf(holder common.Address) uint64
	ListFor(viewer common.Address) []credentials.EntryInfo
	PendingFor(viewer common.Address) []credentials.Pending
	DecideAs(ctx context.Context, viewer common.Address, authReqID, decision string, a *credentials.Approval, sig string) error
	AuditFor(viewer common.Address, after int64) []credentials.AuditRecord
	// ModelInUse says which model key the framework runs on.
	ModelInUse() credentials.ModelInUse
	StartLoginAs(ctx context.Context, viewer common.Address, name, redirectURI string) (string, error)
	FinishLogin(ctx context.Context, state, code, oauthError, iss string) (string, error)
	DisconnectAs(ctx context.Context, viewer common.Address, name string) (revoked bool, note string, err error)
	// PutBrowserLoginAs keeps a holder's own login to its web login's sites,
	// sealed to this agent (credentials.Store.PutBrowserLoginAs).
	PutBrowserLoginAs(ctx context.Context, viewer common.Address, name string, sealed []byte) (*credentials.EntryInfo, error)
	// BeginOwnerLookup and ObserveOwnerLookup record the owner a request
	// was signed by, the live on-chain owner, in the order the lookups
	// began: a new owner's first request clears the previous owner's state
	// before anything of it is read or used.
	BeginOwnerLookup() credentials.OwnerLookup
	ObserveOwnerLookup(l credentials.OwnerLookup, owner common.Address) bool
}

// Scrubber replaces the credential values sealed holds with their
// placeholders (credproxy.Registry).
type Scrubber interface {
	Scrub(b []byte) []byte
	ScrubReader(src io.Reader) io.Reader
	// NameHoldsValue reports whether a header name holds a value, in any
	// letter case.
	NameHoldsValue(name string) bool
}

// SetScrubber installs what the proxy scrubs agent responses with.
func (s *Server) SetScrubber(sc Scrubber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scrubber = sc
}

// scrubBytes replaces credential values in b; b itself when there is no
// scrubber.
func (s *Server) scrubBytes(b []byte) []byte {
	s.mu.RLock()
	sc := s.scrubber
	s.mu.RUnlock()
	if sc == nil {
		return b
	}
	return sc.Scrub(b)
}

// nameHoldsValue reports whether a header name holds a credential value, in
// any letter case: Go's client and HTTP/2 change the case of header names.
// False when there is no scrubber.
func (s *Server) nameHoldsValue(name string) bool {
	s.mu.RLock()
	sc := s.scrubber
	s.mu.RUnlock()
	return sc != nil && sc.NameHoldsValue(name)
}

// scrubResponse replaces credential values in resp's headers (dropping a
// header whose name holds one) and, as it is read, its body.
func (s *Server) scrubResponse(resp *http.Response) {
	s.mu.RLock()
	sc := s.scrubber
	s.mu.RUnlock()
	if sc == nil {
		return
	}
	for k, vs := range resp.Header {
		if sc.NameHoldsValue(k) {
			delete(resp.Header, k)
			continue
		}
		for i, v := range vs {
			vs[i] = string(sc.Scrub([]byte(v)))
		}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{sc.ScrubReader(resp.Body), resp.Body}
}

// maxCredentialBody bounds a credential set push: definitions and sealed
// values for every entry.
const maxCredentialBody = 256 << 10

// SetCredentials installs the credential store behind the owner routes.
func (s *Server) SetCredentials(c CredentialService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credentials = c
}

func (s *Server) credentialService(w http.ResponseWriter) (CredentialService, string, string, bool) {
	_, _, sealID, owner, _ := s.agent.Snapshot()
	if sealID == "" {
		http.Error(w, "agent not bootstrapped yet", http.StatusServiceUnavailable)
		return nil, "", "", false
	}
	s.mu.RLock()
	c := s.credentials
	s.mu.RUnlock()
	if c == nil {
		http.Error(w, "credentials not ready", http.StatusServiceUnavailable)
		return nil, "", "", false
	}
	return c, sealID, owner, true
}

// verifyCredOwner checks an owner-signed credential request (digest is the
// body's, or "" for a read), signed by the owner or by the operator holding
// the tag's permission, and records the live owner it was checked against.
func (s *Server) verifyCredOwner(w http.ResponseWriter, r *http.Request, c CredentialService, tag, sealID, owner, digest string) (common.Address, bool) {
	l := c.BeginOwnerLookup() // before the signature check looks the owner up
	by, ok := s.verifyOwnerSigAs(w, r, tag, sealID, owner, digest)
	if !ok {
		return common.Address{}, false
	}
	// The owner looked up, never the operator who signed: the store's state
	// is the owner's. An answer a later lookup overtook, naming someone
	// else, confirms nothing: the request is not served on it.
	if !c.ObserveOwnerLookup(l, common.HexToAddress(by.owner)) {
		http.Error(w, "owner lookup unavailable, retry", http.StatusServiceUnavailable)
		return common.Address{}, false
	}
	return common.HexToAddress(by.signer), true
}

func readSignedBody(w http.ResponseWriter, r *http.Request, s *Server, tag, sealID, owner string) ([]byte, common.Address, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxCredentialBody+1))
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return nil, common.Address{}, false
	}
	if len(body) > maxCredentialBody {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return nil, common.Address{}, false
	}
	sum := sha256.Sum256(body)
	s.mu.RLock()
	c := s.credentials
	s.mu.RUnlock()
	signer, ok := s.verifyCredOwner(w, r, c, tag, sealID, owner, hex.EncodeToString(sum[:]))
	if !ok {
		return nil, common.Address{}, false
	}
	// A signed request is taken once: replayed within its freshness window
	// (a login started again, a decision sent again) it is refused. Keyed on
	// the signed message, as compaction's guard is (compact.go says why).
	used := sha256.Sum256([]byte(r.Header.Get("X-Auth-Message")))
	if !s.credUsed.take(hex.EncodeToString(used[:])) {
		http.Error(w, "this signed request was already used; sign a fresh one", http.StatusConflict)
		return nil, common.Address{}, false
	}
	return body, signer, true
}

// usedMessages remembers accepted signed messages for as long as their
// timestamp could still pass verifyOwnerSig.
type usedMessages struct {
	mu   sync.Mutex
	used map[string]int64
}

// take records key and reports whether it was new. A message older than
// 2×window can no longer pass verifyOwnerSig, so it is forgotten then.
func (u *usedMessages) take(key string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now().Unix()
	if u.used == nil {
		u.used = map[string]int64{}
	}
	for k, at := range u.used {
		if now-at > 2*authWindowSec {
			delete(u.used, k)
		}
	}
	if _, seen := u.used[key]; seen {
		return false
	}
	u.used[key] = now
	return true
}

// handleCredentials: GET lists the loaded entries the signer may see (never
// values); POST loads the signer's own credential set. The request signature
// proves who pushes; the set's EIP-712 signature, checked again inside, must
// be the same holder's.
func (s *Server) handleCredentials(w http.ResponseWriter, r *http.Request) {
	c, sealID, owner, ok := s.credentialService(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		l := c.BeginOwnerLookup()
		by, ok := s.verifyOwnerSigAs(w, r, "0GSealCredentials", sealID, owner, "")
		if !ok {
			return
		}
		if !c.ObserveOwnerLookup(l, common.HexToAddress(by.owner)) {
			http.Error(w, "owner lookup unavailable, retry", http.StatusServiceUnavailable)
			return
		}
		signer := common.HexToAddress(by.signer)
		entries := c.ListFor(signer)
		if entries == nil {
			entries = []credentials.EntryInfo{}
		}
		out := map[string]any{"version": c.VersionOf(signer), "entries": entries}
		if m := c.ModelInUse(); !by.operator || m.Holder != "" && common.HexToAddress(m.Holder) == signer {
			out["model"] = m
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		body, signer, ok := readSignedBody(w, r, s, "0GSealCredentials", sealID, owner)
		if !ok {
			return
		}
		var doc credentials.Document
		if err := json.Unmarshal(body, &doc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"code": "bad_request", "message": "invalid credential set document"})
			return
		}
		opened, err := c.LoadAs(r.Context(), doc, 0, signer)
		switch {
		case errors.Is(err, credentials.ErrStale):
			writeJSON(w, http.StatusConflict, map[string]any{"code": "stale_version", "message": err.Error(), "version": c.VersionOf(signer)})
			return
		case errors.Is(err, credentials.ErrOwnerLookup):
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "owner_unknown", "message": "the agent's owner could not be looked up; retry"})
			return
		case errors.Is(err, credentials.ErrNotPusher):
			writeJSON(w, http.StatusForbidden, map[string]string{"code": "not_your_set", "message": err.Error()})
			return
		case err != nil:
			writeJSON(w, http.StatusBadRequest, map[string]string{"code": "invalid_set", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"version": opened.Set.Version, "skipped": opened.Skipped})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCredentialPending(w http.ResponseWriter, r *http.Request) {
	c, sealID, owner, ok := s.credentialService(w)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	signer, ok := s.verifyCredOwner(w, r, c, "0GSealCredPending", sealID, owner, "")
	if !ok {
		return
	}
	list := c.PendingFor(signer)
	if list == nil {
		list = []credentials.Pending{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCredentialDecide(w http.ResponseWriter, r *http.Request) {
	c, sealID, owner, ok := s.credentialService(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, signer, ok := readSignedBody(w, r, s, "0GSealCredDecide", sealID, owner)
	if !ok {
		return
	}
	var in struct {
		AuthReqID string                `json:"auth_req_id"`
		Decision  string                `json:"decision"`
		Approval  *credentials.Approval `json:"approval,omitempty"`
		Signature string                `json:"signature,omitempty"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "bad_request", "message": "invalid decision"})
		return
	}
	if err := c.DecideAs(r.Context(), signer, in.AuthReqID, in.Decision, in.Approval, in.Signature); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, credentials.ErrUnknownRequest) {
			status = http.StatusNotFound
		} else if errors.Is(err, credentials.ErrNotHolder) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]string{"code": "invalid_decision", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleCredentialAudit(w http.ResponseWriter, r *http.Request) {
	c, sealID, owner, ok := s.credentialService(w)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	signer, ok := s.verifyCredOwner(w, r, c, "0GSealCredAudit", sealID, owner, "")
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	recs := c.AuditFor(signer, after)
	if recs == nil {
		recs = []credentials.AuditRecord{}
	}
	writeJSON(w, http.StatusOK, recs)
}

// handleCredentialDisconnect ends a login entry's login: the server is asked
// to revoke the tokens when it can be, and sealed forgets them. Owner-signed.
func (s *Server) handleCredentialDisconnect(w http.ResponseWriter, r *http.Request) {
	c, sealID, owner, ok := s.credentialService(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, signer, ok := readSignedBody(w, r, s, "0GSealCredDisconnect", sealID, owner)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "bad_request", "message": "give the entry name"})
		return
	}
	revoked, note, err := c.DisconnectAs(r.Context(), signer, in.Name)
	if errors.Is(err, credentials.ErrEntryChanged) {
		writeJSON(w, http.StatusConflict, map[string]any{"code": "changed", "message": err.Error(), "revoked": revoked, "note": note})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"code": "not_found", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": revoked, "note": note})
}

// handleCredentialBrowser keeps the owner's own login to a web login's
// sites, made in a browser on the owner's computer (cred connect): the
// state comes sealed to this agent, so nothing on the way reads it; sealed
// opens and checks it, saves it as the owner's, and the agent's browser
// installs it. Owner-signed.
func (s *Server) handleCredentialBrowser(w http.ResponseWriter, r *http.Request) {
	c, sealID, owner, ok := s.credentialService(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, signer, ok := readSignedBody(w, r, s, "0GSealCredBrowser", sealID, owner)
	if !ok {
		return
	}
	var in struct {
		Name  string `json:"name"`
		Value string `json:"value"` // base64 of the sealed state
	}
	ct, err := []byte(nil), json.Unmarshal(body, &in)
	if err == nil {
		ct, err = base64.StdEncoding.DecodeString(in.Value)
	}
	if err != nil || in.Name == "" || len(ct) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "bad_request", "message": "give the entry name and its sealed value"})
		return
	}
	info, err := c.PutBrowserLoginAs(r.Context(), signer, in.Name, ct)
	var ce *credproxy.Error
	if errors.As(err, &ce) {
		writeJSON(w, ce.Status, map[string]string{"code": ce.Code, "message": ce.Message})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "internal", "message": "not saved"})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// oauthCallbackPath is where an authorization server returns the owner
// after a login: this agent's public address, so the code reaches sealed
// and nothing else.
const oauthCallbackPath = "/_seal/oauth/callback"

// handleCredentialLogin starts the owner's login to a login entry's MCP
// server, or to a web login's sites in the agent's browser, and returns the
// URL the owner opens: the authorization server's, or the browser's standby
// page. Owner-signed: the login gives the agent the owner's account there.
func (s *Server) handleCredentialLogin(w http.ResponseWriter, r *http.Request) {
	c, sealID, owner, ok := s.credentialService(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, signer, ok := readSignedBody(w, r, s, "0GSealCredLogin", sealID, owner)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "bad_request", "message": "give the entry name"})
		return
	}
	if s.publicURL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "no_public_url", "message": "this agent has no public address for the login to return to"})
		return
	}
	u, err := c.StartLoginAs(r.Context(), signer, in.Name, strings.TrimRight(s.publicURL, "/")+oauthCallbackPath)
	if errors.Is(err, credentials.ErrEntryChanged) {
		writeJSON(w, http.StatusConflict, map[string]string{"code": "changed", "message": err.Error()})
		return
	}
	if err != nil {
		var le *credentials.LoginError
		status := http.StatusBadGateway
		if errors.As(err, &le) && strings.HasPrefix(le.Reason, "no login entry") {
			status = http.StatusNotFound
		} else if errors.As(err, &le) && strings.HasPrefix(le.Reason, "the agent's browser") {
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, map[string]string{"code": "login_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorize_url": u})
}

// handleOAuthCallback is where the owner's browser lands after consenting.
// It carries no owner signature: the one-time state, known only to sealed
// and to the authorization server it sent the owner to, is what binds the
// code to the login the owner started.
func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	c, _, _, ok := s.credentialService(w)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	name, err := c.FinishLogin(r.Context(), q.Get("state"), q.Get("code"), q.Get("error"), q.Get("iss"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "<!doctype html><title>Login failed</title><p>Login failed: "+html.EscapeString(err.Error())+"</p>")
		return
	}
	_, _ = io.WriteString(w, "<!doctype html><title>Logged in</title><p>The agent is logged in for "+html.EscapeString(name)+". You can close this page.</p>")
}
