// Package proxy hosts the agent's external HTTP surface on :8080.
//
// Endpoints (in priority order, all served by the single mux):
//
//	GET  /healthz       - container liveness probe (always 200)
//	GET  /log           - bootstrap diagnostic log (plaintext, NOT signed)
//	GET  /log.html      - same log, color-coded HTML view for frontends
//	GET  /log/agent     - framework subprocess log (plaintext, owner-only)
//	GET  /log/agent.html - same log, color-coded HTML view (owner-only)
//	GET  /hello         - signed A2A self-introduction (returns 503 until armed)
//	POST /_seal/auth    - owner-only flow returning the framework auth token
//	GET/POST /_seal/settings - owner's configuration document (read / hot-apply)
//	POST /_seal/claim   - take the single-driver seat (owner-signed)
//	POST /_seal/clear   - wipe the persisted conversation + restart (owner-signed)
//	POST /_seal/compact - compact the persisted conversation in place (owner-signed)
//	GET/POST /_seal/merge - upstream merge status / start one (owner-signed; merge.go)
//	*    /              - reverse proxy (returns 503 until armed): agent-registered
//	                      /api/* services (signed) and framework-declared routes
//	                      (never signed); any other path 404s
//
// /log/agent(.html) is gated on an owner EIP-191 signature (X-Auth-Message /
// X-Auth-Signature, tag "0GSealLog") — it exposes the agent's own process
// output, which is owner-private. /healthz and /log stay open.
//
// Signed responses carry an X-Agent-Proof header packing an agentSeal
// signature and the envelope JSON it covers. The signed set is exactly:
// /hello, /_seal/auth and agent-registered /api/* services — and only when
// VERIFIED_FEEDBACK_ADDR names a usable registry (and the agent has an
// on-chain identity). Framework routes (chat/UI), WebSocket upgrades and
// streamed (SSE) responses are never signed, nor is anything else. The
// header is runtime-owned: an X-Agent-Proof set by an upstream backend is
// dropped on every relay path, so the only one a client ever sees is the one
// writeServeProofLayered attached. The signature is EIP-191 version 0x00
// bound to the VerifiedFeedbackRegistry (see writeServeProofLayered) — not a
// personal_sign, so there is no verifyMessage-style check: verifiers rebuild
// the ServeProof hash from the envelope plus their configured deployment and
// recover the digest.
package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/delegation"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/opgrant"
	"seal-verify/internal/privsep"
	"seal-verify/internal/report"
	"seal-verify/internal/servicehost"
	"seal-verify/internal/state"
)

const authWindowSec = 300

// Server wraps the HTTP server with references to the shared agent state and
// the (late-bound) framework adapter.
type Server struct {
	agent     *state.Agent
	publicURL string // sandbox's externally-reachable URL prefix; empty in dev

	// The adapter is late-bound: main hands it over after the chain
	// bootstrap (end of Phase 2), which happens AFTER this server
	// must already be listening (/healthz + /log stay reachable while the
	// chain scan is in flight). Until SetAdapter runs, adapter-backed
	// endpoints degrade: /_seal/auth 503s, /hello omits services,
	// /log/agent reports unavailable.
	mu           sync.RWMutex
	adapter      framework.Framework
	agentLogPath string         // adapter's subprocess log file; empty renders "not available"
	services     []ServiceEntry // agent-registered external services (see services.go); nil until first POST /services
	serviceHost  *servicehost.Manager
	keeper       agentServiceKeeper // keeps the agent's interfaces across restarts (agentservices.go)
	fwRoutes     []framework.Route  // framework-declared routes (see framework.RouteProvider); nil ⇒ every framework path 404s

	readSettings        SettingsReader
	credentials         CredentialService
	credUsed            usedMessages // owner-signed credential requests already taken
	scrubber            Scrubber
	readRuntimeSettings func() RuntimeSettings
	applySettings       SettingsApplier
	applyClear          ClearApplier

	// compact backs POST /_seal/compact (compact.go): its applier plus the
	// single-flight and replay guards, under their own lock.
	compact compactState
	// restart is /_seal/restart (ownerrestart.go).
	restart ownerRestart
	// merge is /_seal/merge (merge.go).
	merge mergeRoute

	applySession SessionSettingsApplier

	// seat is the single active owner client (see occupancy.go).
	seat occupantSeat

	// lock closes the container once the agent belongs to another owner
	// (ownerlock.go).
	lock ownerLock

	// liveOwner reads the CURRENT on-chain owner. Late-bound like adapter:
	// the chain client only exists after Phase 2. See verifyOwnerSig for why
	// the cached owner is not good enough.
	liveOwner OwnerResolver

	grant          *opgrant.Grant
	operatorLogMu  sync.Mutex
	operatorLogged map[string]time.Time

	// chainID is the chain the bootstrap client dialled (decimal), late-bound
	// via SetChainID; it picks the explorer the HTML log pages link to.
	chainID string

	// proofLayers, when set and ok, makes serve-proofs v2 and names what
	// they sign beyond v1 (SetProofLayers, sealed/LAYERS.md §7).
	proofLayers func() (ProofLayers, bool)

	// restartHarness backs POST /harness/restart on the sign socket
	// (restart.go); nil answers 501.
	restartHarness func(ctx context.Context) error

	// signLog records what the sign socket signs and refuses (signlog.go).
	signLog signLog
	// agenticID is the contract whose iData writes the sign socket does not
	// sign (signrules.go); zero turns the rule off.
	agenticID common.Address

	// delegationBearers are the harness bearers minted under a delegation
	// record (delegation.go): each is bound to its record and expires with it.
	delegationBearerMu sync.Mutex
	delegationBearers  map[string]delegationBearer

	// revocations is the delegation revocation state the heartbeat refreshes
	// (revocations.go); nil until SetDelegationState runs, and then nothing
	// is refused for revocation.
	revocations *revocationState

	// consoleOrigins are the browser origins allowed to call this agent
	// (delegation.go / corsMiddleware): read from the attestor's /config
	// console_origins by the heartbeat. Empty keeps the no-CORS behaviour.
	consoleOrigins []string
}

// OwnerResolver returns the agent's owner as of right now, by reading the
// chain. main.go supplies one backed by the bootstrap chain client.
type OwnerResolver func(ctx context.Context) (string, error)

// SetProofLayers makes every serve-proof a v2 proof (sealed/LAYERS.md §7),
// signing what f names at that moment; while f does not report ok, nothing
// is signed. main.go sets it under the layered runtime only, before the agent
// starts; otherwise proofs stay v1.
func (s *Server) SetProofLayers(f func() (ProofLayers, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proofLayers = f
}

// layersForProof is what the next serve-proof signs beyond v1: nil for a v1
// proof (no SetProofLayers: LEGACY(v1)). ok is false while the layered runtime
// cannot name its layers: then no proof is signed, never a v1 one.
func (s *Server) layersForProof() (*ProofLayers, bool) {
	s.mu.RLock()
	f := s.proofLayers
	s.mu.RUnlock()
	if f == nil {
		return nil, true
	}
	l, ok := f()
	if !ok {
		return nil, false
	}
	return &l, true
}

// serveWithProof writes body with the serve-proof this server signs now: v2
// under the layered runtime, none while its layers are not known, v1 without
// it (layersForProof).
func (s *Server) serveWithProof(w http.ResponseWriter, r *http.Request, priv, reqBody, body []byte, dataHashes map[string]state.DimHashes, statusCode int, agentID, frameworkHash, chainID, identityAddr, validator string) error {
	layers, ok := s.layersForProof()
	if !ok {
		writeWithoutProof(w, body, statusCode)
		return nil
	}
	return writeServeProofLayered(w, r, priv, reqBody, body, dataHashes, statusCode, agentID, frameworkHash, chainID, identityAddr, validator, layers)
}

func (s *Server) SetOperatorGrant(g *opgrant.Grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grant = g
}

func (s *Server) operatorGrant() *opgrant.Grant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.grant
}

// SetLiveOwner installs the resolver. Safe to call before or after Listen.
func (s *Server) SetLiveOwner(r OwnerResolver) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.liveOwner = r
}

// New constructs a proxy.Server backed by a state.Agent. publicURL is the
// composed external URL ("http://8080-<id>.<domain>") that /hello surfaces
// for verifier cross-check; empty when SANDBOX_PROXY_DOMAIN is unset.
//
// The framework adapter is attached later via SetAdapter, once the chain
// bootstrap has resolved which framework this agent is.
func New(agent *state.Agent, publicURL string) *Server {
	return &Server{agent: agent, publicURL: publicURL}
}

// SetAdapter late-binds the resolved framework adapter and derives the
// per-adapter optional paths from its capability interfaces:
//
//   - framework.SubprocessLogProvider → the log file /log/agent serves
//   - framework.RouteProvider         → the declared public routes the
//     catch-all proxy forwards (everything else 404s — fail-closed). Framework
//     routes are never signed; only agent-registered /api/* services are.
//
// Called once by main after the chain bootstrap (Phase 2). Handlers read
// under the lock.
//
// Agents register services with sealed over POST $SEAL_SIGN_SOCK/services
// (see services.go), and /hello is built from that registry — no
// framework-designated manifest.
func (s *Server) SetAdapter(fw framework.Framework) {
	agentLogPath := ""
	if p, ok := fw.(framework.SubprocessLogProvider); ok {
		agentLogPath = p.SubprocessLogPath()
	}
	var fwRoutes []framework.Route
	if rp, ok := fw.(framework.RouteProvider); ok {
		fwRoutes = rp.FrameworkRoutes()
	}
	s.mu.Lock()
	s.adapter = fw
	s.agentLogPath = agentLogPath
	s.fwRoutes = fwRoutes
	s.mu.Unlock()
	if len(fwRoutes) == 0 {
		logger.Logf("proxy: adapter %q declares no routes; only agent /api/* services are reachable (all other paths 404)", fw.Name())
	} else {
		logger.Logf("proxy: adapter %q declared %d framework route(s)", fw.Name(), len(fwRoutes))
	}
}

// matchFrameworkRoute returns the declared framework route whose prefix is the
// longest match for path, and whether any matched. Used by handleProxy to
// decide (a) whether to forward at all and (b) whether to sign the response.
func (s *Server) matchFrameworkRoute(path string) (framework.Route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	best := -1
	var bestRoute framework.Route
	for _, rt := range s.fwRoutes {
		if strings.HasPrefix(path, rt.Prefix) && len(rt.Prefix) > best {
			best = len(rt.Prefix)
			bestRoute = rt
		}
	}
	return bestRoute, best >= 0
}

// translateBearer swaps the owner's bearer token on r for the framework's
// own, for adapters that keep the framework's token in sealed
// (framework.BearerTranslator). It reports false when r does not carry the
// owner's token; other adapters' requests pass unchanged.
func (s *Server) translateBearer(r *http.Request) bool {
	bt, ok := s.getAdapter().(framework.BearerTranslator)
	if !ok {
		return true
	}
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found {
		return false
	}
	if s.delegationBearerRecord(strings.TrimSpace(token)) != nil {
		own := s.adapterOwnerToken(r.Context())
		if own == "" {
			return false
		}
		token = own
	}
	own, ok := bt.TranslateBearer(strings.TrimSpace(token))
	if !ok {
		return false
	}
	r.Header.Set("Authorization", "Bearer "+own)
	return true
}

// frameworkRoutesForHello maps the declared routes to the public /hello wire
// shape (report.Route). Empty when the adapter declared none.
//
// Signed is reported false for every framework route regardless of what the
// adapter declared: handleProxy never signs a framework route (owner↔agent
// steering channel), so /hello must not advertise otherwise. This keeps the
// wire honest at the enforcement layer, not at the adapter's discretion.
func (s *Server) frameworkRoutesForHello() []report.Route {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]report.Route, 0, len(s.fwRoutes))
	for _, rt := range s.fwRoutes {
		out = append(out, report.Route{
			Prefix:      rt.Prefix,
			Kind:        rt.Kind,
			Auth:        rt.Auth,
			Signed:      false,
			Description: rt.Description,
		})
	}
	return out
}

func (s *Server) getAdapter() framework.Framework {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.adapter
}

func (s *Server) getAgentLogPath() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.agentLogPath
}

// agentLogTailBytes bounds what /log/agent and /log/agent.html read: the
// framework process appends to its log for the container's life, so only
// the most recent part is served.
const agentLogTailBytes int64 = 8 << 20

// readAgentLog reads the tail of the framework process's log. The file sits
// in sealed's root-only state directory, but its contents are written by the
// agent process, so the read is bounded and does not follow links
// (privsep.ReadTail).
func readAgentLog(path string) ([]byte, error) {
	return privsep.ReadTail(path, agentLogTailBytes)
}

// Listen starts an HTTP server on :8080 in a goroutine. Errors are logged
// but never crash the process — bootstrap doesn't want a stray ListenAndServe
// failure to mask the actual fatal error.
func (s *Server) Listen() {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/log", s.handleLog)
	mux.HandleFunc("/log.html", s.handleLogHTML)
	mux.HandleFunc("/log/agent", s.handleAgentLog)
	mux.HandleFunc("/log/agent.html", s.handleAgentLogHTML)
	mux.HandleFunc("/hello", s.handleHello)
	mux.HandleFunc("/_seal/auth", s.handleAuth)
	mux.HandleFunc("/_seal/settings", s.handleSettings)
	mux.HandleFunc("/_seal/claim", s.handleClaim)
	mux.HandleFunc("/_seal/clear", s.handleClear)
	mux.HandleFunc("/_seal/compact", s.handleCompact)
	mux.HandleFunc("/_seal/restart", s.handleOwnerRestart)
	mux.HandleFunc("/_seal/merge", s.handleMerge)
	mux.HandleFunc("/_seal/credentials", s.handleCredentials)
	mux.HandleFunc("/_seal/credentials/pending", s.handleCredentialPending)
	mux.HandleFunc("/_seal/credentials/decide", s.handleCredentialDecide)
	mux.HandleFunc("/_seal/credentials/audit", s.handleCredentialAudit)
	mux.HandleFunc("/_seal/credentials/login", s.handleCredentialLogin)
	mux.HandleFunc("/_seal/credentials/disconnect", s.handleCredentialDisconnect)
	mux.HandleFunc("/_seal/credentials/browser", s.handleCredentialBrowser)
	mux.HandleFunc("/_seal/oauth/callback", s.handleOAuthCallback)
	mux.HandleFunc("/_seal/signatures", s.handleSignatures)
	mux.HandleFunc("/", s.handleProxy)

	go func() {
		fmt.Println("Listening on :8080  GET /healthz | /log | /log/agent (owner-only) | /hello (signed) | /_seal/auth (owner-only) | /* (agent proxy)")
		_ = http.ListenAndServe(":8080", s.corsMiddleware(s.ownerGate(mux)))
	}()
}

// ── Middleware ──────────────────────────────────────────────────────────────

// corsMiddleware adds the CORS headers for the console origins the
// attestor's /config lists (empty list: today's behaviour — only the
// Access-Control-Expose-Headers entry for X-Agent-Proof, so browsers
// surface it to JS; the outer sandbox proxy already echoes Origin
// otherwise). An origin on the list gets its own value in
// Access-Control-Allow-Origin on the routes the console calls (/_seal/*,
// /hello, framework-declared routes) and a direct preflight answer; other
// origins get nothing. Credentials are never allowed and nothing ever
// travels in cookies.
func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Expose-Headers", "X-Agent-Proof")
		s.mu.RLock()
		origins := s.consoleOrigins
		s.mu.RUnlock()
		if len(origins) > 0 {
			origin := r.Header.Get("Origin")
			allowed := false
			for _, o := range origins {
				if o != "" && strings.EqualFold(o, origin) {
					allowed = true
					break
				}
			}
			if allowed && s.consoleRoute(r.URL.Path) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				if r.Method == http.MethodOptions {
					w.Header().Set("Access-Control-Allow-Headers",
						"Authorization, Content-Type, X-Auth-Message, X-Auth-Signature, X-Delegation-Record, X-Delegation-Signature")
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) consoleRoute(path string) bool {
	if strings.HasPrefix(path, "/_seal/") || path == "/hello" {
		return true
	}
	_, ok := s.matchFrameworkRoute(path)
	return ok
}

// ── Bootstrap-owned endpoints ───────────────────────────────────────────────

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprint(w, "ok")
}

func (s *Server) handleLog(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, logger.Snapshot())
}

func (s *Server) handleAgentLog(w http.ResponseWriter, r *http.Request) {
	_, _, sealID, owner, _ := s.agent.Snapshot()
	if owner == "" {
		http.Error(w, "agent not ready", http.StatusServiceUnavailable)
		return
	}
	if _, ok := s.verifyOwnerSig(w, r, "0GSealLog", sealID, owner, ""); !ok {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	logPath := s.getAgentLogPath()
	if logPath == "" {
		fmt.Fprint(w, "agent log not available: framework adapter not resolved yet or no subprocess log path\n")
		return
	}
	body, err := readAgentLog(logPath)
	if err != nil {
		fmt.Fprintf(w, "agent log not available: %v\n", err)
		return
	}
	w.Write(body) //nolint:errcheck
}

// ── /hello ──────────────────────────────────────────────────────────────────

// handleHello returns the agent's signed A2A self-introduction.
//
//	{
//	  "agent":      "<agent ECDSA address>",
//	  "owner":      "<NFT owner address>",
//	  "public_url": "<external URL prefix>",
//	  "message":    "I am the agent of ...",
//	  "services":   [{ path, method, description, ... }, ...],
//	  "ts":         <unix>
//	}
//
// The X-Agent-Proof header signs a ServeProof (taskHash over method, uri,
// req/resp body hashes and status; data_hashes; timestamp/deadline) so
// verifiers can confirm the response originated from this attested instance.
//
// `services` is built from sealed's service registry (agent-registered
// via POST /services) on each call — fresh per request, no caching. An
// agent that hasn't registered anything yields `services: []`; /hello
// itself always succeeds when the agent is armed.
func (s *Server) handleHello(w http.ResponseWriter, r *http.Request) {
	priv, _, _, owner, dataHashes := s.agent.Snapshot()
	agentID, frameworkHash := s.agent.ProofIdentity()
	chainID, identityAddr, validator := s.agent.ProofDomain()
	if priv == nil {
		http.Error(w, "agent not ready", http.StatusServiceUnavailable)
		return
	}

	agentAddr := ""
	if pk, err := crypto.ToECDSA(priv); err == nil {
		agentAddr = crypto.PubkeyToAddress(pk.PublicKey).Hex()
	}

	// Fresh read on every /hello so verifiers see the agent's current
	// declared surface. Entry #0 is always /hello itself; the rest come
	// from sealed's service registry (agent-registered via POST /services).
	services := s.helloServiceList()

	// Message is the agent's self-introduction in its own voice. Reads
	// as 2 or 3 sentences: identity → owner → (if services present)
	// capability lead-in. Frontend renders the whole thing in a quote
	// bubble; the endpoint list flows directly underneath when present,
	// so all three sentences + the list scan as one continuous voice
	// rather than a verification panel followed by a separate catalog.
	helloMessage := fmt.Sprintf("I am %s. My owner is %s.", agentAddr, owner)
	// #0 (/hello) is always present, so only lead into a capability list
	// when the agent has registered services of its own beyond it.
	if len(services) > 1 {
		helloMessage += " Here's what I can do for you:"
	}
	// routes are the framework-declared prefixes (dashboard, chat, …) with
	// their discovery hints (kind/auth) and signing disposition — distinct
	// from the agent-registered `services` above. Empty for adapters that
	// don't implement framework.RouteProvider.
	routes := s.frameworkRoutesForHello()
	resp := map[string]any{
		"agent":      agentAddr,
		"owner":      owner,
		"public_url": s.publicURL, // empty when SANDBOX_PROXY_DOMAIN is unset
		"message":    helloMessage,
		"services":   services,
		"routes":     routes,
		"ts":         time.Now().Unix(),
	}
	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "marshal: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// The services' descriptions and examples are the agent's text: scrubbed
	// like a service's own response, before the proof covers them.
	body = s.scrubBytes(body)
	w.Header().Set("Content-Type", "application/json")
	if err := s.serveWithProof(w, r, priv, nil, body, dataHashes, http.StatusOK, agentID, frameworkHash, chainID, identityAddr, validator); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// ── /_seal/auth ─────────────────────────────────────────────────────────────

// verifyOwnerSig validates the owner EIP-191 signature carried in the
// X-Auth-Message / X-Auth-Signature request headers for a given message tag.
//
// The signed message is "<tag>:0x<sealID>:<ts>:<audience>", where <audience> is
// the agent's own canonical serve URL (issue #62 — audience binding): a
// signature the owner produced while talking to endpoint A cannot be replayed
// to endpoint B, because B's audience won't match. sealID scopes it to this
// agent; the ±authWindowSec window bounds freshness. Audience is enforced only
// when the runtime knows its own public URL (empty in dev — SANDBOX_PROXY_DOMAIN
// unset — where there is no external endpoint to phish).
//
// The owner is read from the CHAIN on every call, not from the value cached
// at bootstrap. Two reasons, both observed:
//
//   - A sold agent keeps answering to its previous owner until the container
//     happens to restart. attestor closed this same hole on its side by
//     reading owner_of live (lifecycle_auth.rs) rather than trusting an
//     indexer that can lag; the container had not.
//   - When the bootstrap OwnerOf call failed, the cached value stayed empty
//     and every owner signature was then rejected for the container's entire
//     life — one transient RPC error locked the owner out of their own agent,
//     with a single warn line as the only trace.
//
// A lookup failure is therefore 503 (transient, retry) and never 401
// (permanent, you are not the owner). With no resolver installed — local dev
// before Phase 2 — the bootstrap value is used, which is all dev has.
//
// On success returns the server's current unix time; on any failure it writes
// the HTTP error response and returns ok=false, so callers just `return`.
func (s *Server) verifyOwnerSig(w http.ResponseWriter, r *http.Request, tag, sealID, cachedOwner, wantDigest string) (int64, bool) {
	by, ok := s.verifyOwnerSigAs(w, r, tag, sealID, cachedOwner, wantDigest)
	return by.now, ok
}

type signedBy struct {
	now      int64
	owner    string
	signer   string
	operator bool
	// delegation is the record the request was accepted under; nil for an
	// owner- or operator-signed request.
	delegation *delegation.Record
}

// verifyOwnerSigAs is verifyOwnerSig, also returning the owner the
// signature was checked against and who signed it.
func (s *Server) verifyOwnerSigAs(w http.ResponseWriter, r *http.Request, tag, sealID, cachedOwner, wantDigest string) (signedBy, bool) {
	msg := r.Header.Get("X-Auth-Message")
	sigHex := r.Header.Get("X-Auth-Signature")
	if msg == "" || sigHex == "" {
		http.Error(w, "missing X-Auth-Message or X-Auth-Signature", http.StatusBadRequest)
		return signedBy{}, false
	}

	// Grammar:
	//
	//	<tag>:0x<sealID>:<ts>:<audience>                    read-only routes
	//	<tag>:0x<sealID>:<ts>:<sha256(body)>:<audience>     body-carrying routes
	//
	// AUDIENCE IS ALWAYS LAST, and the digest goes BEFORE it. That ordering is
	// forced, not cosmetic: an audience is a URL and carries its own colons
	// ("http://host:port"), so it can only survive as the final field of a
	// limited split. Appending the digest after it instead put
	// "//host:port:<digest>" in the digest's slot and rejected every request
	// with a 401 — which reads like a signature problem and is not one. A test
	// against a 127.0.0.1:<port> audience is what surfaced it; an https
	// audience with no port would have hidden it.
	//
	// The digest itself is why a body-carrying route needs a fifth field at
	// all: without it a signature attests only to WHO is calling, so anything
	// able to alter the request in flight could swap the document and keep the
	// signature valid.
	want := 4
	if wantDigest != "" {
		want = 5
	}
	parts := strings.SplitN(msg, ":", want)
	if len(parts) != want || parts[0] != tag {
		grammar := fmt.Sprintf("%q:0x<sealID>:<ts>:<audience>", tag)
		if wantDigest != "" {
			grammar = fmt.Sprintf("%q:0x<sealID>:<ts>:<sha256(body)>:<audience>", tag)
		}
		http.Error(w, "X-Auth-Message must be "+grammar, http.StatusBadRequest)
		return signedBy{}, false
	}
	if wantDigest != "" {
		if !strings.EqualFold(strings.TrimPrefix(parts[3], "0x"), wantDigest) {
			http.Error(w, "signed body digest does not match the request body", http.StatusUnauthorized)
			return signedBy{}, false
		}
		// Shift so the audience check below stays one expression for both
		// grammars: audience is the last field either way.
		parts[3] = parts[4]
	}
	if !strings.EqualFold(parts[1], "0x"+sealID) {
		http.Error(w, "seal_id mismatch", http.StatusUnauthorized)
		return signedBy{}, false
	}
	ts, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		http.Error(w, "bad timestamp in X-Auth-Message", http.StatusBadRequest)
		return signedBy{}, false
	}
	now := time.Now().Unix()
	if ts > now+authWindowSec || ts < now-authWindowSec {
		http.Error(w, "stale or future X-Auth-Message timestamp", http.StatusUnauthorized)
		return signedBy{}, false
	}
	if s.publicURL != "" {
		want := strings.TrimRight(s.publicURL, "/")
		got := strings.TrimRight(parts[3], "/")
		if !strings.EqualFold(got, want) {
			http.Error(w, "audience mismatch: signature not bound to this agent's URL", http.StatusUnauthorized)
			return signedBy{}, false
		}
	}

	sigBytes, err := hex.DecodeString(strings.TrimPrefix(sigHex, "0x"))
	if err != nil || len(sigBytes) != 65 {
		http.Error(w, "X-Auth-Signature must be 65-byte hex", http.StatusBadRequest)
		return signedBy{}, false
	}
	if sigBytes[64] >= 27 {
		sigBytes[64] -= 27
	}
	prefix := fmt.Sprintf("\x19Ethereum Signed Message:\n%d", len(msg))
	hash := crypto.Keccak256([]byte(prefix), []byte(msg))
	pub, err := crypto.SigToPub(hash, sigBytes)
	if err != nil {
		http.Error(w, "signature recover: "+err.Error(), http.StatusBadRequest)
		return signedBy{}, false
	}
	owner, ok := s.resolveOwner(r.Context(), cachedOwner)
	if !ok {
		http.Error(w, "owner lookup unavailable, retry", http.StatusServiceUnavailable)
		return signedBy{}, false
	}
	// The agent belongs to someone else now: this container serves neither
	// owner (ownerlock.go). The owner cached at bootstrap is the one it was
	// started for.
	s.SetBootOwner(cachedOwner)
	if locked, _ := s.ObserveOwner(owner); locked {
		writeOwnerLocked(w)
		return signedBy{}, false
	}

	recovered := crypto.PubkeyToAddress(*pub)
	if strings.EqualFold(recovered.Hex(), owner) {
		return signedBy{now: now, owner: owner, signer: owner}, true
	}
	if r.Header.Get(DelegationRecordHeader) != "" {
		return s.verifyDelegation(w, r, tag, sealID, owner, recovered, now)
	}
	grant := s.operatorGrant()
	permission, delegable := opgrant.TagPermission(tag)
	if !delegable || grant == nil || recovered != grant.Operator {
		http.Error(w, "signer is not the agent owner", http.StatusUnauthorized)
		return signedBy{}, false
	}
	if err := grant.Permits(recovered, common.HexToAddress(owner), permission, time.Unix(now, 0)); err != nil {
		http.Error(w, "signer is the agent's operator, refused: "+err.Error(), http.StatusUnauthorized)
		return signedBy{}, false
	}
	s.logOperator(tag, recovered, permission)
	return signedBy{now: now, owner: owner, signer: recovered.Hex(), operator: true}, true
}

const operatorLogEvery = 5 * time.Minute

func (s *Server) logOperator(tag string, operator common.Address, permission string) {
	s.operatorLogMu.Lock()
	last, seen := s.operatorLogged[tag]
	now := time.Now()
	if seen && now.Sub(last) < operatorLogEvery {
		s.operatorLogMu.Unlock()
		return
	}
	if s.operatorLogged == nil {
		s.operatorLogged = map[string]time.Time{}
	}
	s.operatorLogged[tag] = now
	s.operatorLogMu.Unlock()
	logger.Logf("proxy: %s signed by the operator %s (permission %s)", tag, operator.Hex(), permission)
}

// resolveOwner returns the owner to check a signature against. With a
// resolver installed its answer is authoritative and a failure is fatal to
// THIS request only; without one, the bootstrap value stands. An empty
// answer from either source is a failure, not a match-nothing sentinel —
// comparing a recovered address against "" is how the lockout happened.
func (s *Server) resolveOwner(ctx context.Context, cached string) (string, bool) {
	s.mu.RLock()
	resolver := s.liveOwner
	s.mu.RUnlock()

	if resolver == nil {
		return cached, cached != ""
	}
	owner, err := resolver(ctx)
	if err != nil {
		logger.Logf("proxy: live owner lookup failed: %v", err)
		return "", false
	}
	// No owner (or the zero address, which no minted agent has) is a lookup
	// that failed, not an answer.
	if owner == "" || common.HexToAddress(owner) == (common.Address{}) {
		logger.Logf("proxy: live owner lookup returned no owner")
		return "", false
	}
	return owner, true
}

// handleAuth hands the framework-specific control-UI credential (e.g. the
// 0g-harness owner bearer token) to a verified owner. Validates an owner EIP-191
// signature (tag "0GSealAuth", audience-bound — see verifyOwnerSig / issue #62)
// and confirms the recovered signer equals the on-chain NFT owner cached at
// bootstrap.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	priv, _, sealID, owner, dataHashes := s.agent.Snapshot()
	agentID, frameworkHash := s.agent.ProofIdentity()
	chainID, identityAddr, validator := s.agent.ProofDomain()
	if priv == nil || owner == "" {
		http.Error(w, "agent not ready", http.StatusServiceUnavailable)
		return
	}
	by, ok := s.verifyOwnerSigAs(w, r, "0GSealAuth", sealID, owner, "")
	if !ok {
		return
	}

	adapter := s.getAdapter()
	if adapter == nil {
		http.Error(w, "framework adapter not resolved yet", http.StatusServiceUnavailable)
		return
	}

	var envelope map[string]any
	if by.delegation != nil {
		token := s.mintDelegationBearer(by.delegation, by.now)
		if token == "" {
			http.Error(w, "mint delegation bearer: no entropy", http.StatusInternalServerError)
			return
		}
		envelope = map[string]any{"token": token, "ts": by.now}
	} else {
		payload, err := adapter.AuthResponse(r.Context())
		if err != nil {
			http.Error(w, "auth response: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		envelope = map[string]any{}
		if m, ok := payload.(map[string]any); ok {
			for k, v := range m {
				envelope[k] = v
			}
		} else {
			envelope["payload"] = payload
		}
		envelope["ts"] = by.now
	}

	body, err := json.Marshal(envelope)
	if err != nil {
		http.Error(w, "marshal: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := s.serveWithProof(w, r, priv, nil, body, dataHashes, http.StatusOK, agentID, frameworkHash, chainID, identityAddr, validator); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// ── Catch-all reverse proxy ─────────────────────────────────────────────────

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	// Isolated service hosting owns the managed namespace: a failed host
	// bootstrap keeps it closed, while the agent's other API routes remain.
	if managedServicePath(r.URL.Path) {
		if _, audit := r.URL.Query()["sealed-release"]; audit {
			s.handleServiceRelease(w, r)
			return
		}
		host := s.getServiceHost()
		if host == nil {
			http.Error(w, "isolated service hosting unavailable", http.StatusServiceUnavailable)
			return
		}
		if _, ok := host.Match(r.URL.Path); !ok {
			http.NotFound(w, r)
			return
		}
	}
	priv, upstream, _, _, dataHashes := s.agent.Snapshot()
	agentID, frameworkHash := s.agent.ProofIdentity()
	chainID, identityAddr, validator := s.agent.ProofDomain()
	if priv == nil || upstream == "" {
		http.Error(w, "agent not ready", http.StatusServiceUnavailable)
		return
	}

	// One driver at a time (occupancy.go): a chat POST from a displaced
	// client gets its 409 here, before any turn is dispatched. GETs (status,
	// log reads, stream re-attach) and headerless callers pass untouched —
	// reading never steals the seat, and the check protects mutation only.
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/") && !s.occupancyGate(w, r) {
		return
	}

	// Routing precedence, most specific first:
	//   1. an agent-registered service (exact path) → its loopback backend,
	//      always signed;
	//   2. a framework-declared route (longest-prefix) → the framework
	//      upstream, never signed;
	//   3. otherwise 404 — an undeclared path is NOT blind-forwarded (bounds
	//      the public + signing surface), whether or not the adapter declared
	//      any routes.
	// Signing follows a proxy-owned invariant, NOT the adapter's declared
	// Signed flag:
	//   - agent-registered /api/* service → signed. The outward, attributable
	//     surface: the agent's own code serving an external task.
	//   - framework-declared route → NEVER signed. The owner↔agent steering /
	//     UI channel (chat, dashboard). Its bearer credential comes from the
	//     owner-only /_seal/auth handshake, so signing it would let the owner
	//     mint ServeProofs for interactions with their own agent — self-dealt
	//     reputation. Enforced here at the proxy, not delegated to the route's
	//     Signed flag, so a mis-declaring adapter can't reopen the hole.
	//   - neither → 404 (fail-closed); no forward-all fallback.
	signed := false
	frameworkRoute := false
	mcpService := false
	managedEndpoint := false
	client := http.DefaultClient
	if svc, ok := s.matchService(r.URL.Path); ok {
		mcpService = svc.Transport == "mcp"
		allowed := strings.EqualFold(svc.Method, r.Method)
		if mcpService {
			allowed = r.Method == http.MethodPost || r.Method == http.MethodGet || r.Method == http.MethodDelete
		}
		if !allowed {
			// RFC 9110: a 405 should carry Allow naming the one method
			// this pinned path accepts (the proxy pins exactly one).
			w.Header().Set("Allow", svc.Method)
			if mcpService {
				w.Header().Set("Allow", "POST, GET, DELETE")
			}
			http.Error(w, "method not allowed for "+svc.Path, http.StatusMethodNotAllowed)
			return
		}
		signed = true
		upstream = svc.Backend
		if host := s.getServiceHost(); host != nil {
			if status, ok := host.Match(r.URL.Path); ok {
				managedEndpoint = true
				if status.State != "running" {
					http.Error(w, "service is not ready", 503)
					return
				}
				client = host.HTTPClient(status.ID)
			}
		}
	} else if rt, ok := s.matchFrameworkRoute(r.URL.Path); ok {
		frameworkRoute = true
		// A route that lists its endpoints forwards those requests only:
		// what the framework serves beyond them is not reachable from
		// outside, whatever its code adds.
		if allowed, listed := rt.Allows(r.Method, r.URL.Path); !allowed {
			if listed {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		if rt.Auth == "bearer" && r.Method != http.MethodOptions && !s.translateBearer(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// A route may pin its own loopback backend (a framework whose
		// surfaces are separate processes/ports); empty keeps the single
		// StartResult upstream. Same mechanism as svc.Backend above.
		if rt.Backend != "" {
			upstream = rt.Backend
		}
	} else {
		// Not an agent service and not a declared framework route: serve
		// nothing. (Previously a "legacy" forward-all + sign-all fallback for
		// adapters that declared no routes — removed; every shipped adapter
		// declares its routes, and fail-closed beats blind-forwarding an
		// undeclared path to the framework.)
		http.NotFound(w, r)
		return
	}

	// Runtime input must never fall through to the owner harness or a shared
	// user-registered backend. Only isolated managed workers may receive it.
	if _, supplied := r.Header[servicehost.RuntimeInputHeader]; supplied && !managedEndpoint {
		http.Error(w, "runtime input requires a managed request service", http.StatusBadRequest)
		return
	}
	// MCP uses HTTP, not WebSocket upgrades. In particular, managed Unix
	// endpoints must not fall through to a TCP reverse proxy for localhost.
	if mcpService && isWebSocketUpgrade(r) {
		http.Error(w, "MCP WebSocket upgrade unsupported", http.StatusBadRequest)
		return
	}
	// WS upgrades cannot be buffered + signed; hand off to httputil.
	if isWebSocketUpgrade(r) {
		s.wsReverseProxy(upstream).ServeHTTP(w, r)
		return
	}

	reqBody, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	r.Body.Close()

	upstreamURL := upstream + r.URL.RequestURI()
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL, bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "build upstream request: "+err.Error(), http.StatusInternalServerError)
		return
	}
	upHost := ""
	if u, perr := url.Parse(upstream); perr == nil {
		upHost = u.Host
	}
	s.mu.RLock()
	scrubbing := s.scrubber != nil
	s.mu.RUnlock()
	for k, vs := range r.Header {
		switch k {
		case "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Proxy-Authorization", "Proxy-Authenticate":
			continue
		case "Origin", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip":
			continue
		case "Accept-Encoding":
			// Forwarding the client's Accept-Encoding explicitly pins it:
			// Go's Transport then skips its own negotiation AND does not
			// decompress. On the signed service path the serve-proof taskHash
			// would cover the gzip bytes while the client (undici, browsers)
			// hashes the plain body it transparently decompressed — every
			// compressing backend would fail per-exchange verification. With
			// credentials on, the scrubber would see compressed bytes and
			// miss a value in them. Dropping the header lets the Transport
			// negotiate + decompress, so what is hashed and scrubbed is what
			// is delivered. Framework routes otherwise keep the client's
			// header: their responses are never hashed, and dropping it costs
			// br/zstd on framework UI assets.
			if signed || scrubbing {
				continue
			}
		}
		for _, v := range vs {
			upReq.Header.Add(k, v)
		}
	}
	if upHost != "" {
		upReq.Header.Set("Origin", "http://"+upHost)
	}

	resp, err := client.Do(upReq)
	if err != nil {
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	// No credential value leaves through here, whatever the backend put in
	// its response: headers and body are scrubbed before they are relayed,
	// and before a serve-proof is computed, so the proof covers the bytes
	// the caller receives.
	s.scrubResponse(resp)
	// MCP SSE may contain server-to-client requests during a tool call.
	// Buffering would deadlock sampling/elicitation. A stream has no complete
	// body to sign in an initial header: explicitly label it unsigned; /hello
	// remains the signed identity/discovery surface. Finite JSON stays signed.
	if mcpService && isEventStream(resp) {
		w.Header().Set("X-Agent-Proof-Mode", "stream-unsigned")
		resp.Header.Set("X-Accel-Buffering", "no")
		resp.Header.Set("Cache-Control", "no-cache")
		streamRelay(w, resp)
		return
	}

	// An SSE stream can't be buffered + signed: the serve-proof signs a complete
	// body, which a stream doesn't have until it ends. Relay it verbatim with
	// per-chunk flushing so tokens reach the caller in real time — the same
	// unsigned carve-out as the WebSocket upgrades above. This keeps a long
	// reasoning turn alive: bytes keep flowing, so no idle-timeout window
	// (framework SSE deltas + keepalives) ever opens on the connection.
	//
	// Gated on frameworkRoute, NOT on Content-Type alone: only a
	// framework-declared route (the owner↔agent steering channel — chat/UI) may
	// go unsigned. An agent-registered /api/* service (the outward, attributable
	// surface) must stay buffered + signed, so it never loses its
	// X-Agent-Proof merely by emitting text/event-stream —
	// even if that means a long /api/* stream is buffered (and can still hit the
	// idle cutoff; model such a service as short, discrete responses instead).
	if shouldStreamRelay(frameworkRoute, resp) {
		streamRelay(w, resp)
		return
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		http.Error(w, "read upstream body: "+err.Error(), http.StatusBadGateway)
		return
	}

	for k, vs := range resp.Header {
		// Skip Access-Control-* (corsMiddleware already set ours; duplicates
		// cause browsers to reject the response).
		if strings.HasPrefix(k, "Access-Control-") {
			continue
		}
		// X-Agent-Proof is runtime-owned: only writeServeProofLayered attaches it.
		if isAgentProofHeader(k) {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if !signed {
		// Unsigned route (e.g. a dashboard's static UI): relay the response
		// verbatim, without an X-Agent-Proof. The agent's on-chain signature
		// attests attributable API responses, not UI assets.
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(respBody)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
		return
	}
	if err := s.serveWithProof(w, r, priv, reqBody, respBody, dataHashes, resp.StatusCode, agentID, frameworkHash, chainID, identityAddr, validator); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// ── Server-Sent Events (streaming) helpers ──────────────────────────────────

// isEventStream reports whether the upstream response is a Server-Sent Events
// stream (an OpenAI-compatible `chat/completions` with `stream: true`, or any
// other `text/event-stream` body).
func isEventStream(resp *http.Response) bool {
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "text/event-stream")
}

// shouldStreamRelay decides whether a response is relayed as an unsigned stream
// rather than buffered + signed. Only a framework-declared route (the
// owner↔agent steering channel: chat/UI) may stream: it has no attribution
// consumer, so an unsigned stream is fine. Plain agent-registered /api/* services
// stay buffered and signed here. MCP SSE takes its explicit unsigned streaming
// branch in handleProxy before this framework-only helper.
func shouldStreamRelay(frameworkRoute bool, resp *http.Response) bool {
	return frameworkRoute && isEventStream(resp)
}

// streamRelay copies an SSE upstream response straight through to the client,
// flushing after every chunk so each `data:` frame reaches the caller as the
// framework emits it. It carries no X-Agent-Proof: the serve-proof signs a
// complete body, which a stream does not have until it ends (same carve-out as
// WebSocket upgrades). A caller that needs an attributable, on-chain-replayable
// ServeProof uses the non-streaming (buffered + signed) path instead.
//
// Caveat: status + headers are committed at WriteHeader (200) before any body
// byte, so an upstream error mid-stream can only truncate the body — it can't
// change the status. That is inherent to streaming, not specific to this relay.
func streamRelay(w http.ResponseWriter, resp *http.Response) {
	for k, vs := range resp.Header {
		// corsMiddleware already set our Access-Control-*; duplicates make
		// browsers reject the response.
		if strings.HasPrefix(k, "Access-Control-") {
			continue
		}
		// A stream is never signed, so an upstream X-Agent-Proof can only be
		// one the runtime did not issue — drop it.
		if isAgentProofHeader(k) {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	// No Content-Length: length is unknown until the stream ends. Go falls
	// back to chunked transfer-encoding, which is what SSE needs.
	w.Header().Del("Content-Length")
	// The sandbox preview gateway is an nginx, which buffers a proxied
	// response by default: a stream then arrives only when a buffer fills or
	// the stream ends, and a feed that never ends never arrives at all. This
	// header turns the buffering off for this response (QUIRKS.md).
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(resp.StatusCode)

	// NewResponseController unwraps middleware ResponseWriters to find the
	// flusher, so a wrapper that forgets to forward Flush() doesn't silently
	// re-buffer us. Flush the headers now so the client sees the response start
	// immediately, independent of when the first upstream chunk lands.
	rc := http.NewResponseController(w)
	canFlush := rc.Flush() == nil
	if !canFlush {
		// No flusher in the chain: writes buffer to the end, re-opening the
		// idle-timeout window we came here to avoid. Surface it rather than
		// degrade silently.
		logger.Logf("proxy: WARN SSE relay cannot flush (no http.Flusher in the writer chain); stream will buffer and may hit the upstream idle timeout")
	}
	buf := make([]byte, 16*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return // client went away
			}
			if canFlush {
				_ = rc.Flush()
			}
		}
		if rerr != nil {
			return // io.EOF (clean end) or upstream error — nothing left to relay
		}
	}
}

// ── WebSocket helpers ───────────────────────────────────────────────────────

func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, tok := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			return true
		}
	}
	return false
}

func (s *Server) wsReverseProxy(upstream string) *httputil.ReverseProxy {
	target, err := url.Parse(upstream)
	if err != nil {
		return &httputil.ReverseProxy{
			Director: func(req *http.Request) {},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
				http.Error(w, "bad upstream URL: "+err.Error(), http.StatusInternalServerError)
			},
		}
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.Out.Header.Set("Origin", "http://"+target.Host)
			pr.Out.Header["X-Forwarded-For"] = nil
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.Out.Header.Del("X-Forwarded-Host")
			pr.Out.Header.Del("X-Real-Ip")
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Access-Control-Allow-Origin")
			resp.Header.Del("Access-Control-Allow-Methods")
			resp.Header.Del("Access-Control-Allow-Headers")
			resp.Header.Del("Access-Control-Expose-Headers")
			// Upgrades are never signed; the header is runtime-owned.
			dropAgentProof(resp.Header)
			// A non-101 reply (the upstream refused the upgrade) is relayed
			// as a normal body, and httputil.ReverseProxy forwards every
			// upstream trailer after it — so the trailer copy is dropped
			// too. Announced trailers are removed here; the transport fills
			// resp.Trailer only at body EOF, so the body is wrapped to drop
			// it again then (ReverseProxy copies trailers after that). A 101
			// body must stay the transport's io.ReadWriteCloser, and carries
			// no trailers.
			if resp.StatusCode != http.StatusSwitchingProtocols {
				dropAgentProof(resp.Trailer)
				resp.Body = &trailerProofStripper{ReadCloser: resp.Body, resp: resp, scrub: s.scrubBytes, nameHolds: s.nameHoldsValue}
				// Not an upgrade after all: an ordinary response, scrubbed
				// like any other (headers set by the caller choose the path,
				// not what comes back), trailers too. Scrubbing can change
				// the body's length.
				s.mu.RLock()
				scrubbing := s.scrubber != nil
				s.mu.RUnlock()
				if scrubbing {
					s.scrubResponse(resp)
					resp.Header.Del("Content-Length")
					resp.ContentLength = -1
					// The Trailer announcement is built from these names
					// after this returns.
					for k := range resp.Trailer {
						if s.nameHoldsValue(k) {
							delete(resp.Trailer, k)
						}
					}
				}
			}
			return nil
		},
	}
}

// dropAgentProof deletes every X-Agent-Proof key from h, whatever its case.
func dropAgentProof(h http.Header) {
	for k := range h {
		if isAgentProofHeader(k) {
			delete(h, k)
		}
	}
}

// trailerProofStripper drops X-Agent-Proof from resp.Trailer once the body
// has been read to EOF (when the transport populates trailers) and on Close.
type trailerProofStripper struct {
	io.ReadCloser
	resp      *http.Response
	scrub     func([]byte) []byte // credential values out of trailer values; nil: none
	nameHolds func(string) bool   // whether a trailer name holds a value
}

func (b *trailerProofStripper) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.clean()
	}
	return n, err
}

func (b *trailerProofStripper) Close() error {
	err := b.ReadCloser.Close()
	b.clean()
	return err
}

func (b *trailerProofStripper) clean() {
	dropAgentProof(b.resp.Trailer)
	if b.scrub == nil {
		return
	}
	for k, vs := range b.resp.Trailer {
		if b.nameHolds != nil && b.nameHolds(k) {
			delete(b.resp.Trailer, k)
			continue
		}
		for i, v := range vs {
			vs[i] = string(b.scrub([]byte(v)))
		}
	}
}

// ── Serve-proof signing ─────────────────────────────────────────────────────

// serveProofDeadlineWindow is how long (seconds) a serve-proof stays
// submittable on chain after issuance — the buyer must redeem it
// (VerifiedFeedbackRegistry.attestFeedback / attestFeedbackWithTask) before
// it lapses.
const serveProofDeadlineWindow = 3600

// serveProof is the envelope packed into X-Agent-Proof next to the agentSeal
// signature. It mirrors the on-chain VerifiedFeedbackRegistry ServeProof tuple
// (minus the signature, which travels alongside in the header). It is bound to
// a single redeemer via `submitter` — the address the client declared in the
// X-Client-Address request header — so a copied proof can't be front-run or
// spent by anyone else. The chain id and identity-registry address are also
// part of the signed digest (cross-chain / cross-deployment separation) but
// are NOT carried in the envelope: the contract derives them from
// block.chainid and its own storage, and the SDK from its configured
// deployment.
//
//	agent_id       : on-chain token id (uint256 decimal string)
//	submitter      : the only address allowed to redeem this proof (0x0 if the
//	                 caller declared none — then it's informational, unredeemable)
//	timestamp      : issuance unix time
//	deadline       : submission expiry
//	task_hash      : keccak256 over the request/response transcript — opaque to
//	                 the contract, kept so a buyer can audit *which* interaction
//	data_hashes    : the on-chain 0g-storage roots the TEE was running (compare
//	                 against AgenticID.intelligentDatasOf); dims not yet on chain
//	                 are omitted
//	framework_hash : the sealed image measurement (AgenticID Framework code)
//	validator      : the VerifiedFeedbackRegistry (proxy) address the signature
//	                 is bound to — diagnostics only, NOT a ServeProof tuple
//	                 field. A verifier compares it with the registry it will
//	                 redeem at; a mismatch means the proof can't verify there.
type serveProof struct {
	AgentID       string   `json:"agent_id"`
	Submitter     string   `json:"submitter"`
	Timestamp     int64    `json:"timestamp"`
	Deadline      int64    `json:"deadline"`
	TaskHash      string   `json:"task_hash"`
	DataHashes    []string `json:"data_hashes"`
	FrameworkHash string   `json:"framework_hash"`
	Validator     string   `json:"validator"`
}

// ProofLayers are the fields a v2 serve-proof signs beyond v1
// (sealed/LAYERS.md §7):
//
//	SealedHash   : sha256 of the sealed program the loader verified and ran
//	               ("0x" + 64 hex)
//	HarnessHash  : sha256 of the harness official version package running
//	               ("0x" + 64 hex)
//	InferenceURL : the endpoint sealed's inference route forwards model calls
//	               to ("" when the framework dials a provider itself)
//	Model        : the model name the route sends, the owner's setting
//
// framework_hash keeps its v1 meaning: the image, i.e. base.
type ProofLayers struct {
	SealedHash   string
	HarnessHash  string
	InferenceURL string
	Model        string
}

// serveProofV2 is the v2 envelope: the v1 fields, then version (2) and the
// ProofLayers fields. A verifier picks the digest by version; a v1 envelope
// has none.
type serveProofV2 struct {
	serveProof
	Version      int    `json:"version"`
	SealedHash   string `json:"sealed_hash"`
	HarnessHash  string `json:"harness_hash"`
	InferenceURL string `json:"inference_url"`
	Model        string `json:"model"`
}

// clientAddressHeader is the request header a client sets to declare the
// address that will redeem the serve-proof (bound into the signature).
const clientAddressHeader = "X-Client-Address"

// agentProofHeader carries the serve-proof. It is runtime-owned:
// writeServeProofLayered is the only place that sets it, and every path
// relaying an upstream response (buffered, streamed, WebSocket upgrade —
// header and trailer) drops an upstream-supplied copy, so a backend cannot put
// a header of its own choosing under the runtime's name.
const agentProofHeader = "X-Agent-Proof"

// isAgentProofHeader reports whether a response header key names
// X-Agent-Proof. Keys from net/http are canonical already; the comparison is
// case-insensitive anyway so a non-canonical map key cannot slip past.
func isAgentProofHeader(k string) bool {
	return strings.EqualFold(k, agentProofHeader) || strings.EqualFold(k, "X-Agent-Proof-Mode")
}

// writeServeProofLayered signs the contract-shaped envelope with
// agent_seal_priv and emits a single header packing the signature and
// base64-url envelope JSON:
//
//	X-Agent-Proof: 0x<65-byte sig hex>.<base64-url-encoded envelope JSON>
//
// The signed digest is serveProofDigest(validator, serveProofHashV2(...)) —
// exactly what VerifiedFeedbackRegistry checks — for a v2 proof (layers not
// nil), and the v1 hash (legacy_v1.go) otherwise. chainId + identityRegistry
// give cross-chain / cross-deployment separation; submitter (declared by the
// client in X-Client-Address) binds the proof to one redeemer; validator (the
// registry proxy) binds the signature to the one contract that redeems it, in
// a signing domain the sign socket never produces (see sign.go).
//
// When the agent has no on-chain identity yet (agentID/frameworkHash/chainID
// empty, e.g. local dev without a chain), or no usable validator
// (VERIFIED_FEEDBACK_ADDR unset, malformed, zero, or not anchored to
// AGENTIC_ID_ADDR — see main.anchorValidator), the body is written without a
// proof header — a reputation proof would be meaningless, and there is
// deliberately no fallback to the legacy personal_sign wrap. A v2 proof whose
// sealed or harness hash is not a 32-byte hex value is not signed at all
// either.
func writeServeProofLayered(w http.ResponseWriter, r *http.Request, priv, reqBody, body []byte, dataHashes map[string]state.DimHashes, statusCode int, agentID, frameworkHash, chainID, identityAddr, validator string, layers *ProofLayers) error {
	agentIDBig, ok := new(big.Int).SetString(agentID, 10)
	chainIDBig, chainOK := new(big.Int).SetString(chainID, 10)
	fwBytes, fwErr := hexToBytes32(frameworkHash)
	validatorAddr, validatorOK := parseValidator(validator)
	var sealedBytes, harnessBytes []byte
	layersOK := true
	if layers != nil {
		var sErr, hErr error
		sealedBytes, sErr = hexToBytes32(layers.SealedHash)
		harnessBytes, hErr = hexToBytes32(layers.HarnessHash)
		layersOK = sErr == nil && hErr == nil
	}
	if !ok || !chainOK || fwErr != nil || agentIDBig.Sign() == 0 || !validatorOK || !layersOK {
		// No on-chain identity (or nothing to bind the proof to).
		writeWithoutProof(w, body, statusCode)
		return nil
	}

	// The client declares the address that will redeem this proof; empty/absent
	// yields the zero address (an informational, unredeemable proof). The
	// 32-byte word feeds the digest; submitterHex is echoed in the envelope.
	submitterWord := addrWord(r.Header.Get(clientAddressHeader))
	submitterHex := "0x" + hex.EncodeToString(submitterWord[12:])

	// taskHash binds the exact request/response transcript. Opaque to the
	// contract; carried for the buyer to audit which interaction earned this.
	taskHash := crypto.Keccak256(
		[]byte(r.Method), []byte(r.URL.RequestURI()),
		crypto.Keccak256(reqBody), crypto.Keccak256(body),
		[]byte(strconv.Itoa(statusCode)),
	)

	// dataHashes → the on-chain roots, sorted by role for determinism; dims
	// without a chain pin (empty DataHash) are skipped.
	roles := make([]string, 0, len(dataHashes))
	for role := range dataHashes {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	dhHex := make([]string, 0, len(roles))
	var packed []byte // abi.encodePacked(bytes32[])
	for _, role := range roles {
		dh := dataHashes[role].DataHash
		if dh == "" {
			continue
		}
		b, err := hexToBytes32(dh)
		if err != nil {
			return fmt.Errorf("data_hash[%s]: %w", role, err)
		}
		dhHex = append(dhHex, "0x"+hex.EncodeToString(b))
		packed = append(packed, b...)
	}

	now := time.Now().Unix()
	deadline := now + serveProofDeadlineWindow

	env := serveProof{
		AgentID:       agentID,
		Submitter:     submitterHex,
		Timestamp:     now,
		Deadline:      deadline,
		TaskHash:      "0x" + hex.EncodeToString(taskHash),
		DataHashes:    dhHex,
		FrameworkHash: frameworkHash,
		Validator:     "0x" + hex.EncodeToString(validatorAddr.Bytes()),
	}
	var (
		proofJSON []byte
		proofHash []byte
		err       error
	)
	if layers == nil {
		// LEGACY(v1)
		proofJSON, err = json.Marshal(env)
		proofHash = serveProofHash(chainIDBig, addrWord(identityAddr), submitterWord,
			agentIDBig, now, deadline, taskHash, packed, fwBytes)
	} else {
		proofJSON, err = json.Marshal(serveProofV2{
			serveProof:   env,
			Version:      2,
			SealedHash:   "0x" + hex.EncodeToString(sealedBytes),
			HarnessHash:  "0x" + hex.EncodeToString(harnessBytes),
			InferenceURL: layers.InferenceURL,
			Model:        layers.Model,
		})
		proofHash = serveProofHashV2(chainIDBig, addrWord(identityAddr), submitterWord,
			agentIDBig, now, deadline, taskHash, packed, fwBytes,
			sealedBytes, harnessBytes, layers.InferenceURL, layers.Model)
	}
	if err != nil {
		return fmt.Errorf("marshal serve-proof: %w", err)
	}
	digest := serveProofDigest(validatorAddr, proofHash)

	privKey, err := crypto.ToECDSA(priv)
	if err != nil {
		return fmt.Errorf("agent priv: %w", err)
	}
	sig, err := crypto.Sign(digest, privKey)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	sig[64] += 27

	w.Header().Set(agentProofHeader,
		"0x"+hex.EncodeToString(sig)+"."+base64.RawURLEncoding.EncodeToString(proofJSON))
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))

	w.WriteHeader(statusCode)
	_, _ = w.Write(body)
	return nil
}

// writeWithoutProof writes body with no serve-proof, and without any
// X-Agent-Proof a caller may have left on w.
func writeWithoutProof(w http.ResponseWriter, body []byte, statusCode int) {
	w.Header().Del(agentProofHeader)
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.WriteHeader(statusCode)
	_, _ = w.Write(body)
}

// serveProofV2Tag opens the v2 ServeProof preimage:
// keccak256("AgentDNA.ServeProof.v2"). The v1 preimage opens with the chain
// id and is 9 words long against v2's 14, so a signature over either never
// verifies as the other.
var serveProofV2Tag = crypto.Keccak256([]byte("AgentDNA.ServeProof.v2"))

// serveProofHashV2 is the inner v2 ServeProof hash (sealed/LAYERS.md §7):
//
//	keccak256(abi.encode(
//	    keccak256("AgentDNA.ServeProof.v2"),
//	    chainId, identityRegistry, submitter, agentId, timestamp, deadline,
//	    taskHash, keccak256(abi.encodePacked(dataHashes)), frameworkHash,
//	    sealedHash, harnessHash,
//	    keccak256(bytes(inferenceURL)), keccak256(bytes(model))))
//
// Every field is a static 32-byte word, so abi.encode is a plain
// concatenation, as for v1. Signed through serveProofDigest like v1.
//
// Consensus-critical, like serveProofHash: the contracts, the SDK, the
// attestor console and verify-agent.sh carry the same function.
func serveProofHashV2(chainID *big.Int, identityRegistry, submitter []byte, agentID *big.Int, timestamp, deadline int64, taskHash, dataHashesPacked, frameworkHash, sealedHash, harnessHash []byte, inferenceURL, model string) []byte {
	return crypto.Keccak256(bytes.Join([][]byte{
		serveProofV2Tag,
		word256(chainID),
		identityRegistry,
		submitter,
		word256(agentID),
		word256(big.NewInt(timestamp)),
		word256(big.NewInt(deadline)),
		taskHash,
		crypto.Keccak256(dataHashesPacked),
		frameworkHash,
		sealedHash,
		harnessHash,
		crypto.Keccak256([]byte(inferenceURL)),
		crypto.Keccak256([]byte(model)),
	}, nil))
}

// serveProofDigest is what agent_seal_priv actually signs (raw, no further
// wrap): EIP-191 version 0x00, "data with intended validator",
//
//	keccak256(0x19 ‖ 0x00 ‖ validator (20 bytes) ‖ proofHash (32 bytes))
//
// matching OpenZeppelin MessageHashUtils.toDataWithIntendedValidatorHash(
// address(this), abi.encodePacked(proofHash)) inside VerifiedFeedbackRegistry,
// whose address(this) is its proxy. This is the FIND-01 fix: the sign socket
// can only produce 0x19 0x45 (personal_sign), 0x19 0x01 (EIP-712) and
// transaction preimages, so no signature the agent can request there is a
// valid ServeProof signature. The legacy toEthSignedMessageHash wrap is
// rejected on chain — never sign it here.
func serveProofDigest(validator common.Address, proofHash []byte) []byte {
	return crypto.Keccak256([]byte{0x19, 0x00}, validator.Bytes(), proofHash)
}

// parseValidator parses the VerifiedFeedbackRegistry (proxy) address a
// serve-proof is bound to. Empty, malformed and the zero address all mean "no
// validator": a proof bound to none would verify nowhere, and the caller takes
// the no-proof path rather than falling back to any other wrap.
func parseValidator(s string) (common.Address, bool) {
	s = strings.TrimSpace(s)
	if !common.IsHexAddress(s) {
		return common.Address{}, false
	}
	a := common.HexToAddress(s)
	return a, a != (common.Address{})
}

// word256 left-pads a non-negative big.Int to a 32-byte big-endian word.
func word256(x *big.Int) []byte {
	out := make([]byte, 32)
	x.FillBytes(out)
	return out
}

// addrWord left-pads a hex address (with or without "0x") into a 32-byte abi
// word, matching Solidity's abi.encode(address). Anything that is not exactly
// a 20-byte hex address — empty, malformed, or an over-long client-supplied
// X-Client-Address — yields the zero word, the sentinel for "no redeemer
// declared". (Parsing it as an integer instead panicked past 32 bytes and
// signed a non-address word for 21–32-byte values, while the envelope echoed
// only the low 20 bytes — an unredeemable proof.)
func addrWord(hexAddr string) []byte {
	out := make([]byte, 32)
	if s := strings.TrimSpace(hexAddr); common.IsHexAddress(s) {
		copy(out[12:], common.HexToAddress(s).Bytes())
	}
	return out
}

// hexToBytes32 parses a "0x"-prefixed 32-byte hex string.
func hexToBytes32(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(b))
	}
	return b, nil
}
