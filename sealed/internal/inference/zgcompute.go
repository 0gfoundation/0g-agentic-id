// Package inference holds framework-agnostic knowledge about inference
// providers — today that means 0g-compute's router: its endpoints, which
// wire format each model speaks, and which env var carries the key.
//
// The split is the same one internal/platform makes for context injection:
//
//   - WHAT the provider offers (endpoints, formats, model metadata) is
//     platform knowledge → this package, once.
//   - HOW a framework is configured to speak to an endpoint (0g-harness's
//     environment, settings.go) is the adapter's job — that part is
//     irreducibly per-framework.
package inference

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"seal-verify/internal/logger"
)

// WireFormat is the API protocol a model endpoint speaks.
type WireFormat string

const (
	WireOpenAI    WireFormat = "openai"
	WireAnthropic WireFormat = "anthropic"
)

// 0g-compute router endpoints, one per wire format. Anthropic clients
// append /v1/messages themselves, so that base carries no /v1.
var (
	ZGOpenAIBaseURL    = DefaultRegistry.providers[ZGComputeProvider].Endpoints[WireOpenAI]
	ZGAnthropicBaseURL = DefaultRegistry.providers[ZGComputeProvider].Endpoints[WireAnthropic]
)

// zgModelsURL is the router's PUBLIC model catalog (no auth). Var so
// tests can point it at a httptest server.
var zgModelsURL = DefaultRegistry.providers[ZGComputeProvider].ModelCatalog

// SetCatalogURLForTest points the catalog at a test server and returns a
// restore func. For adapter tests in other packages (this package's own tests
// can set zgModelsURL directly).
func SetCatalogURLForTest(u string) (restore func()) {
	prev := zgModelsURL
	zgModelsURL = u
	return func() { zgModelsURL = prev }
}

// ModelFacts is what is true about a model regardless of who serves it:
// how much it can emit, how much context it takes, whether it accepts a
// reasoning-effort bound. Every provider needs these applied — a native
// Anthropic model reasons without bound exactly like a routed one does.
//
// Keeping them separate from Endpoint is load-bearing: behind a single
// `provider == "0g-compute"` check, choosing a native provider would skip
// the bound as well as the endpoint wiring.
type ModelFacts struct {
	ContextWindow int
	MaxTokens     int
	// SupportsReasoningEffort reports whether the catalog lists
	// reasoning_effort among the model's supported_parameters. It matters
	// beyond optimization: always-thinking models (glm-5.3) reason WITHOUT
	// BOUND when the parameter is absent — measured live: 23k chars of
	// reasoning over 10 minutes, zero visible reply, stream killed upstream —
	// while reasoning_effort=low converges in ~2.5min with a full reply.
	// False on the heuristic fallback (can't know, and sending the parameter
	// to a model that rejects it is a hard 400).
	SupportsReasoningEffort bool
	// InputModalities are what the catalog says the model accepts
	// (`architecture.input_modalities` on the 0G router: "text", "image",
	// …). Nil means the catalog said nothing: unknown, not text-only.
	InputModalities []string
	// CatalogSourced reports that the limits above came from the live catalog
	// rather than the name heuristic. Callers that PERSIST limits into
	// config must gate on it: a heuristic guess written to disk during a
	// catalog outage looks hand-set forever after and poisons the agent
	// (review P1 — 8192 starves a reasoning model's shared thinking+reply
	// budget into permanently empty replies).
	CatalogSourced bool
}

// Endpoint is the wiring a framework needs ONLY when the platform, rather
// than the framework itself, knows where to send the request. Native
// providers ("anthropic", "openai") ship their own; the 0g router does not
// exist in any framework's built-in table, so we supply it.
type Endpoint struct {
	ProviderID    string
	Format        WireFormat
	BaseURL       string
	Compatibility map[string]any
	// EnvKey is the environment variable the framework's client reads
	// for this wire format (ANTHROPIC_API_KEY / OPENAI_API_KEY). The 0g
	// key itself is format-agnostic; only the variable name differs.
	EnvKey string
	// WebSearch is the web search service this endpoint's key pays for
	// (SearchServices), "" for none (Provider.WebSearch).
	WebSearch string
}

// Route is a resolved routing decision for one model on 0g-compute: both
// halves together, since the router supplies both.
type Route struct {
	ModelFacts
	Endpoint
}

// ZGComputeProvider is the provider name that means "the platform routes
// this, not the framework". Any other value is a framework built-in.
const ZGComputeProvider = "0g-compute"

// Resolve returns what the platform knows about (provider, model).
//
// ModelFacts always comes back and always applies. Endpoint is non-nil only
// for platform-routed providers; for a framework built-in it is nil and the
// framework supplies its own endpoint.
//
// For a native provider the router catalog is still consulted by model id —
// the same model is often listed there — so an effort bound can be applied
// even off-router. A miss simply yields zero facts, which every caller
// already treats as "say nothing extra".
func Resolve(ctx context.Context, provider, model string) (ModelFacts, *Endpoint) {
	if _, registered := DefaultRegistry.providers[provider]; registered {
		facts, ep, _ := DefaultRegistry.Resolve(ctx, provider, model)
		return facts, ep
	}
	route := ResolveZG(ctx, model)
	if provider != ZGComputeProvider {
		return route.ModelFacts, nil
	}
	ep := route.Endpoint
	return route.ModelFacts, &ep
}

// NormalizeEffort maps a requested reasoning-effort level onto the USABLE
// set {low, high}. The wire set glm-5.3 accepts is low/high/max (medium is a
// hard 400) — but max is measured-unusable on the 0g router (see the case
// below), and the catalog declares no per-model level sets, so the platform
// speaks the safe intersection: medium/minimal degrade to low, max to high,
// unknown values normalize to "" (caller treats as unset). Shared by every
// adapter so an owner-supplied level can never reach a wire that kills it.
func NormalizeEffort(effort string) string {
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "low", "medium", "minimal":
		return "low"
	case "high":
		return "high"
	case "max":
		// Allowed at the owner's explicit request, with eyes open: measured
		// twice on the 0g router, glm-5.3 at max reasons past the router's
		// ~600s stream kill even on a trivial prompt (78k chars of reasoning,
		// zero reply). The CLI warns at selection; the platform passes the
		// owner's choice through rather than second-guessing it.
		return "max"
	default:
		return ""
	}
}

// HeuristicOpenAIMaxTokens is the conservative output budget the name
// heuristic assumes for OpenAI-format models when the catalog is unreachable.
// Exported so config healers can recognize it as a machine-written value
// (eligible for healing once the catalog is reachable again) rather than a
// hand-set one.
const HeuristicOpenAIMaxTokens = 8192

// ResolveZG returns the routing decision for a model on 0g-compute.
//
// It consults the router's live catalog (supported_formats +
// context/output limits per model), so newly listed models route
// correctly with zero sealed changes. Preference order when a model
// speaks both formats: OpenAI — it's the broadly compatible path and
// the one adapters have the most compat coverage for. Catalog
// unreachable or model unlisted → name heuristic (claude* is
// Anthropic-native) with conservative limits, and the router's own 400
// remains the final arbiter.
func ResolveZG(ctx context.Context, model string) Route {
	if entry, ok := fetchZGCatalogEntry(ctx, model); ok {
		r := routeForFormats(entry.SupportedFormats, model)
		if entry.ContextLength > 0 {
			r.ContextWindow = entry.ContextLength
		}
		if entry.MaxCompletionTokens > 0 {
			r.MaxTokens = entry.MaxCompletionTokens
		}
		for _, p := range entry.SupportedParameters {
			if p == "reasoning_effort" {
				r.SupportsReasoningEffort = true
				break
			}
		}
		r.InputModalities = entry.inputModalities()
		r.CatalogSourced = true
		return r
	}
	// Fallback heuristic — keep boot working through a catalog outage.
	logger.Logf("inference: 0g catalog unavailable for %q; falling back to name heuristic", model)
	return heuristicRoute(model)
}

// heuristicRoute picks a wire format from the model NAME alone —
// claude* models are Anthropic-native, everything else rides OpenAI —
// with conservative limits. Every path that can't get a usable format
// from the catalog must land here (outage, model unlisted, formats
// field missing/renamed): hardcoding OpenAI on any of them re-creates
// the exact first-inference 400 this resolver exists to prevent.
func heuristicRoute(model string) Route {
	if strings.HasPrefix(strings.ToLower(model), "claude") {
		return anthropicRoute(200000, 64000)
	}
	return openAIRoute(128000, HeuristicOpenAIMaxTokens)
}

func routeForFormats(formats []string, model string) Route {
	hasOpenAI, hasAnthropic := false, false
	for _, f := range formats {
		switch WireFormat(f) {
		case WireOpenAI:
			hasOpenAI = true
		case WireAnthropic:
			hasAnthropic = true
		}
	}
	switch {
	case hasOpenAI:
		return openAIRoute(128000, 8192)
	case hasAnthropic:
		return anthropicRoute(200000, 64000)
	default:
		// Catalog lists the model but with no format we speak — most
		// likely router-side schema drift (supported_formats renamed or
		// omitted). Use the same name heuristic as a catalog outage;
		// the router's own 400 remains the final arbiter.
		logger.Logf("inference: 0g model %q lists no known wire format %v; using name heuristic", model, formats)
		return heuristicRoute(model)
	}
}

func openAIRoute(cw, mt int) Route {
	return Route{
		ModelFacts: ModelFacts{ContextWindow: cw, MaxTokens: mt},
		Endpoint:   Endpoint{Format: WireOpenAI, BaseURL: ZGOpenAIBaseURL, EnvKey: "OPENAI_API_KEY"},
	}
}

func anthropicRoute(cw, mt int) Route {
	return Route{
		ModelFacts: ModelFacts{ContextWindow: cw, MaxTokens: mt},
		Endpoint:   Endpoint{Format: WireAnthropic, BaseURL: ZGAnthropicBaseURL, EnvKey: "ANTHROPIC_API_KEY"},
	}
}

type zgCatalogEntry struct {
	ID                  string   `json:"id"`
	SupportedFormats    []string `json:"supported_formats"`
	ContextLength       int      `json:"context_length"`
	MaxCompletionTokens int      `json:"max_completion_tokens"`
	SupportedParameters []string `json:"supported_parameters"`
	Architecture        *struct {
		InputModalities []string `json:"input_modalities"`
	} `json:"architecture"`
}

// inputModalities is what the entry says the model accepts; nil when it
// carries no architecture.
func (e zgCatalogEntry) inputModalities() []string {
	if e.Architecture == nil || e.Architecture.InputModalities == nil {
		return nil
	}
	return append([]string{}, e.Architecture.InputModalities...)
}

// TakesImages reports whether the catalog lists image input for the model,
// and whether it said anything about the model's input at all.
func (f ModelFacts) TakesImages() (takes, known bool) {
	if f.InputModalities == nil {
		return false, false
	}
	for _, m := range f.InputModalities {
		if m == "image" {
			return true, true
		}
	}
	return false, true
}

func fetchZGCatalogEntry(ctx context.Context, model string) (zgCatalogEntry, bool) {
	entries, ok := catalogNow(ctx)
	if !ok {
		return zgCatalogEntry{}, false
	}
	for _, e := range entries {
		if e.ID == model {
			return e, true
		}
	}
	return zgCatalogEntry{}, false
}

type catalogRun struct {
	url     string
	started time.Time
	done    chan struct{}
	entries []zgCatalogEntry
	ok      bool
}

const catalogStaysFresh = time.Minute

var catalogAhead atomic.Pointer[catalogRun]

func FetchCatalogAhead(ctx context.Context) {
	run := &catalogRun{url: zgModelsURL, started: time.Now(), done: make(chan struct{})}
	catalogAhead.Store(run)
	go func() {
		defer close(run.done)
		run.entries, run.ok = readCatalog(ctx, run.url)
	}()
}

func catalogNow(ctx context.Context) ([]zgCatalogEntry, bool) {
	if run := catalogAhead.Load(); run != nil && run.url == zgModelsURL && time.Since(run.started) < catalogStaysFresh {
		select {
		case <-run.done:
			if run.ok {
				return run.entries, true
			}
		case <-ctx.Done():
			return nil, false
		}
	}
	return readCatalog(ctx, zgModelsURL)
}

func readCatalog(ctx context.Context, url string) ([]zgCatalogEntry, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var payload struct {
		Data []zgCatalogEntry `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, false
	}
	return payload.Data, true
}
