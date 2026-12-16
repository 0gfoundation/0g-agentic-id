package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"seal-verify/internal/credentials"
	"seal-verify/internal/inference"
	"seal-verify/internal/settings"
)

// modelKeys chooses the model (inference) key for a settings document: the
// owner's key for its provider from the credential set (cred set model),
// else the key handed over at create/reset. With no provider in the
// settings, a set holding a key for exactly one provider means that one.
type modelKeys struct {
	// LEGACY(model-key): the key handed over at create/reset, for clients
	// that send only that (internal/secretenv); source "deploy".
	boot  inference.ProviderCredential
	store modelKeySource // nil when credentials are off
	// loadPinned reads the registry version a key is bound to.
	loadPinned func(ctx context.Context, c inference.ProviderCredential) (*inference.Registry, error)

	mu     sync.Mutex
	pinned map[string]*inference.Registry
}

// modelKeySource is the credential store's side of it.
type modelKeySource interface {
	ModelKey(provider string) (credentials.ModelKey, bool)
	ModelProviders() []string
}

// modelChoice is a document with the key it runs on.
type modelChoice struct {
	doc        settings.Doc // the provider filled in when it was implied
	credential inference.ProviderCredential
	source     string // "credentials", "deploy" (LEGACY(model-key)) or "none"
	valueHash  string
	holder     string
	issue      string
	// deployProvider is the create/reset key's provider when it is usable.
	// LEGACY(model-key).
	deployProvider string
}

func (m *modelKeys) choose(doc settings.Doc) modelChoice {
	c := m.chooseKey(doc)
	if m.boot.APIKey != "" && !m.boot.Invalid { // LEGACY(model-key)
		c.deployProvider = m.boot.Provider
	}
	return c
}

func (m *modelKeys) chooseKey(doc settings.Doc) modelChoice {
	if m.store != nil {
		eff := doc
		var issue string
		if eff.Provider == "" {
			switch providers := m.store.ModelProviders(); len(providers) {
			case 0:
			case 1:
				eff.Provider = providers[0]
			default:
				issue = fmt.Sprintf("the settings name no provider and the credential set holds model keys for %s: choose one with settings provider=…", strings.Join(providers, ", "))
			}
		}
		if eff.Provider != "" {
			if k, ok := m.store.ModelKey(eff.Provider); ok {
				return modelChoice{doc: eff, source: "credentials", valueHash: k.ValueHash, holder: strings.ToLower(k.Holder.Hex()), credential: inference.ProviderCredential{
					Provider: k.Provider, APIKey: string(k.Value), RouteHash: k.RouteHash, Registry: k.Registry, Bound: true}}
			}
		}
		if issue != "" {
			return modelChoice{doc: doc, credential: m.boot, source: "none", issue: issue}
		}
	}
	// LEGACY(model-key): no key in the set: the one handed over at
	// create/reset. Without it, a choice with no credential and source "none".
	source := "deploy"
	// A document with no provider is given no key (settings.ResolveForRegistry).
	if doc.Provider == "" || m.boot.APIKey == "" {
		source = "none"
	}
	return modelChoice{doc: doc, credential: m.boot, source: source}
}

// resolve resolves the choice against the registry its key is bound to.
func (m *modelKeys) resolve(ctx context.Context, c modelChoice) (settings.Resolved, error) {
	registry := inference.DefaultRegistry
	if c.credential.RouteHash != "" {
		var err error
		if registry, err = m.registry(ctx, c.credential); err != nil {
			err = fmt.Errorf("load provider registry: %w", err)
			// A registry the attestor could not serve (unreachable, an
			// error status, a timeout) is outside this version; a route the
			// key no longer authorizes is the owner's to fix.
			if !isOwnerSide(err) {
				err = transient(err)
			}
			return settings.Resolved{}, err
		}
	}
	return settings.ResolveForRegistry(ctx, c.doc, c.credential, registry)
}

// registry reads the pinned registry once per binding.
func (m *modelKeys) registry(ctx context.Context, c inference.ProviderCredential) (*inference.Registry, error) {
	key := c.Provider + "\n" + c.RouteHash
	if c.Registry != nil {
		key += fmt.Sprintf("\n%d\n%s", c.Registry.Version, c.Registry.Digest)
	}
	m.mu.Lock()
	r := m.pinned[key]
	m.mu.Unlock()
	if r != nil {
		return r, nil
	}
	if m.loadPinned == nil {
		return nil, fmt.Errorf("dynamic provider registry requires chain bootstrap")
	}
	r, err := m.loadPinned(ctx, c)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.pinned == nil {
		m.pinned = map[string]*inference.Registry{}
	}
	m.pinned[key] = r
	m.mu.Unlock()
	return r, nil
}

// inUse is what the owner reads about the choice.
func (c modelChoice) inUse() credentials.ModelInUse {
	return credentials.ModelInUse{Provider: c.doc.Provider, Source: c.source, ValueHash: c.valueHash, Issue: c.issue, DeployProvider: c.deployProvider, Holder: c.holder}
}

// sameRoute reports whether a and b differ in the key alone: the same
// provider at the same registry binding, so the same endpoint and facts.
func sameRoute(a, b inference.ProviderCredential) bool {
	if a.Provider != b.Provider || a.RouteHash != b.RouteHash || (a.Registry == nil) != (b.Registry == nil) {
		return false
	}
	return a.Registry == nil || *a.Registry == *b.Registry
}

// modelApply is what applying a pushed model key needs from the running
// sealed (startAgent).
type modelApply struct {
	keys    *modelKeys
	current func() settings.Doc
	applied func() modelChoice
	// setApplied records what the framework runs on (render records it too).
	setApplied func(modelChoice)
	// render renders the framework's settings and records the choice; what
	// the owner reads as in use changes once the framework runs on it (the
	// manager's OnRecovered, or setInUse after a swap in place).
	render func(ctx context.Context, c modelChoice, resolved settings.Resolved) error
	// swap replaces the key sealed holds for the framework on host; false
	// when it holds none there.
	swap func(host string, value []byte) bool
	// reload restarts the framework on the current choice (its PreStart
	// renders it); while that cannot be rendered, the framework stays stopped.
	reload func(ctx context.Context) error
	// busy reports a framework (re)start under way; failed, a framework
	// the supervisor gave up on.
	busy     func() bool
	failed   func() bool
	setInUse func(credentials.ModelInUse)
}

// stoppedChoice is what the framework runs on after apply stopped it.
var stoppedChoice = modelChoice{source: "stopped"}

// apply makes the key the settings now choose the one in use: in place
// when sealed holds it for the framework and only the key changed,
// otherwise by restarting the framework on it. A key that cannot be used
// stops the framework rather than leave it on a key the owner's state no
// longer chooses. It returns what it did: "unchanged", "deferred" (a
// (re)start is under way, or may have been: look again shortly),
// "in_place", "restarted", "restart_failed" (the key rendered, the
// framework did not start) or "stopped" (the key cannot be used).
func (a modelApply) apply(ctx context.Context) string {
	choice := a.keys.choose(a.current())
	prev := a.applied()
	same := choice.source == prev.source && choice.holder == prev.holder && choice.issue == prev.issue && choice.doc.Provider == prev.doc.Provider &&
		choice.credential.APIKey == prev.credential.APIKey && sameRoute(choice.credential, prev.credential)
	// A (re)start under way renders what it read before this change, and a
	// reload asked for meanwhile is skipped; even with the choice rendered,
	// it may yet give up. Look again once it is done.
	if a.busy() {
		return "deferred"
	}
	// A choice rendered is not a framework running: one the supervisor gave
	// up on (a restart that failed after the key changed) is started again.
	if same && !a.failed() {
		return "unchanged"
	}
	if same {
		if err := a.reload(ctx); err != nil {
			return a.restartFailed(choice, err)
		}
		return "restarted"
	}
	resolved, err := a.keys.resolve(ctx, choice)
	if err == nil {
		inPlace := choice.doc.Provider == prev.doc.Provider && sameRoute(choice.credential, prev.credential) && resolved.Endpoint != nil
		if err = a.render(ctx, choice, resolved); err == nil {
			if inPlace && a.swap(endpointHost(resolved.Endpoint), []byte(resolved.APIKey)) {
				a.setInUse(choice.inUse())
				return "in_place"
			}
		} else {
			err = fmt.Errorf("render: %w", err)
		}
	}
	// The restart renders the current choice again: a passing failure
	// clears, otherwise the framework stays stopped.
	rerr := a.reload(ctx)
	switch {
	case rerr == nil && err == nil:
		return "restarted"
	case rerr == nil:
		// The choice failed here yet the restart passed: the failure was
		// passing, or the reload was skipped for a (re)start that began
		// meanwhile. Look again once that is done.
		return "deferred"
	case err == nil:
		// The key rendered; the framework did not start for another reason.
		return a.restartFailed(choice, rerr)
	}
	a.setApplied(stoppedChoice)
	a.setInUse(credentials.ModelInUse{Provider: choice.doc.Provider, Source: "none",
		Issue: "the model key the settings choose cannot be used (" + err.Error() + "); the framework is stopped until it can"})
	return "stopped"
}

// restartFailed records a framework that did not start on a choice that
// rendered: not the key's fault, and tried again.
func (a modelApply) restartFailed(choice modelChoice, err error) string {
	a.setApplied(stoppedChoice)
	in := choice.inUse()
	in.Issue = "the framework did not restart on this key: " + err.Error()
	a.setInUse(in)
	return "restart_failed"
}

func endpointHost(ep *inference.Endpoint) string {
	u, err := url.Parse(ep.BaseURL)
	if err != nil {
		return ""
	}
	return u.Host
}
