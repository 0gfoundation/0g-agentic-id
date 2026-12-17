package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/net/publicsuffix"

	"seal-verify/internal/credproxy"
)

// BrowserSpec makes an entry a web login: the agent's browser keeps its
// login to these sites here (their cookies, and the localStorage of their
// pages), so a restart or a new sandbox starts logged in. The entry has no
// value in the owner's credential set: the login is saved by the browser
// (after the agent logged in itself, or after the owner logged in on the
// browser's standby page, StartLogin), or sent by the owner from a browser
// on their own computer, sealed to this agent (PutBrowserLogin); it is
// written back like an MCP login.
//
// The login state is the agent's: the browser holds the cookies anyway, so
// the entry is revealed to the harness without asking (Reveal), never goes
// to the proxy, and is not scrubbed from responses.
type BrowserSpec struct {
	Sites []string `json:"sites"`
}

// UseBrowser is a web login entry's use. The proxy knows no such use, and a
// web login has no value hash, so an image from before web logins skips it.
const UseBrowser credproxy.Use = "browser"

const (
	maxBrowserSites = 8
	// browserLoginTTL bounds an owner login on the standby page: the
	// browser's hand-off lasts 20 minutes.
	browserLoginTTL = 30 * time.Minute
	// browserAnswerWait is how long StartLogin waits for the browser to
	// answer with its standby link.
	browserAnswerWait = 20 * time.Second
	maxClearedHosts   = 16
	// browserStandbyPath is where the browser serves its standby page; the
	// link it answers an owner login with must be that page, not another
	// path on the agent's address.
	browserStandbyPath = "/api/browser-live"
)

// browserState is a web login entry's value: sealed to agentSeal and
// written back, so a restart keeps the login.
type browserState struct {
	V       int    `json:"v"`
	Type    string `json:"type"` // "browser_login"
	SavedAt int64  `json:"saved_at"`
	// By is who sealed saw log in: "owner" for a save that ends a login
	// the owner started (on the standby page, or from their own browser),
	// "agent" otherwise.
	By    string          `json:"by"`
	State json.RawMessage `json:"state"`
	// RenewedAt is when the browser last renewed the login as the site
	// changed it (RenewBrowser); SavedAt and By stay those of the login.
	RenewedAt int64 `json:"renewed_at,omitempty"`
}

// browserLoggedOut is what a disconnected web login is written back as.
var browserLoggedOut = []byte(`{"v":1,"type":"browser_logout"}`)

func parseBrowserState(b []byte) (*browserState, bool) {
	var st browserState
	if json.Unmarshal(b, &st) != nil || st.V != 1 || st.Type != "browser_login" || len(st.State) == 0 {
		return nil, false
	}
	return &st, true
}

// browserLogin is a login the owner started on the browser's standby page
// and has not finished.
type browserLogin struct {
	id, name, binding string
	holder            common.Address
	gen               uint64
	expires           time.Time
	answer            chan string // the browser's standby link ("" when it could not hand itself over)
	answered          bool
	ended             string // why it could not, when it answered so
}

// normalizeSite returns a site as a web login names it: a lower-case DNS
// name of two labels or more, with no scheme, port, path or wildcard.
func normalizeSite(s string) (string, bool) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if h == "" || len(h) > 253 || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return "", false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", false
			}
		}
	}
	return h, true
}

// siteCovers reports whether host is one of sites or under one of them.
func siteCovers(sites []string, host string) bool {
	h := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(host), "."), ".")
	for _, s := range sites {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}

// cookieCovers reports whether a cookie of domain (a leading dot for a
// domain cookie) is one the browser sends to one of sites: a cookie of a
// site or of a host under it, or a domain cookie of a parent of a site (a
// login kept on .slack.com for app.slack.com), never of a public suffix
// (.com, .co.uk, .github.io: a browser keeps none there, and a state the
// agent hands in must not either).
func cookieCovers(sites []string, domain string) bool {
	h := strings.TrimSuffix(strings.ToLower(domain), ".")
	if siteCovers(sites, h) {
		return true
	}
	if !strings.HasPrefix(h, ".") || !strings.Contains(h[1:], ".") {
		return false
	}
	if ps, _ := publicsuffix.PublicSuffix(h[1:]); ps == h[1:] {
		return false
	}
	for _, s := range sites {
		if strings.HasSuffix(s, h) {
			return true
		}
	}
	return false
}

// checkBrowserEntry checks a web login definition: its sites and nothing
// the proxy would act on. The login lives in writebacks, so it must allow
// them.
func checkBrowserEntry(d *Definition) error {
	b := d.Browser
	if len(b.Sites) == 0 || len(b.Sites) > maxBrowserSites {
		return fmt.Errorf("a web login names 1 to %d sites", maxBrowserSites)
	}
	seen := map[string]bool{}
	for _, s := range b.Sites {
		n, ok := normalizeSite(s)
		if !ok || n != s || seen[s] {
			return fmt.Errorf("a web login's site %q is not a lower-case domain name listed once", s)
		}
		seen[s] = true
	}
	if d.Use != UseBrowser || !d.Writeback {
		return errors.New("a web login has use browser and writeback")
	}
	if len(d.Hosts) > 0 || len(d.Positions) > 0 || d.ValueHash != "" || d.AllowReveal ||
		d.TokenRequest != nil || d.Signer != nil || d.MCP != nil || d.Inference != nil {
		return errors.New("a web login carries only its sites, a description and an expiry")
	}
	return nil
}

// checkBrowserState checks a login state as the browser saves it
// (Playwright's storage state): cookies of the entry's sites, each one a
// browser would take, and the localStorage of their https pages, nothing
// else.
func checkBrowserState(sites []string, raw json.RawMessage) error {
	var st struct {
		Cookies []struct {
			Name     string   `json:"name"`
			Value    string   `json:"value"`
			Domain   string   `json:"domain"`
			Path     string   `json:"path"`
			Expires  *float64 `json:"expires"`
			Secure   bool     `json:"secure"`
			SameSite string   `json:"sameSite"`
		} `json:"cookies"`
		Origins []struct {
			Origin       string `json:"origin"`
			LocalStorage []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"localStorage"`
		} `json:"origins"`
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || json.Unmarshal(raw, &st) != nil {
		return errors.New("the login state is not a browser storage state")
	}
	for k := range top {
		if k != "cookies" && k != "origins" {
			return fmt.Errorf("the login state holds %q; it holds cookies and origins only", k)
		}
	}
	// Go reads a field whatever the case of its key, the browser's
	// JavaScript only as spelled: what is checked here must be what the
	// browser installs.
	var shape struct {
		Cookies []map[string]json.RawMessage `json:"cookies"`
		Origins []map[string]json.RawMessage `json:"origins"`
	}
	if json.Unmarshal(raw, &shape) != nil {
		return errors.New("the login state is not a browser storage state")
	}
	for _, c := range shape.Cookies {
		if err := spelled(c, "name", "value", "domain", "path", "expires", "secure", "sameSite"); err != nil {
			return err
		}
	}
	for _, o := range shape.Origins {
		if err := spelled(o, "origin", "localStorage"); err != nil {
			return err
		}
		var items []map[string]json.RawMessage
		if ls, ok := o["localStorage"]; ok && json.Unmarshal(ls, &items) == nil {
			for _, it := range items {
				if err := spelled(it, "name", "value"); err != nil {
					return err
				}
			}
		}
	}
	if len(st.Cookies) == 0 && len(st.Origins) == 0 {
		return errors.New("the login state is empty")
	}
	for _, c := range st.Cookies {
		if err := checkCookie(sites, c.Name, c.Value, c.Domain, c.Path, c.Secure, c.SameSite); err != nil {
			return err
		}
	}
	for _, o := range st.Origins {
		u, err := url.Parse(o.Origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.User != nil || !siteCovers(sites, u.Hostname()) {
			return fmt.Errorf("localStorage of %q is not one of this login's sites", o.Origin)
		}
	}
	return nil
}

// spelled refuses an object holding a key that a case-insensitive reader
// takes for one of fields but that is not spelled so.
func spelled(obj map[string]json.RawMessage, fields ...string) error {
	for k := range obj {
		for _, f := range fields {
			if k != f && strings.EqualFold(k, f) {
				return fmt.Errorf("the login state holds %q where %q is meant", k, f)
			}
		}
	}
	return nil
}

// checkCookie checks one cookie of a login state: its domain a host name
// of the login's sites (a leading dot for a domain cookie), and name, value,
// path and attributes as a browser takes them, so that the browser can put
// every saved cookie back.
func checkCookie(sites []string, name, value, domain, path string, secure bool, sameSite string) error {
	host := strings.TrimPrefix(domain, ".")
	if n, ok := normalizeSite(host); !ok || n != host || !cookieCovers(sites, domain) {
		return fmt.Errorf("a cookie for %q is not one of this login's sites", domain)
	}
	switch {
	case name == "" || hasControl(name) || strings.ContainsAny(name, ";="):
		return fmt.Errorf("a cookie of %s has no name a browser takes", host)
	case hasControl(value) || strings.Contains(value, ";"):
		return fmt.Errorf("the cookie %s of %s has a value a browser does not take", name, host)
	case path != "" && (!strings.HasPrefix(path, "/") || hasControl(path) || strings.Contains(path, ";")):
		return fmt.Errorf("the cookie %s of %s has a path a browser does not take", name, host)
	case sameSite != "" && sameSite != "Strict" && sameSite != "Lax" && sameSite != "None":
		return fmt.Errorf("the cookie %s of %s has sameSite %q", name, host, sameSite)
	case sameSite == "None" && !secure:
		return fmt.Errorf("the cookie %s of %s is SameSite=None and not Secure", name, host)
	case strings.HasPrefix(name, "__Secure-") && !secure:
		return fmt.Errorf("the cookie %s of %s is not Secure", name, host)
	case strings.HasPrefix(name, "__Host-") && (!secure || strings.HasPrefix(domain, ".") || path != "/"):
		return fmt.Errorf("the cookie %s of %s is not Secure, for its host only, on path /", name, host)
	}
	return nil
}

// marshalValue encodes a web login's value as the browser measured it:
// without escaping <, > and & (Go's default makes each six bytes).
// writebackBudget bounds the writebacks of an agent together, sealed and
// base64-encoded as they are sent: each rides every /provision answer, which
// the attestor sends encoded once more and sealed reads up to 1 MiB
// (provision.maxResponseBytes). Over it every later boot would fail, so a
// save that would pass it is refused.
const writebackBudget = 384 << 10

// writebackTotal is what the writeback entries' values take sealed
// (sealedLen), name holding value.
func (s *Store) writebackTotal(holder common.Address, name string, value []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := sealedLen(common.Address{}, s.env.SealID, s.env.Domain.ChainID, name, value)
	for h, hs := range s.sets {
		for n, def := range hs.defs {
			if h == holder && n == name || def == nil || !def.Writeback {
				continue
			}
			if v, ok := hs.values[n]; ok && len(v) > 0 {
				total += sealedLen(common.Address{}, s.env.SealID, s.env.Domain.ChainID, n, v)
			}
		}
	}
	return total
}

func marshalValue(v browserState) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// browserBinding is what a web login stands for: its sites. A login saved
// for one set of sites ends when the owner names others.
func browserBinding(b *BrowserSpec) string {
	sites := append([]string(nil), b.Sites...)
	sort.Strings(sites)
	return "browser:" + crypto.Keccak256Hash([]byte("browser\n"+strings.Join(sites, "\n"))).Hex()
}

// startBrowserLogin asks the agent's browser to hand itself to the owner
// for a login to name's sites, and returns the standby link the owner
// opens: the browser answers through BrowserHandoff. origin is this agent's
// public origin; the link must be on it.
func (s *Store) startBrowserLogin(ctx context.Context, viewer common.Address, name, origin string) (string, error) {
	s.mu.Lock()
	def := s.defs[name]
	if def == nil || def.Browser == nil {
		s.mu.Unlock()
		return "", loginErr("no login entry named %q", name)
	}
	if def.holder != s.owner || def.holder != viewer {
		s.mu.Unlock()
		return "", errHolderChanged
	}
	if def.ExpiresAt > 0 && s.now().Unix() > def.ExpiresAt {
		s.mu.Unlock()
		return "", loginErr("the web login %q has expired", name)
	}
	// Expired logins go now; an earlier one of this entry only once the
	// browser hands itself over for this one (it answers busy while that
	// one is still on its standby page, and its Done must still save).
	now := s.now()
	for id, a := range s.browserLogins {
		if now.After(a.expires) {
			delete(s.browserLogins, id)
		}
	}
	a := &browserLogin{id: newID(), name: name, binding: def.Binding(), holder: def.holder, gen: s.gen, expires: now.Add(browserLoginTTL), answer: make(chan string, 1)}
	s.browserLogins[a.id] = a
	s.browserOrigin = origin
	delete(s.loginEnds, name)
	s.events.add(Event{Type: "browser_login", Name: name, Login: a.id, Sites: append([]string(nil), def.Browser.Sites...)})
	s.mu.Unlock()
	t := time.NewTimer(browserAnswerWait)
	defer t.Stop()
	select {
	case u := <-a.answer:
		if u == "" {
			return "", loginErr("the agent's browser cannot hand itself over now (%s); try again in a while", a.ended)
		}
		s.mu.Lock()
		for id, o := range s.browserLogins {
			if o.name == name && id != a.id {
				delete(s.browserLogins, id)
			}
		}
		s.mu.Unlock()
		s.audit("login", name, "", "the owner's login started on the browser's standby page")
		return u, nil
	case <-t.C:
	case <-ctx.Done():
	}
	s.mu.Lock()
	if s.browserLogins[a.id] == a && !a.answered {
		delete(s.browserLogins, a.id)
	}
	s.mu.Unlock()
	return "", loginErr("the agent's browser did not answer: it is not running (the owner turns it on in the agent's settings, others.mcpServers), or it is busy; try again")
}

// BrowserHandoff is the browser's answer to an owner login: the standby
// link (url), or how the hand-off ended without a save (ended).
func (s *Store) BrowserHandoff(id, link, ended string) *credproxy.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.browserLogins[id]
	if a == nil || s.now().After(a.expires) || a.gen != s.gen {
		return &credproxy.Error{Status: http.StatusNotFound, Code: "unknown_login", Message: "no owner login is waiting with that id"}
	}
	if ended != "" {
		if len(ended) > 32 || hasControl(ended) {
			return &credproxy.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "ended is a short word"}
		}
		delete(s.browserLogins, id)
		if !a.answered {
			// Before its link: StartLogin tells the owner at once.
			a.answered, a.ended = true, ended
			a.answer <- ""
			return nil
		}
		s.loginEnds[a.name] = ended
		s.addAudit(AuditRecord{Time: s.now(), Op: "login", Names: []string{a.name}, Result: "the browser says the owner's login ended without a save: " + ended})
		return nil
	}
	if a.answered {
		return &credproxy.Error{Status: http.StatusConflict, Code: "answered", Message: "this login already has its link"}
	}
	// The owner opens this link to type a password: it must be the
	// browser's standby page on this agent's own address, never another
	// page there or an address the harness picked elsewhere.
	u, err := url.Parse(link)
	if err != nil || len(link) > maxURLParam || hasControl(link) || u.User != nil || s.browserOrigin == "" ||
		!strings.EqualFold(u.Scheme+"://"+u.Host, s.browserOrigin) || u.Path != browserStandbyPath {
		return &credproxy.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "the link must be the standby page (" + browserStandbyPath + ") on this agent's public address"}
	}
	a.answered = true
	a.answer <- link
	return nil
}

// SaveBrowser keeps the browser's login state for the web login name and
// writes it back, so the next boot starts logged in. login, when it names
// the owner login the browser was answering, marks the save as the owner's.
// cleared lists the other sites whose cookies the browser cleared after the
// owner's login (an identity provider's, say), for the owner's log.
func (s *Store) SaveBrowser(ctx context.Context, name string, state json.RawMessage, login string, cleared []string) (*EntryInfo, *credproxy.Error) {
	if err := s.ensureOwner(ctx); err != nil {
		return nil, err
	}
	return s.saveBrowser(ctx, name, state, browserSaved, 0, func(gen uint64) (bool, func(), *credproxy.Error) {
		if login == "" {
			return false, nil, nil
		}
		// A save naming an owner login that is over (ended, expired, or for
		// another entry) is refused, not kept as the agent's. The login ends
		// once the save is kept: a refused one (too large) can be saved again.
		if a := s.browserLogins[login]; a != nil && a.name == name && a.gen == gen && s.holders[name] == a.holder && !s.now().After(a.expires) {
			return true, func() { delete(s.browserLogins, login) }, nil
		}
		return false, nil, &credproxy.Error{Status: http.StatusConflict, Code: "login_over", Message: "that owner login is over; nothing saved"}
	}, cleared)
}

// RenewBrowser keeps the login a web login already holds as the site has
// changed it since (a rotated token, a renewed session): the browser sends
// it by itself, so that a restart does not bring back what the site has
// since replaced. It is no new login: when and by whom it was logged in
// stay, RenewedAt says it was renewed, and an entry with no login saved yet
// gets none. base is the saved_at of the login the browser renewed: a renew
// that a newer login (a save, the owner's) overtook is refused.
func (s *Store) RenewBrowser(ctx context.Context, name string, state json.RawMessage, base int64) (*EntryInfo, *credproxy.Error) {
	if err := s.ensureOwner(ctx); err != nil {
		return nil, err
	}
	return s.saveBrowser(ctx, name, state, browserRenewed, base, func(uint64) (bool, func(), *credproxy.Error) { return false, nil, nil }, nil)
}

// PutBrowserLogin keeps the owner's own login to a web login's sites, made
// in a browser on the owner's computer (cred connect) and sent through the
// owner-signed route: sealed is the owner's state, sealed to this agent for
// this entry in a credential value's envelope, so it is read only here. It is
// checked and saved as the owner's like a save that ends an owner login; the
// owner login waiting for the entry, if any, ends with it, and the browser
// installs it ("browser_saved").
func (s *Store) PutBrowserLogin(ctx context.Context, name string, sealed []byte) (*EntryInfo, error) {
	return s.PutBrowserLoginAs(ctx, common.Address{}, name, sealed)
}

func (s *Store) PutBrowserLoginAs(ctx context.Context, viewer common.Address, name string, sealed []byte) (*EntryInfo, error) {
	if err := s.ensureOwner(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	owner := s.owner
	if viewer == (common.Address{}) {
		viewer = owner
	}
	s.mu.Unlock()
	if viewer != owner {
		return nil, &credproxy.Error{Status: http.StatusNotFound, Code: "unknown_entry", Message: "no web login named " + name + " among the signer's entries: a web login is the owner's"}
	}
	pt, err := openValue(sealed, name, owner, Check{Domain: s.env.Domain, SealID: s.env.SealID, Owner: owner, AgentSealPriv: s.env.AgentSealPriv})
	if err != nil {
		return nil, &credproxy.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "the login is not this holder's, sealed to this agent for " + name + ": " + err.Error()}
	}
	info, cerr := s.saveBrowser(ctx, name, json.RawMessage(pt), browserPushed, 0, func(gen uint64) (bool, func(), *credproxy.Error) {
		if s.owner != viewer {
			return false, nil, &credproxy.Error{Status: http.StatusConflict, Code: "changed", Message: errHolderChanged.Error()}
		}
		return true, nil, nil
	}, nil)
	if cerr != nil {
		return nil, cerr
	}
	return info, nil
}

// How a web login's state comes to sealed.
type browserSaveKind int

const (
	browserSaved   browserSaveKind = iota // the browser saves a login (the agent's, or the end of an owner login)
	browserPushed                         // the owner sends one from their own browser
	browserRenewed                        // the browser keeps a saved login up to date
)

// saveBrowser checks state for the web login name and keeps it. byOwner,
// called under s.mu with the store's generation, says whether the save is
// the owner's (or refuses it). A pushed login ends the owner login waiting
// for the entry and the browser installs it; a renewed one (of the login
// saved at base) keeps when and by whom it was logged in, and needs that
// login saved still.
func (s *Store) saveBrowser(ctx context.Context, name string, state json.RawMessage, kind browserSaveKind, base int64, byOwner func(gen uint64) (bool, func(), *credproxy.Error), cleared []string) (*EntryInfo, *credproxy.Error) {
	pushed := kind == browserPushed
	// Only a defined entry gets a lock: names the owner never defined
	// leave nothing behind.
	s.mu.Lock()
	defined := s.defs[name] != nil
	s.mu.Unlock()
	if defined {
		lock := s.lockFor(name)
		lock.Lock()
		defer lock.Unlock()
	}
	s.mu.Lock()
	def, gen := s.defs[name], s.gen
	if def == nil {
		s.mu.Unlock()
		return nil, &credproxy.Error{Status: http.StatusNotFound, Code: "unknown_entry", Message: "no web login named " + name + ": ask your owner for one (a request to add it, with the site)"}
	}
	if def.Browser == nil {
		s.mu.Unlock()
		return nil, &credproxy.Error{Status: http.StatusForbidden, Code: "not_allowed", Message: "credential " + name + " is not a web login"}
	}
	if def.holder != s.owner {
		s.mu.Unlock()
		return nil, &credproxy.Error{Status: http.StatusConflict, Code: "changed", Message: errHolderChanged.Error()}
	}
	if def.ExpiresAt > 0 && s.now().Unix() > def.ExpiresAt {
		s.mu.Unlock()
		return nil, &credproxy.Error{Status: http.StatusGone, Code: "expired", Message: "the web login " + name + " has expired"}
	}
	sites := def.Browser.Sites
	s.mu.Unlock()
	if err := checkBrowserState(sites, state); err != nil {
		return nil, &credproxy.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: err.Error()}
	}
	s.mu.Lock()
	by := "agent"
	owners, consume, cerr := byOwner(gen)
	if cerr != nil {
		s.mu.Unlock()
		return nil, cerr
	}
	if owners {
		by = "owner"
	}
	savedAt, renewedAt := s.now().Unix(), int64(0)
	// A new login is always later than the one it replaces, by a second at
	// least: a renew names the login it renewed by its saved_at.
	if prev, ok := parseBrowserState(s.values[name]); ok && kind != browserRenewed && savedAt <= prev.SavedAt {
		savedAt = prev.SavedAt + 1
	}
	if kind == browserRenewed {
		prev, ok := parseBrowserState(s.values[name])
		if !ok {
			s.mu.Unlock()
			return nil, &credproxy.Error{Status: http.StatusConflict, Code: "no_login", Message: "the web login " + name + " holds no login to renew: save one first"}
		}
		if prev.SavedAt != base {
			s.mu.Unlock()
			return nil, &credproxy.Error{Status: http.StatusConflict, Code: "changed", Message: "the web login " + name + " holds a newer login than the one renewed"}
		}
		by, savedAt, renewedAt = prev.By, prev.SavedAt, s.now().Unix()
	}
	// The owner login waiting for this entry ends with the owner's own push,
	// once it is kept.
	var logins []string
	if pushed {
		for id, a := range s.browserLogins {
			if a.name == name && a.gen == gen {
				logins = append(logins, id)
			}
		}
	}
	login := ""
	if len(logins) > 0 {
		login = logins[0]
	}
	s.mu.Unlock()
	value := marshalValue(browserState{V: 1, Type: "browser_login", SavedAt: savedAt, By: by, State: state, RenewedAt: renewedAt})
	if len(value) > credproxy.MaxValueLen {
		return nil, &credproxy.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large",
			Message: fmt.Sprintf("the login state is %d bytes saved, over the %d sealed keeps: keep fewer localStorage items", len(value), credproxy.MaxValueLen)}
	}
	if total := s.writebackTotal(def.holder, name, value); total > writebackBudget {
		return nil, &credproxy.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large",
			Message: fmt.Sprintf("the saved logins would take %d bytes sealed together, over the %d every boot can carry: keep fewer localStorage items, or ask your owner to disconnect a web login", total, writebackBudget)}
	}
	applied, had := s.rotate(ctx, def, gen, value)
	if !applied {
		return nil, &credproxy.Error{Status: http.StatusConflict, Code: "changed", Message: "the entry changed while the login was saved; save it again"}
	}
	s.mu.Lock()
	if consume != nil {
		consume()
	}
	for _, id := range logins {
		delete(s.browserLogins, id)
	}
	s.mu.Unlock()
	result := "saved after the owner's login"
	switch {
	case pushed:
		result = "saved from the owner's own browser"
	case kind == browserRenewed:
		result = "renewed by the agent's browser: the site changed its login"
	case by == "agent":
		result = "saved by the agent"
	}
	if hosts := cleanHosts(cleared); len(hosts) > 0 {
		result += "; the browser cleared other sites' cookies set during the login: " + strings.Join(hosts, ", ")
	}
	if kind == browserRenewed {
		// The browser renews as often as the site rotates: counted, not listed each time.
		s.auditRepeat("login", name, "", result)
	} else {
		s.audit("login", name, "", result)
	}
	s.mu.Lock()
	if !had {
		s.events.add(Event{Type: "entry_added", Name: name})
	}
	if pushed {
		s.events.add(Event{Type: "browser_saved", Name: name, Login: login, Sites: append([]string(nil), sites...)})
	}
	delete(s.loginEnds, name)
	info := s.infoLocked(name)
	s.mu.Unlock()
	return info, nil
}

// cleanHosts keeps the host names of cleared, bounded, for the audit log.
func cleanHosts(cleared []string) []string {
	var out []string
	for _, h := range cleared {
		if len(out) == maxClearedHosts {
			out = append(out, "…")
			break
		}
		h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), ".")
		if len(h) == 0 || len(h) > maxAuditHost || !utf8.ValidString(h) || hasControl(h) || strings.ContainsAny(h, " ,") {
			continue
		}
		out = append(out, h)
	}
	return out
}

// disconnectBrowser forgets a web login and writes that back. The site's
// session itself is not ended: that is the site's to do.
func (s *Store) disconnectBrowser(ctx context.Context, name string, def *Definition, raw []byte, gen uint64) (string, error) {
	note := "the agent's browser forgets the login; the session at the site is not ended (sign out of other sessions there to end it)"
	s.mu.Lock()
	if cur := s.defs[name]; s.gen != gen || !sameEntry(cur, def) {
		s.mu.Unlock()
		s.audit("disconnect", name, "", "the entry changed meanwhile; nothing forgotten")
		return "", ErrEntryChanged
	}
	if raw != nil {
		s.setValueLocked(name, nil)
		s.events.add(Event{Type: "entry_removed", Name: name})
	}
	for id, a := range s.browserLogins {
		if a.name == name {
			delete(s.browserLogins, id)
		}
	}
	s.mu.Unlock()
	if raw == nil {
		note = "not logged in: there was nothing to forget"
	} else if s.env.Writeback != nil {
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		werr := s.writeBackOnce(wctx, name, def.Binding(), def.holder, browserLoggedOut)
		cancel()
		if werr != nil {
			note += "; the attestor still holds the login until the entry is removed"
		}
	}
	s.audit("disconnect", name, "", "forgotten; "+note)
	return note, nil
}

// revealBrowserLocked hands the browser its login state: always, since the
// browser holds the cookies anyway (no owner approval is asked).
func (s *Store) revealBrowserLocked(name string, d *Definition) ([]byte, *credproxy.Error) {
	v := s.values[name]
	if v == nil {
		return nil, &credproxy.Error{Status: http.StatusNotFound, Code: "awaiting_login", Message: "the web login " + name + " holds no login yet"}
	}
	if d.ExpiresAt > 0 && s.now().Unix() > d.ExpiresAt {
		return nil, &credproxy.Error{Status: http.StatusGone, Code: "expired", Message: "the web login " + name + " has expired"}
	}
	s.addAudit(AuditRecord{Time: s.now(), Op: "reveal", Names: []string{name}, Result: "a web login, to the agent's browser", repeat: true})
	return v, nil
}
