package credentials

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	eciesgo "github.com/ecies/go/v2"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/credproxy"
)

func webDef(name string, sites ...string) Definition {
	return Definition{V: 1, Name: name, Use: UseBrowser, Writeback: true, Browser: &BrowserSpec{Sites: sites}}
}

// webDoc builds a signed document of value-less definitions (web logins),
// with writebacks.
func (f *fixture) webDoc(t *testing.T, version uint64, defs []Definition, wbs map[string]Writeback) Document {
	t.Helper()
	d := Document{Defs: map[string]string{}, Values: map[string]string{}, Writebacks: wbs}
	d.Set = CredentialSet{SealID: testSeal, OwnerEpoch: 7, Version: version}
	for _, def := range defs {
		def.V = 1
		raw, _ := json.Marshal(def)
		d.Defs[def.Name] = base64.StdEncoding.EncodeToString(raw)
		d.Set.Entries = append(d.Set.Entries, SetEntry{Name: def.Name, DefHash: crypto.Keccak256Hash(raw).Hex()})
	}
	digest, err := d.Set.Digest(f.domain)
	if err != nil {
		t.Fatal(err)
	}
	d.Signature = f.sign(t, digest, f.owner)
	return d
}

const supabaseState = `{"cookies":[{"name":"sb-access","value":"v1","domain":".supabase.com","path":"/"},{"name":"session","value":"v2","domain":"app.supabase.com","path":"/"}],` +
	`"origins":[{"origin":"https://supabase.com","localStorage":[{"name":"supabase.dashboard.auth.token","value":"tok"}]}]}`

type wbLog struct {
	mu  sync.Mutex
	got map[string]Writeback
}

func (l *wbLog) write(_ context.Context, name string, w Writeback) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.got == nil {
		l.got = map[string]Writeback{}
	}
	l.got[name] = w
	return nil
}

func (l *wbLog) last(name string) (Writeback, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.got[name]
	return w, ok
}

func TestWebLoginDefinitionChecks(t *testing.T) {
	f := newFixture(t)
	bad := map[string]func(d *Definition){
		"upper-case site": func(d *Definition) { d.Browser.Sites = []string{"Supabase.com"} },
		"single label":    func(d *Definition) { d.Browser.Sites = []string{"localhost"} },
		"ip address":      func(d *Definition) { d.Browser.Sites = []string{"10.0.0.1"} },
		"wildcard":        func(d *Definition) { d.Browser.Sites = []string{"*.supabase.com"} },
		"with a port":     func(d *Definition) { d.Browser.Sites = []string{"supabase.com:443"} },
		"listed twice":    func(d *Definition) { d.Browser.Sites = []string{"a.com", "a.com"} },
		"no sites":        func(d *Definition) { d.Browser.Sites = nil },
		"nine sites": func(d *Definition) {
			d.Browser.Sites = strings.Split("a.co b.co c.co d.co e.co f.co g.co h.co i.co", " ")
		},
		"no writeback":     func(d *Definition) { d.Writeback = false },
		"use inject":       func(d *Definition) { d.Use = credproxy.UseInject },
		"hosts":            func(d *Definition) { d.Hosts = []string{"supabase.com"} },
		"a value hash":     func(d *Definition) { d.ValueHash = "0x" + strings.Repeat("ab", 32) },
		"allow_reveal":     func(d *Definition) { d.AllowReveal = true },
		"with an MCP spec": func(d *Definition) { d.MCP = &MCPSpec{URL: "https://mcp.example/mcp"} },
	}
	for why, edit := range bad {
		d := webDef("w", "supabase.com")
		edit(&d)
		o, err := Open(f.webDoc(t, 1, []Definition{d}, nil), f.check())
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := o.Defs["w"]; ok || o.Skipped["w"] == "" {
			t.Errorf("%s: a web login that should be skipped loaded", why)
		}
	}
	o, err := Open(f.webDoc(t, 1, []Definition{webDef("w", "supabase.com", "supabase.co")}, nil), f.check())
	if err != nil || o.Defs["w"] == nil || o.Values["w"] != nil || len(o.Skipped) != 0 {
		t.Fatalf("a valid web login: %+v %v", o, err)
	}
}

// A web login: listed awaiting its login, never served by the proxy; the
// browser saves it, sealed writes it back bound to the sites, and the next
// boot starts from it.
// What a login state may hold for app.slack.com: cookies the browser sends
// there (its own, its hosts', a parent's domain cookie), the localStorage of
// its own pages; and every checked key spelled as the browser reads it.
func TestWebLoginStateScope(t *testing.T) {
	sites := []string{"app.slack.com"}
	for _, ok := range []string{
		`{"cookies":[{"name":"d","value":"x","domain":".slack.com","httpOnly":true}]}`,
		`{"cookies":[{"name":"d","value":"x","domain":"app.slack.com"}]}`,
		`{"cookies":[{"name":"d","value":"x","domain":".api.app.slack.com"}]}`,
		`{"origins":[{"origin":"https://app.slack.com","localStorage":[{"name":"a","value":"b"}]}]}`,
	} {
		if err := checkBrowserState(sites, json.RawMessage(ok)); err != nil {
			t.Fatalf("refused %s: %v", ok, err)
		}
	}
	// A public suffix is no parent a login takes, however many labels it has.
	if cookieCovers([]string{"example.co.uk"}, ".co.uk") || cookieCovers([]string{"me.github.io"}, ".github.io") || !cookieCovers([]string{"shop.example.co.uk"}, ".example.co.uk") {
		t.Fatal("public suffixes")
	}
	for _, bad := range []string{
		`{"cookies":[{"name":"d","value":"x","domain":"slack.com"}]}`, // a parent's host-only cookie never reaches app.slack.com
		`{"cookies":[{"name":"d","value":"x","domain":".com"}]}`,
		`{"cookies":[{"name":"d","value":"x","domain":".evilslack.com"}]}`,
		`{"cookies":[{"name":"d","value":"x","domain":".slack.com.co.uk"}]}`,
		`{"cookies":[{"name":"d","value":"x","domain":".google.com","Domain":".slack.com"}]}`,
		`{"origins":[{"origin":"https://evil.example","Origin":"https://app.slack.com","localStorage":[]}]}`,
		`{"origins":[{"origin":"https://slack.com","localStorage":[]}]}`,
		`{"origins":[{"origin":"https://app.slack.com","localStorage":[{"name":"a","value":"b","Name":"c"}]}]}`,
	} {
		if err := checkBrowserState(sites, json.RawMessage(bad)); err == nil {
			t.Fatalf("took %s", bad)
		}
	}
}

func TestWebLoginSaveRevealAndReload(t *testing.T) {
	f := newFixture(t)
	wbs := &wbLog{}
	s, reg, _ := f.store(t, wbs.write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	e := listed(s, "supabase")
	if e == nil || e.Status != "awaiting_login" || e.Use != "browser" || len(e.Sites) != 1 || e.Placeholder != "" {
		t.Fatalf("before a save: %+v", e)
	}
	if _, cerr := s.Reveal(ctx, "supabase", ""); cerr == nil || cerr.Code != "awaiting_login" {
		t.Fatalf("reveal before a save: %v", cerr)
	}

	// Refused: another site's cookie, a page that is not https, other keys,
	// an empty state, too much.
	for why, st := range map[string]string{
		"other site":     `{"cookies":[{"name":"a","value":"b","domain":".evil-supabase.com"}]}`,
		"http origin":    `{"origins":[{"origin":"http://supabase.com","localStorage":[]}]}`,
		"origin path":    `{"origins":[{"origin":"https://supabase.com/x","localStorage":[]}]}`,
		"extra key":      `{"cookies":[{"name":"a","value":"b","domain":"supabase.com"}],"indexedDB":[]}`,
		"empty":          `{"cookies":[],"origins":[]}`,
		"not a state":    `[1,2]`,
		"unnamed cookie": `{"cookies":[{"name":"","value":"b","domain":"supabase.com"}]}`,
		// A domain that only ends like a site, and cookies a browser would not take back.
		"path in domain":     `{"cookies":[{"name":"a","value":"b","domain":"evil.com/.supabase.com"}]}`,
		"fragment in domain": `{"cookies":[{"name":"a","value":"b","domain":"evil.com#.supabase.com"}]}`,
		"upper-case domain":  `{"cookies":[{"name":"a","value":"b","domain":"Supabase.com"}]}`,
		"value not a string": `{"cookies":[{"name":"a","value":1,"domain":"supabase.com"}]}`,
		"semicolon in value": `{"cookies":[{"name":"a","value":"b;c","domain":"supabase.com"}]}`,
		"odd sameSite":       `{"cookies":[{"name":"a","value":"b","domain":"supabase.com","sameSite":"Weird"}]}`,
		"None not Secure":    `{"cookies":[{"name":"a","value":"b","domain":"supabase.com","sameSite":"None"}]}`,
		"__Host- on domain":  `{"cookies":[{"name":"__Host-a","value":"b","domain":".supabase.com","path":"/","secure":true}]}`,
		"__Secure- plain":    `{"cookies":[{"name":"__Secure-a","value":"b","domain":"supabase.com"}]}`,
		"relative path":      `{"cookies":[{"name":"a","value":"b","domain":"supabase.com","path":"x"}]}`,
	} {
		if _, cerr := s.SaveBrowser(ctx, "supabase", json.RawMessage(st), "", nil); cerr == nil || cerr.Status != http.StatusBadRequest {
			t.Errorf("%s: saved (%v)", why, cerr)
		}
	}
	big := `{"cookies":[{"name":"a","value":"` + strings.Repeat("x", credproxy.MaxValueLen) + `","domain":"supabase.com"}]}`
	if _, cerr := s.SaveBrowser(ctx, "supabase", json.RawMessage(big), "", nil); cerr == nil || cerr.Code != "too_large" {
		t.Fatalf("an oversized state: %v", cerr)
	}
	if _, cerr := s.SaveBrowser(ctx, "nope", json.RawMessage(supabaseState), "", nil); cerr == nil || cerr.Status != http.StatusNotFound {
		t.Fatalf("no such entry: %v", cerr)
	}

	info, cerr := s.SaveBrowser(ctx, "supabase", json.RawMessage(supabaseState), "", nil)
	if cerr != nil {
		t.Fatal(cerr)
	}
	if info.SavedBy != "agent" || info.LoggedInAt == 0 || info.Status != "" || !added(s, "supabase") {
		t.Fatalf("after a save: %+v", info)
	}
	// Cookies a browser takes; the value keeps <, > and & as the browser measured them.
	const hostState = `{"cookies":[{"name":"__Host-s","value":"a&b<c>","domain":"app.supabase.com","path":"/","secure":true,"sameSite":"None","expires":-1}]}`
	if _, cerr := s.SaveBrowser(ctx, "supabase", json.RawMessage(hostState), "", nil); cerr != nil {
		t.Fatal(cerr)
	}
	if v, _ := s.Reveal(ctx, "supabase", ""); !strings.Contains(string(v), `"value":"a&b<c>"`) {
		t.Fatalf("stored as %s", v)
	}
	if _, cerr := s.SaveBrowser(ctx, "supabase", json.RawMessage(supabaseState), "", nil); cerr != nil {
		t.Fatal(cerr)
	}
	if reg.Get("supabase") != nil {
		t.Fatal("the proxy serves a web login")
	}
	v, cerr := s.Reveal(ctx, "supabase", "")
	st, ok := parseBrowserState(v)
	if cerr != nil || !ok || string(st.State) != supabaseState || st.By != "agent" {
		t.Fatalf("reveal: %s %v", v, cerr)
	}
	// No template or client secret stands for it.
	if _, terr := s.refValue("supabase", crypto.PubkeyToAddress(f.owner.PublicKey)); terr == nil {
		t.Fatal("a token template could use a web login")
	}
	wb, ok := wbs.last("supabase")
	if !ok || wb.Binding != browserBinding(&BrowserSpec{Sites: []string{"supabase.com"}}) || !strings.HasPrefix(wb.Binding, "browser:0x") {
		t.Fatalf("writeback %+v", wb)
	}

	// The next boot (another store) takes the writeback.
	s2, _, _ := f.store(t, nil, nil)
	doc := f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, map[string]Writeback{"supabase": wb})
	if _, err := s2.Load(ctx, doc, 0); err != nil {
		t.Fatal(err)
	}
	if v2, cerr := s2.Reveal(ctx, "supabase", ""); cerr != nil || string(v2) != string(v) {
		t.Fatalf("after a restart: %s %v", v2, cerr)
	}
	// Other sites: another login, so the saved one does not stand for it.
	s3, _, _ := f.store(t, nil, nil)
	doc = f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com", "supabase.co")}, map[string]Writeback{"supabase": wb})
	if _, err := s3.Load(ctx, doc, 0); err != nil {
		t.Fatal(err)
	}
	if e := listed(s3, "supabase"); e.Status != "awaiting_login" {
		t.Fatalf("a login saved for other sites was taken: %+v", e)
	}
	// The same sites in another order, and a new description: the same login.
	s4, _, _ := f.store(t, nil, nil)
	two := webDef("supabase", "supabase.co", "supabase.com")
	two.Description = "edited"
	wb2 := Writeback{}
	{
		w := &wbLog{}
		s5, _, _ := f.store(t, w.write, nil)
		if _, err := s5.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com", "supabase.co")}, nil), 0); err != nil {
			t.Fatal(err)
		}
		if _, cerr := s5.SaveBrowser(ctx, "supabase", json.RawMessage(supabaseState), "", nil); cerr != nil {
			t.Fatal(cerr)
		}
		wb2, _ = w.last("supabase")
	}
	if _, err := s4.Load(ctx, f.webDoc(t, 1, []Definition{two}, map[string]Writeback{"supabase": wb2}), 0); err != nil {
		t.Fatal(err)
	}
	if e := listed(s4, "supabase"); e.Status != "" || e.LoggedInAt == 0 {
		t.Fatalf("the same sites reordered lost the login: %+v", e)
	}
}

// The owner's login: sealed asks the browser for its standby link, takes
// only one on this agent's own origin, and marks the save that ends it as
// the owner's.
func TestWebLoginOwnerHandoff(t *testing.T) {
	f := newFixture(t)
	wbs := &wbLog{}
	s, _, _ := f.store(t, wbs.write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("neon", "neon.tech")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	const redirect = "https://8080-sbx.preview.example/_seal/oauth/callback"
	type res struct {
		link string
		err  error
	}
	done := make(chan res, 1)
	go func() {
		link, err := s.StartLogin(ctx, "neon", redirect)
		done <- res{link, err}
	}()
	var ev Event
	deadline := time.Now().Add(5 * time.Second)
	for ev.Login == "" && time.Now().Before(deadline) {
		for _, e := range s.Events(ctx, 0, time.Second) {
			if e.Type == "browser_login" && e.Name == "neon" {
				ev = e
			}
		}
	}
	if ev.Login == "" || len(ev.Sites) != 1 || ev.Sites[0] != "neon.tech" {
		t.Fatalf("browser_login event: %+v", ev)
	}
	for _, bad := range []string{"https://evil.example/api/browser-live?t=x", "http://8080-sbx.preview.example/api/browser-live", "https://u:p@8080-sbx.preview.example/x", // privacy-check: allow (URL userinfo the check must refuse)
		// Another page on the agent's own address (one the agent serves itself, say).
		"https://8080-sbx.preview.example/fake-login?t=x", "https://8080-sbx.preview.example/api/browser-live/x?t=x"} {
		if cerr := s.BrowserHandoff(ev.Login, bad, ""); cerr == nil {
			t.Fatalf("a link off this agent's origin was taken: %s", bad)
		}
	}
	if cerr := s.BrowserHandoff("0xnope", "https://8080-sbx.preview.example/api/browser-live?t=1", ""); cerr == nil || cerr.Code != "unknown_login" {
		t.Fatalf("an unknown login: %v", cerr)
	}
	const link = "https://8080-sbx.preview.example/api/browser-live?t=abc"
	if cerr := s.BrowserHandoff(ev.Login, link, ""); cerr != nil {
		t.Fatal(cerr)
	}
	r := <-done
	if r.err != nil || r.link != link {
		t.Fatalf("StartLogin gave %q %v", r.link, r.err)
	}
	if cerr := s.BrowserHandoff(ev.Login, link, ""); cerr == nil {
		t.Fatal("a second link was taken")
	}
	state := `{"cookies":[{"name":"neon_session","value":"s","domain":"console.neon.tech"}]}`
	// A save refused (too large) leaves the owner's login on: it can be saved again.
	big := `{"cookies":[{"name":"neon_session","value":"` + strings.Repeat("x", 20000) + `","domain":"console.neon.tech"}]}`
	if _, cerr := s.SaveBrowser(ctx, "neon", json.RawMessage(big), ev.Login, nil); cerr == nil || cerr.Code != "too_large" {
		t.Fatalf("an oversized owner save: %v", cerr)
	}
	info, cerr := s.SaveBrowser(ctx, "neon", json.RawMessage(state), ev.Login, []string{"accounts.google.com", "bad host", ".github.com"})
	if cerr != nil || info.SavedBy != "owner" {
		t.Fatalf("the owner's save: %+v %v", info, cerr)
	}
	var note string
	for _, a := range s.AuditSince(0) {
		if a.Op == "login" && strings.Contains(a.Result, "owner's login") && strings.Contains(a.Result, "cleared") {
			note = a.Result
		}
	}
	if !strings.Contains(note, "accounts.google.com, github.com") || strings.Contains(note, "bad host") {
		t.Fatalf("audit: %q", note)
	}
	// The login id is spent: a later save naming it is refused (neither the owner's nor the agent's).
	if _, cerr := s.SaveBrowser(ctx, "neon", json.RawMessage(state), ev.Login, nil); cerr == nil || cerr.Code != "login_over" {
		t.Fatalf("a spent login id: %v", cerr)
	}

	// A login that ends without a save is shown to the owner.
	go func() {
		link, err := s.StartLogin(ctx, "neon", redirect)
		done <- res{link, err}
	}()
	first := ev.Login
	for ev.Login == first && time.Now().Before(deadline.Add(5*time.Second)) {
		for _, e := range s.Events(ctx, ev.Seq, time.Second) {
			if e.Type == "browser_login" && e.Name == "neon" {
				ev = e
			}
		}
	}
	_ = s.BrowserHandoff(ev.Login, link, "")
	<-done
	if cerr := s.BrowserHandoff(ev.Login, "", "declined"); cerr != nil {
		t.Fatal(cerr)
	}
	if e := listed(s, "neon"); e.LoginEnded != "declined" {
		t.Fatalf("listed after a declined login: %+v", e)
	}

	// A browser that cannot hand itself over says so at once.
	go func() {
		_, err := s.StartLogin(ctx, "neon", redirect)
		done <- res{"", err}
	}()
	busy := ev.Login
	for ev.Login == busy && time.Now().Before(deadline.Add(10*time.Second)) {
		for _, e := range s.Events(ctx, ev.Seq, time.Second) {
			if e.Type == "browser_login" && e.Name == "neon" {
				ev = e
			}
		}
	}
	if cerr := s.BrowserHandoff(ev.Login, "", "busy"); cerr != nil {
		t.Fatal(cerr)
	}
	if r := <-done; r.err == nil || !strings.Contains(r.err.Error(), "cannot hand itself over now (busy)") {
		t.Fatalf("a busy browser: %v", r.err)
	}

	// No browser to answer: the owner is told, not left waiting.
	cctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := s.StartLogin(cctx, "neon", redirect); err == nil || !strings.HasPrefix(err.Error(), "the agent's browser") {
		t.Fatalf("no answer: %v", err)
	}
	// Not a web login, or none: as for MCP logins.
	if _, err := s.StartLogin(ctx, "nope", redirect); err == nil || !strings.HasPrefix(err.Error(), "no login entry") {
		t.Fatalf("no entry: %v", err)
	}
}

// The owner's own browser's login (cred connect, on the owner's computer):
// sealed to this agent by its owner for the entry, saved as the owner's; it
// ends the owner login waiting for the entry and the browser installs it.
func TestWebLoginOwnerPush(t *testing.T) {
	f := newFixture(t)
	wbs := &wbLog{}
	s, _, _ := f.store(t, wbs.write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	pub := eciesgo.NewPrivateKeyFromBytes(crypto.FromECDSA(f.seal)).PublicKey
	owner := crypto.PubkeyToAddress(f.owner.PublicKey)
	seal := func(by common.Address, chain uint64, name, state string) []byte {
		ct, err := SealValue(pub, by, testSeal, chain, name, []byte(state))
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
	stranger, _ := crypto.GenerateKey()
	for why, ct := range map[string][]byte{
		"sealed by another":     seal(crypto.PubkeyToAddress(stranger.PublicKey), f.domain.ChainID, "supabase", supabaseState),
		"for another entry":     seal(owner, f.domain.ChainID, "neon", supabaseState),
		"for another chain":     seal(owner, f.domain.ChainID+1, "supabase", supabaseState),
		"not sealed":            []byte(supabaseState),
		"another site's cookie": seal(owner, f.domain.ChainID, "supabase", `{"cookies":[{"name":"a","value":"b","domain":".google.com"}]}`),
	} {
		if _, err := s.PutBrowserLogin(ctx, "supabase", ct); err == nil {
			t.Errorf("%s: saved", why)
		}
	}
	if e := listed(s, "supabase"); e.Status != "awaiting_login" {
		t.Fatalf("a refused login was kept: %+v", e)
	}

	// An owner login is waiting (the CLI starts one, so the browser's standby page is also there).
	done := make(chan error, 1)
	go func() {
		_, err := s.StartLogin(ctx, "supabase", "https://8080-sbx.preview.example/_seal/oauth/callback")
		done <- err
	}()
	var login string
	for deadline := time.Now().Add(5 * time.Second); login == "" && time.Now().Before(deadline); {
		for _, e := range s.Events(ctx, 0, time.Second) {
			if e.Type == "browser_login" {
				login = e.Login
			}
		}
	}
	if cerr := s.BrowserHandoff(login, "https://8080-sbx.preview.example/api/browser-live?t=abc", ""); cerr != nil {
		t.Fatal(cerr)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	info, err := s.PutBrowserLogin(ctx, "supabase", seal(owner, f.domain.ChainID, "supabase", supabaseState))
	if err != nil || info.SavedBy != "owner" || info.LoggedInAt == 0 {
		t.Fatalf("pushed: %+v %v", info, err)
	}
	var saved *Event
	for _, e := range s.Events(ctx, 0, 0) {
		if e.Type == "browser_saved" {
			saved = &e
		}
	}
	if saved == nil || saved.Name != "supabase" || saved.Login != login || len(saved.Sites) != 1 {
		t.Fatalf("browser_saved event: %+v", saved)
	}
	if cerr := s.BrowserHandoff(login, "", "done"); cerr == nil {
		t.Fatal("the owner login still waits after the push")
	}
	// A save naming that owner login (a Done that came late) is refused, not kept as the agent's.
	if _, cerr := s.SaveBrowser(ctx, "supabase", json.RawMessage(`{"cookies":[{"name":"x","value":"y","domain":"supabase.com"}]}`), login, nil); cerr == nil || cerr.Code != "login_over" {
		t.Fatalf("a save for an owner login that is over: %v", cerr)
	}
	v, _ := s.Reveal(ctx, "supabase", "")
	if st, ok := parseBrowserState(v); !ok || st.By != "owner" || string(st.State) != supabaseState {
		t.Fatalf("revealed %s", v)
	}
	if _, ok := wbs.last("supabase"); !ok {
		t.Fatal("not written back")
	}
	found := false
	for _, a := range s.AuditSince(0) {
		found = found || a.Op == "login" && a.Result == "saved from the owner's own browser"
	}
	if !found {
		t.Fatal("the owner's log does not say where the login came from")
	}
}

// The browser keeps a saved login up to date as the site changes it: no new
// login (who logged in stays), none for an entry with no login yet.
// connect again while an owner login is on the standby page: the browser
// answers busy, and the login on the page still saves on Done.
func TestWebLoginSecondConnectWhileOneIsOn(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.store(t, (&wbLog{}).write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("neon", "neon.tech")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	const cb = "https://8080-sbx.preview.example/_seal/oauth/callback"
	start := func(answer func(login string)) error {
		done := make(chan error, 1)
		seen := map[string]bool{}
		for _, e := range s.Events(ctx, 0, 0) {
			seen[e.Login] = true
		}
		go func() { _, err := s.StartLogin(ctx, "neon", cb); done <- err }()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			for _, e := range s.Events(ctx, 0, time.Second) {
				if e.Type == "browser_login" && !seen[e.Login] {
					answer(e.Login)
					return <-done
				}
			}
		}
		t.Fatal("no browser_login event")
		return nil
	}
	var first string
	if err := start(func(l string) {
		first = l
		_ = s.BrowserHandoff(l, "https://8080-sbx.preview.example/api/browser-live?t=a", "")
	}); err != nil {
		t.Fatal(err)
	}
	if err := start(func(l string) { _ = s.BrowserHandoff(l, "", "busy") }); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("the second connect: %v", err)
	}
	info, cerr := s.SaveBrowser(ctx, "neon", json.RawMessage(`{"cookies":[{"name":"s","value":"v","domain":"neon.tech"}]}`), first, nil)
	if cerr != nil || info.SavedBy != "owner" {
		t.Fatalf("Done on the first login after a refused second one: %+v %v", info, cerr)
	}
}

func TestWebLoginRenew(t *testing.T) {
	f := newFixture(t)
	wbs := &wbLog{}
	s, _, _ := f.store(t, wbs.write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	if _, cerr := s.RenewBrowser(ctx, "supabase", json.RawMessage(supabaseState), 0); cerr == nil || cerr.Code != "no_login" {
		t.Fatalf("renewed an entry with no login: %v", cerr)
	}
	pub := eciesgo.NewPrivateKeyFromBytes(crypto.FromECDSA(f.seal)).PublicKey
	ct, _ := SealValue(pub, crypto.PubkeyToAddress(f.owner.PublicKey), testSeal, f.domain.ChainID, "supabase", []byte(supabaseState))
	pushed, err := s.PutBrowserLogin(ctx, "supabase", ct)
	if err != nil {
		t.Fatal(err)
	}
	rotated := strings.Replace(supabaseState, `"value":"v1"`, `"value":"v1-rotated"`, 1)
	if _, cerr := s.RenewBrowser(ctx, "supabase", json.RawMessage(rotated), pushed.LoggedInAt-1); cerr == nil || cerr.Code != "changed" {
		t.Fatalf("a renew of an older login was taken: %v", cerr)
	}
	for i := 0; i < 3; i++ {
		info, cerr := s.RenewBrowser(ctx, "supabase", json.RawMessage(rotated), pushed.LoggedInAt)
		if cerr != nil || info.SavedBy != "owner" || info.LoggedInAt != pushed.LoggedInAt || info.RenewedAt == 0 {
			t.Fatalf("renew: %+v %v", info, cerr)
		}
	}
	v, _ := s.Reveal(ctx, "supabase", "")
	if st, ok := parseBrowserState(v); !ok || st.By != "owner" || !strings.Contains(string(st.State), "v1-rotated") {
		t.Fatalf("after a renew: %s", v)
	}
	if wb, ok := wbs.last("supabase"); !ok || wb.Binding != browserBinding(&BrowserSpec{Sites: []string{"supabase.com"}}) {
		t.Fatal("a renew is written back")
	}
	if _, cerr := s.RenewBrowser(ctx, "supabase", json.RawMessage(`{"cookies":[{"name":"a","value":"b","domain":".google.com"}]}`), pushed.LoggedInAt); cerr == nil {
		t.Fatal("a renew is checked as a save")
	}
	renews := 0
	for _, a := range s.AuditSince(0) {
		if strings.HasPrefix(a.Result, "renewed by the agent's browser") {
			renews++
		}
	}
	if renews != 1 {
		t.Fatalf("renews listed %d times in the owner's log; counted once", renews)
	}
	// A login saved in the same second as the one before it is still later:
	// a renew of the earlier one does not land on it.
	again, err := s.PutBrowserLogin(ctx, "supabase", ct)
	if err != nil || again.LoggedInAt <= pushed.LoggedInAt {
		t.Fatalf("a second login in the same second: %+v %v (before %d)", again, err, pushed.LoggedInAt)
	}
	if _, cerr := s.RenewBrowser(ctx, "supabase", json.RawMessage(rotated), pushed.LoggedInAt); cerr == nil || cerr.Code != "changed" {
		t.Fatalf("a renew of the replaced login was taken: %v", cerr)
	}
}

func TestWebLoginDisconnect(t *testing.T) {
	f := newFixture(t)
	wbs := &wbLog{}
	s, _, _ := f.store(t, wbs.write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	if _, cerr := s.SaveBrowser(ctx, "supabase", json.RawMessage(supabaseState), "", nil); cerr != nil {
		t.Fatal(cerr)
	}
	revoked, note, err := s.Disconnect(ctx, "supabase")
	if err != nil || revoked || !strings.Contains(note, "forgets the login") {
		t.Fatalf("disconnect: %v %q %v", revoked, note, err)
	}
	if e := listed(s, "supabase"); e.Status != "awaiting_login" {
		t.Fatalf("after a disconnect: %+v", e)
	}
	var removed bool
	for _, e := range s.Events(ctx, 0, 0) {
		removed = removed || e.Type == "entry_removed" && e.Name == "supabase"
	}
	if !removed {
		t.Fatal("no entry_removed for the browser to forget the login")
	}
	// The disconnect is written back: the next boot is not logged in.
	wb, _ := wbs.last("supabase")
	s2, _, _ := f.store(t, nil, nil)
	if _, err := s2.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, map[string]Writeback{"supabase": wb}), 0); err != nil {
		t.Fatal(err)
	}
	if e := listed(s2, "supabase"); e.Status != "awaiting_login" {
		t.Fatalf("a disconnected login came back: %+v", e)
	}
}

// The agent asks for a web login with its site; the owner defining it
// answers the request, since the agent saves its own login.
func TestWebLoginAddRequest(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.store(t, nil, nil)
	ctx := context.Background()
	for _, bad := range []map[string]string{{"site": "https://supabase.com"}, {"site": "localhost"}} {
		if _, cerr := s.Request("add", "supabase", bad, "keep my login"); cerr == nil {
			t.Fatalf("site %v was taken", bad)
		}
	}
	if _, cerr := s.Request("login", "supabase", map[string]string{"site": "supabase.com"}, "x"); cerr == nil {
		t.Fatal("a site on a login request was taken")
	}
	p, cerr := s.Request("add", "supabase", map[string]string{"site": "Supabase.com"}, "keep my login")
	if cerr != nil || p.Params["site"] != "supabase.com" {
		t.Fatalf("request: %+v %v", p, cerr)
	}
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	if status(s, p.AuthReqID) != "approved" {
		t.Fatal("defining the web login did not answer the agent's request")
	}
}

// The browser's routes on the credential socket.
func TestWebLoginSocketRoutes(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.store(t, (&wbLog{}).write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("supabase", "supabase.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	h := s.HarnessHandler()
	post := func(path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return w
	}
	if w := post("/credentials/browser", `{"name":"supabase","state":`+supabaseState+`}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"saved_by":"agent"`) {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if w := post("/credentials/browser", `{"name":"unknown-name","state":`+supabaseState+`}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown: %d %s", w.Code, w.Body)
	}
	if w := post("/credentials/browser/handoff", `{"login":"x"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("handoff with neither url nor ended: %d", w.Code)
	}
	// Whose agent it is (the browser keeps nothing of a previous owner's across its restarts).
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/credentials/owner", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), crypto.PubkeyToAddress(f.owner.PublicKey).Hex()) {
		t.Fatalf("owner: %d %s", w.Code, w.Body)
	}
	// A renew names the login it renews.
	info := listed(s, "supabase")
	if w := post("/credentials/browser", `{"name":"supabase","renew":true,"base":`+strconv.FormatInt(info.LoggedInAt, 10)+`,"state":`+supabaseState+`}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"renewed_at"`) {
		t.Fatalf("renew: %d %s", w.Code, w.Body)
	}
	if w := post("/credentials/browser/handoff", `{"login":"x","ended":"declined"}`); w.Code != http.StatusNotFound {
		t.Fatalf("handoff for no login: %d", w.Code)
	}
	if w := post("/credentials/request", `{"op":"add","name":"neon","site":"neon.tech","reason":"keep my login"}`); w.Code != http.StatusAccepted {
		t.Fatalf("request with a site: %d %s", w.Code, w.Body)
	}
	s.mu.Lock()
	n := len(s.tokenMu)
	s.mu.Unlock()
	if n != 1 {
		t.Fatalf("locks kept: %d", n)
	}
	// The reveal socket hands the browser its login state.
	w = httptest.NewRecorder()
	s.RevealHandler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/credentials/reveal", strings.NewReader(`{"name":"supabase"}`)))
	var out struct{ Value string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if st, ok := parseBrowserState([]byte(out.Value)); w.Code != http.StatusOK || !ok || string(st.State) != supabaseState {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
}

// The definition the SDK writes for `cred set supabase site=supabase.com`
// (sdk/typescript/test/credentials_web.test.mjs pins the same bytes) loads
// as a web login.
func TestWebLoginDefinitionFromTheSDK(t *testing.T) {
	f := newFixture(t)
	const sdkDef = `{"v":1,"name":"supabase","hosts":[],"positions":[],"use":"browser","value_hash":"","description":"Web login: supabase.com","writeback":true,"browser":{"sites":["supabase.com"]}}`
	d := Document{Defs: map[string]string{"supabase": base64.StdEncoding.EncodeToString([]byte(sdkDef))}, Values: map[string]string{}}
	d.Set = CredentialSet{SealID: testSeal, OwnerEpoch: 7, Version: 1, Entries: []SetEntry{{Name: "supabase", DefHash: crypto.Keccak256Hash([]byte(sdkDef)).Hex()}}}
	digest, _ := d.Set.Digest(f.domain)
	d.Signature = f.sign(t, digest, f.owner)
	o, err := Open(d, f.check())
	if err != nil || o.Defs["supabase"] == nil || o.Defs["supabase"].Browser == nil || len(o.Skipped) != 0 {
		t.Fatalf("the SDK's web login: %+v %v", o, err)
	}
}

// The sealed side of the browser's web-login end-to-end test
// (sealed/images/harness/browser/test/weblogin.mjs): with
// SEALED_CRED_E2E_DIR set, it loads a web login "web" for example.com and
// serves the harness's two credential sockets there (cred.sock,
// reveal.sock), and ctl.sock for what the owner does through :8080 (login,
// disconnect, the list, the audit log), until ctl's POST /quit.
func TestServeSocketsForBrowserE2E(t *testing.T) {
	dir := os.Getenv("SEALED_CRED_E2E_DIR")
	if dir == "" {
		t.Skip("SEALED_CRED_E2E_DIR not set")
	}
	f := newFixture(t)
	wbs := &wbLog{}
	s, _, _ := f.store(t, wbs.write, nil)
	ctx := context.Background()
	if _, err := s.Load(ctx, f.webDoc(t, 1, []Definition{webDef("web", "example.com")}, nil), 0); err != nil {
		t.Fatal(err)
	}
	quit := make(chan struct{})
	serve := func(name string, h http.Handler) {
		path := filepath.Join(dir, name)
		_ = os.Remove(path)
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = http.Serve(l, h) }()
	}
	ctl := http.NewServeMux()
	ctl.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name, Origin string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		u, err := s.StartLogin(r.Context(), in.Name, in.Origin+"/_seal/oauth/callback")
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"url": u})
	})
	ctl.HandleFunc("POST /disconnect", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		_, note, err := s.Disconnect(r.Context(), in.Name)
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"note": note})
	})
	// The owner's own browser's login, as the CLI sends it: sealed to the agent by the owner.
	ctl.HandleFunc("POST /push", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name  string
			State json.RawMessage
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		ct, err := SealValue(eciesgo.NewPrivateKeyFromBytes(crypto.FromECDSA(f.seal)).PublicKey, crypto.PubkeyToAddress(f.owner.PublicKey), testSeal, f.domain.ChainID, in.Name, in.State)
		if err == nil {
			var info *EntryInfo
			if info, err = s.PutBrowserLogin(r.Context(), in.Name, ct); err == nil {
				writeJSON(w, http.StatusOK, info)
				return
			}
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	})
	ctl.HandleFunc("POST /clear", func(w http.ResponseWriter, r *http.Request) {
		s.Clear()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	ctl.HandleFunc("GET /list", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, s.List()) })
	ctl.HandleFunc("GET /audit", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, s.AuditSince(0)) })
	ctl.HandleFunc("GET /writeback", func(w http.ResponseWriter, r *http.Request) {
		wb, ok := wbs.last(r.URL.Query().Get("name"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "binding": wb.Binding})
	})
	ctl.HandleFunc("POST /quit", func(w http.ResponseWriter, r *http.Request) { close(quit) })
	serve("cred.sock", s.HarnessHandler())
	serve("reveal.sock", s.RevealHandler())
	serve("ctl.sock", ctl)
	<-quit
}
