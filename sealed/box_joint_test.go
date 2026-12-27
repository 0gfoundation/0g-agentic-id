//go:build joint

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/config"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
	"seal-verify/internal/provision"
	"seal-verify/internal/report"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
)

// A container for joint tests: what sealed does at a start, at a save and at a
// stop, with a plain folder as the agent's disk and without a harness.
//
//	go test -c -tags joint -o box .
//	BOX_DIR=<folder> <the environment the attestor gives a container> ./box
//
// The same folder is the same container again, a new one is a reset. It reads
// commands from stdin, one a line, and answers on stdout with one line of JSON
// each (stderr has sealed's log):
//
//	write <file> <text>   fill <file> <bytes>   remove <file>
//	save     what the next look of the watcher would do, now
//	status   its files, the storage in use, whether a save is open
//	stop     the last save (10 s, BOX_STOP), then exit 0; SIGTERM is the same
//	kill     exit at once; the end of stdin is the same
//
// Files: APPEND_SYSTEM.md, and any name directly in skills/, memory/ or
// memory-public/. With BOX_AUTO=1 the watcher runs by itself as well.
// BOX_GIVEN=<json file> stands in for /provision:
// {"seal_key","seal_id","token","commits","commit_block","storage"}.
func TestMain(m *testing.M) {
	if dir := os.Getenv("BOX_DIR"); dir != "" {
		answers := os.Stdout
		os.Stdout = os.Stderr
		os.Exit(runBox(dir, os.Stdin, answers))
	}
	os.Exit(m.Run())
}

const boxLargest = 8 << 20

type folder struct {
	framework.Framework
	dir string
}

var boxRoles = []framework.RoleSpec{
	{Name: "APPEND_SYSTEM.md", Shape: framework.Leaf},
	{Name: "skills/", Shape: framework.DirectoryManifest},
	{Name: "memory/", Shape: framework.DirectoryManifest},
	{Name: "memory-public/", Shape: framework.DirectoryManifest},
}

func (d *folder) Roles() []framework.RoleSpec { return boxRoles }

func (d *folder) KeepsUncommitted(string) bool { return true }

func (d *folder) Defaults(role string) []byte {
	if strings.HasSuffix(role, "/") {
		b, _ := manifest.New().Marshal()
		return b
	}
	return nil
}

func (d *folder) names(role string) []string {
	list, _ := os.ReadDir(filepath.Join(d.dir, role))
	var out []string
	for _, e := range list {
		if e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out
}

func (d *folder) EvolutionFor(_ context.Context, role string) ([]byte, error) {
	if !strings.HasSuffix(role, "/") {
		b, err := os.ReadFile(filepath.Join(d.dir, role))
		if os.IsNotExist(err) || len(b) == 0 {
			return nil, nil
		}
		return b, err
	}
	m := manifest.New()
	for _, name := range d.names(role) {
		b, err := os.ReadFile(filepath.Join(d.dir, role, name))
		if err != nil {
			return nil, err
		}
		if len(b) > boxLargest {
			m.Entries = append(m.Entries, manifest.Held(name, manifest.EntryFile))
			continue
		}
		m.Entries = append(m.Entries, manifest.Entry{Path: name, Kind: manifest.EntryFile, ContentHash: manifest.HashHex(b), Size: len(b)})
	}
	return m.Marshal()
}

func (d *folder) LoadEntry(_ context.Context, role, path string) ([]byte, error) {
	return os.ReadFile(filepath.Join(d.dir, role, path))
}

func (d *folder) Restore(_ context.Context, role string, plaintext []byte) error {
	if strings.HasSuffix(role, "/") {
		return os.MkdirAll(filepath.Join(d.dir, role), 0o700)
	}
	if len(plaintext) == 0 {
		return nil
	}
	return os.WriteFile(filepath.Join(d.dir, role), plaintext, 0o600)
}

func (d *folder) RestoreEntry(_ context.Context, role, path string, plaintext []byte) error {
	return os.WriteFile(filepath.Join(d.dir, role, path), plaintext, 0o600)
}

func (d *folder) place(name string) (string, error) {
	for _, r := range boxRoles {
		if name == r.Name && r.Shape == framework.Leaf {
			return filepath.Join(d.dir, name), nil
		}
		if rest, ok := strings.CutPrefix(name, r.Name); ok && r.Shape == framework.DirectoryManifest && rest != "" && rest == filepath.Base(rest) {
			return filepath.Join(d.dir, name), nil
		}
	}
	return "", fmt.Errorf("%q is no file of an agent", name)
}

func (d *folder) hashes() map[string]string {
	out := map[string]string{}
	for _, r := range boxRoles {
		names := []string{""}
		if r.Shape == framework.DirectoryManifest {
			names = d.names(r.Name)
		}
		for _, name := range names {
			if b, err := os.ReadFile(filepath.Join(d.dir, r.Name, name)); err == nil {
				out[r.Name+name] = fmt.Sprintf("%s %d", manifest.HashHex(b)[:12], len(b))
			}
		}
	}
	return out
}

type box struct {
	mu     sync.Mutex
	out    io.Writer
	disk   *folder
	cfg    *config.Bootstrap
	priv   []byte
	agent  *state.Agent
	saving *saves
	res    *chainBootstrapResult
	began  time.Time
}

func (b *box) say(event string, more map[string]any) {
	line := map[string]any{"event": event, "at": time.Since(b.began).Round(time.Millisecond).Seconds()}
	for k, v := range more {
		if err, ok := v.(error); ok {
			v = err.Error()
		}
		if v != nil {
			line[k] = v
		}
	}
	raw, _ := json.Marshal(line)
	b.mu.Lock()
	defer b.mu.Unlock()
	fmt.Fprintf(b.out, "%s\n", raw)
}

type boxGiven struct {
	SealKey     string          `json:"seal_key"`
	SealID      string          `json:"seal_id"`
	Token       string          `json:"token"`
	Commits     string          `json:"commits"`
	CommitBlock uint64          `json:"commit_block"`
	Storage     json.RawMessage `json:"storage"`
}

func (b *box) provisioned() (provision.Result, error) {
	if path := os.Getenv("BOX_GIVEN"); path != "" {
		var g boxGiven
		raw, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(raw, &g)
		}
		if err != nil {
			return provision.Result{}, err
		}
		key, err := hex.DecodeString(strings.TrimPrefix(g.SealKey, "0x"))
		if err != nil {
			return provision.Result{}, err
		}
		b.cfg = &config.Bootstrap{AttestorURL: os.Getenv("ATTESTOR_URL"), ChainRPC: os.Getenv("CHAIN_RPC_URL"), ContractAddr: os.Getenv("AGENTIC_ID_ADDR"), FallbackIndexer: os.Getenv("INDEXER_URL")}
		b.cfg.Attestation.SealID = strings.TrimPrefix(g.SealID, "0x")
		return provision.Result{AgentSealPriv: key, StatusToken: g.Token, Commits: g.Commits, CommitBlock: g.CommitBlock, Storage: g.Storage}, nil
	}
	cfg, err := config.Load()
	if err != nil {
		return provision.Result{}, err
	}
	b.cfg = cfg
	attestorhttp.Configure(cfg.AttestorAnchor())
	prov := provision.FromAttestor(provision.Boot{AttestorURL: cfg.AttestorURL, SealKey: cfg.SealKeyBytes, Certificate: cfg.Attestation,
		CertificateJSON: cfg.Certificate, Ticket: cfg.BootTicket, Started: b.began, SealedHash: cfg.SealedHash})
	if prov.AgentSealPriv == nil {
		if prov.Unanswered {
			return prov, errBoxUnanswered
		}
		return prov, errors.New("the attestor did not provision this boot")
	}
	return prov, nil
}

var errBoxUnanswered = errors.New("the attestor gave no answer within the provision window")

func (b *box) boot(ctx context.Context) error {
	prov, err := b.provisioned()
	if err != nil {
		return err
	}
	b.priv = prov.AgentSealPriv
	b.cfg.StatusBinding = report.NewBinding(prov.StatusToken)
	b.cfg.StatusBinding.AdoptSettings(prov.Settings)
	b.say("provisioned", map[string]any{"commits": prov.Commits, "commit_block": prov.CommitBlock, "storage_v2": len(prov.Storage) > 0})
	if err := useStorage(prov.Storage); err != nil {
		return err
	}
	sealID := b.cfg.Attestation.SealID
	if b.res, err = chainBootstrap(b.cfg.ChainRPC, b.cfg.ContractAddr, sealID, b.priv, prov.AgentKEM, b.cfg.FallbackIndexer, max(prov.CommitBlock, lastSeenBlock(sealID)), nil); err != nil {
		return err
	}
	b.res.hybridDataKeys = prov.HybridDataKeys
	known, own, err := restoreRoles(ctx, b.disk, b.disk, b.agent, b.res, sealID)
	if err != nil {
		return err
	}
	record := startRecord(sealID, b.res.owner, b.agent, boxRoles, known, b.res.client)
	b.saving, err = newSaves(b.cfg, b.disk, false, b.agent, b.res, b.priv, prov.Commits, record, func() bool { return false })
	if err != nil {
		return err
	}
	b.saving.watchFor(b.disk, b.agent, func(ctx context.Context, plaintexts map[string][]byte) {
		handleDrift(ctx, plaintexts, b.saving.upload, b.cfg.AttestorURL, b.priv, sealID, b.cfg.StatusBinding)
		_, message := b.shows()
		b.say("saved by itself", map[string]any{"shows": message, "open": b.saving.upload.Unsettled()})
	}, b.tell)
	if os.Getenv("BOX_AUTO") == "1" {
		go b.saving.watch.Run(ctx)
		go b.saving.keep(ctx)
	}
	noteWhatIsLost(prov.Lost, prov.LastWord, b.res.entries)
	_, lost := b.shows()
	go b.heartbeat(ctx)
	b.say("running", map[string]any{"agent_id": b.res.agentID.String(), "own_record": own, "files": b.disk.hashes(), "lost": lost})
	return nil
}

func (b *box) shows() (string, string) {
	currentStatus.mu.Lock()
	defer currentStatus.mu.Unlock()
	return currentStatus.effective()
}

func (b *box) tell() {
	tellStatus(b.cfg.AttestorURL, b.priv, b.cfg.Attestation.SealID, b.cfg.StatusBinding)
}

func (b *box) heartbeat(ctx context.Context) {
	for {
		b.tell()
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (b *box) save(ctx context.Context) {
	b.saving.watch.Exclusive(func() {
		why, err := b.saving.upload.Behind(ctx)
		if err != nil {
			b.say("saved", map[string]any{"error": err, "open": b.saving.upload.Unsettled()})
			return
		}
		plaintexts := b.saving.watch.Read(ctx)
		changed := []string{}
		for _, r := range boxRoles {
			if b.agent.CurrentEntry(r.Name).ContentHash != b.agent.ChainEntry(r.Name).ContentHash {
				changed = append(changed, r.Name)
			}
		}
		if len(changed) == 0 && why == "" {
			b.say("saved", map[string]any{"nothing": true, "open": b.saving.upload.Unsettled()})
			return
		}
		err = b.saving.upload.Apply(ctx, plaintexts)
		if err == nil {
			commitSucceeded(b.cfg.AttestorURL, b.priv, b.cfg.Attestation.SealID, b.cfg.StatusBinding)
		} else if level, message := commitFailureStatus(err, failureEscalateAt, ""); !errors.Is(err, uploader.ErrUnsettled) && !errors.As(err, new(*uploader.Later)) && level != "" {
			currentStatus.Set(level, message)
			b.tell()
		}
		b.saving.tell()
		b.say("saved", map[string]any{"changed": changed, "why": why, "error": err, "open": b.saving.upload.Unsettled(), "held_back": b.saving.upload.HeldBack()})
	})
}

func (b *box) stop() {
	budget := 10 * time.Second
	if d, err := time.ParseDuration(os.Getenv("BOX_STOP")); err == nil {
		budget = d
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	b.saving.once.Do(func() { close(b.saving.hurry) })
	word := func() uploader.LastWord {
		w := b.saving.upload.LastWord(b.saving.watch.Read(ctx))
		if currentStatus.LossUntold() {
			w.Stored = nil
		}
		return w
	}
	if !b.saving.upload.ThroughAttestor() || dataplane.ActiveV2() == nil && !b.saving.upload.HeldBack() {
		b.say("stopped", map[string]any{"last_save": "none", "no_more": b.saving.upload.NoMore(ctx, word())})
		return
	}
	last := errors.New("not handed in")
	handInLast(ctx, b.saving.watch, func(ctx context.Context, read func() map[string][]byte) error {
		last = b.saving.upload.HandInLast(ctx, read)
		return last
	})
	said := "handed in"
	if last != nil && !errors.Is(last, uploader.ErrUnsettled) {
		said = "failed"
	}
	b.say("stopped", map[string]any{"last_save": said, "error": last, "open": b.saving.upload.Unsettled(), "no_more": b.saving.upload.NoMore(ctx, word())})
}

func (b *box) status() {
	more := map[string]any{"files": b.disk.hashes(), "open": b.saving.upload.Unsettled(), "held_back": b.saving.upload.HeldBack(), "block": b.res.client.Floor()}
	if v2 := dataplane.ActiveV2(); v2 != nil {
		read := []string{}
		for _, k := range v2.Read {
			read = append(read, k.Account)
		}
		sort.Strings(read)
		more["account"], more["read"] = v2.Write.Account, read
	}
	b.say("status", more)
}

func (b *box) change(words []string) error {
	if len(words) < 2 {
		return errors.New("which file?")
	}
	p, err := b.disk.place(words[1])
	if err != nil {
		return err
	}
	if words[0] == "remove" {
		return os.Remove(p)
	}
	if len(words) < 3 {
		return errors.New("with what?")
	}
	content := []byte(words[2])
	if words[0] == "fill" {
		n, err := strconv.Atoi(words[2])
		if err != nil {
			return err
		}
		content = make([]byte, n)
		_, _ = rand.Read(content)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, content, 0o600)
}

func putOnV1(ctx context.Context, ct []byte, indexerURL, _ string, _ *ecdsa.PrivateKey) ([32]byte, error) {
	root := sha256.Sum256(ct)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, indexerURL+"/v1/0x"+hex.EncodeToString(root[:]), bytes.NewReader(ct))
	if err != nil {
		return root, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return root, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return root, fmt.Errorf("0g-storage upload: %s", resp.Status)
	}
	return root, nil
}

func runBox(dir string, in io.Reader, out io.Writer) int {
	if os.Getenv("BOX_V1") == "1" {
		uploadToV1 = putOnV1
	}
	b := &box{out: out, disk: &folder{dir: filepath.Join(dir, "disk")}, agent: state.New(), began: time.Now()}
	framework.StateDir = filepath.Join(dir, "state")
	for _, d := range []string{b.disk.dir, framework.StateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			b.say("failed", map[string]any{"error": err})
			return 1
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer logger.Flush()
	if err := b.boot(ctx); err != nil {
		b.say("failed", map[string]any{"error": err})
		if errors.Is(err, errBoxUnanswered) {
			return 69
		}
		return 1
	}
	ended := make(chan os.Signal, 1)
	signal.Notify(ended, syscall.SIGTERM)
	lines := make(chan string)
	go func() {
		defer close(lines)
		s := bufio.NewScanner(in)
		s.Buffer(nil, 16<<20)
		for s.Scan() {
			lines <- s.Text()
		}
	}()
	for {
		select {
		case <-ended:
			b.stop()
			return 0
		case line, ok := <-lines:
			words := strings.SplitN(line, " ", 3)
			switch {
			case !ok, words[0] == "kill":
				return 137
			case words[0] == "stop":
				b.stop()
				return 0
			case words[0] == "save":
				b.save(ctx)
			case words[0] == "status":
				b.status()
			case words[0] == "write", words[0] == "fill", words[0] == "remove":
				b.say(words[0], map[string]any{"error": b.change(words)})
			case line == "":
			default:
				b.say("unknown", map[string]any{"line": line})
			}
		}
	}
}

type boxRun struct {
	t     *testing.T
	in    io.WriteCloser
	lines *bufio.Scanner
	wait  func() int
}

func (r *boxRun) next(event string) map[string]any {
	r.t.Helper()
	if !r.lines.Scan() {
		r.t.Fatalf("it ended before it said %q", event)
	}
	var said map[string]any
	if err := json.Unmarshal(r.lines.Bytes(), &said); err != nil || said["event"] != event {
		r.t.Fatalf("waiting for %q, it said %s", event, r.lines.Text())
	}
	r.t.Log(r.lines.Text())
	return said
}

func (r *boxRun) do(command string) map[string]any {
	r.t.Helper()
	fmt.Fprintln(r.in, command)
	event := strings.SplitN(command, " ", 2)[0]
	said := r.next(map[string]string{"save": "saved", "stop": "stopped"}[event] + map[bool]string{true: event}[event != "save" && event != "stop"])
	if said["error"] != nil {
		r.t.Fatalf("%s: %v", command, said["error"])
	}
	return said
}

func TestBox(t *testing.T) {
	w := newModelWorld(t, 7, mathrand.New(mathrand.NewSource(7)), false, false)
	defer w.close()
	w.att.max = 1 << 20
	mux := http.NewServeMux()
	mux.Handle("/agent/commit", w.att)
	mux.HandleFunc("/status", func(http.ResponseWriter, *http.Request) {})
	var relURL string
	chainSrv, attSrv := httptest.NewServer(w.chain), httptest.NewServer(mux)
	relSrv := httptest.NewServer(w.rel.handler(func() string { return relURL }))
	relURL = relSrv.URL
	defer func() { chainSrv.Close(); attSrv.Close(); relSrv.Close() }()

	key := w.keys["mine"]
	given := func() string {
		raw, _ := json.Marshal(map[string]any{"seal_key": hex.EncodeToString(w.seal), "seal_id": w.sealID, "token": w.att.token, "commits": "attestor", "commit_block": w.att.lastBlock(),
			"storage": map[string]any{"version": 1, "relayer": relURL, "chain_id": 16602, "payouts": w.payouts.Hex(), "read": []any{},
				"write": map[string]any{"account": key.Account, "key": hex.EncodeToString(crypto.FromECDSA(key.Key)), "held_bytes": w.att.held(), "max_bytes": w.att.max}}})
		p := filepath.Join(t.TempDir(), "given.json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	boots := 0
	start := func(dir string) *boxRun {
		boots++
		w.att.token = fmt.Sprintf("%064x", boots)
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(self)
		cmd.Env = append(os.Environ(), "BOX_DIR="+dir, "BOX_GIVEN="+given(), "CHAIN_RPC_URL="+chainSrv.URL, "ATTESTOR_URL="+attSrv.URL, "AGENTIC_ID_ADDR="+modelContract, "INDEXER_URL=http://indexer", attestorhttp.DevEnv+"=true")
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r := &boxRun{t: t, in: in, lines: bufio.NewScanner(out), wait: func() int { _ = cmd.Wait(); return cmd.ProcessState.ExitCode() }}
		r.next("provisioned")
		return r
	}
	files := func(said map[string]any) []string {
		out := []string{}
		for name := range said["files"].(map[string]any) {
			out = append(out, name)
		}
		sort.Strings(out)
		return out
	}
	want := func(what string, got, want []string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
	}
	first, second := t.TempDir(), t.TempDir()
	r := start(first)
	want("a new container", files(r.next("running")), []string{"APPEND_SYSTEM.md", "memory/m0.md", "memory/m1.md"})
	if said := r.do("save"); said["nothing"] != true {
		t.Fatalf("there was something to save: %v", said)
	}
	r.do("write memory/new.md what it learned")
	r.do("fill skills/tool.bin 5000")
	if said := r.do("save"); said["open"] != false {
		t.Fatal(said)
	}
	if got := w.onChain(); got["memory/new.md"] != "what it learned" || len(got["skills/tool.bin"]) != 5000 {
		t.Fatalf("on chain: %d files", len(got))
	}
	r.do("write memory/last.md just before the end")
	r.do("remove memory/m0.md")
	r.do("status")
	if said := r.do("stop"); said["last_save"] != "handed in" || r.wait() != 0 {
		t.Fatal(said)
	}
	if got := w.onChain(); got["memory/last.md"] != "just before the end" || got["memory/m0.md"] != "" {
		t.Fatalf("on chain after the stop: %q", got)
	}
	r = start(second)
	after := []string{"APPEND_SYSTEM.md", "memory/last.md", "memory/m1.md", "memory/new.md", "skills/tool.bin"}
	want("after a reset", files(r.next("running")), after)
	r.do("write memory/kept.md only on the disk")
	fmt.Fprintln(r.in, "kill")
	if code := r.wait(); code != 137 {
		t.Fatalf("exit %d", code)
	}
	r = start(second)
	said := r.next("running")
	want("after a crash", files(said), slices.Insert(slices.Clone(after), 1, "memory/kept.md"))
	if said["own_record"] != true || said["lost"] != "" {
		t.Fatalf("it does not know its own disk: %v", said)
	}
	r.do("save")
	if got := w.onChain(); got["memory/kept.md"] != "only on the disk" {
		t.Fatalf("on chain: %q", got)
	}
	if err := r.in.Close(); err != nil || r.wait() != 137 {
		t.Fatal("the end of stdin does not end it")
	}
}
