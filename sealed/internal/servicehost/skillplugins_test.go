package servicehost

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"seal-verify/internal/privsep"
)

// The plugin host's tests run the test binary itself as the plugin process
// (skillPluginHelper), unconfined: what they check is the host's protocol,
// version and failure handling. TestSkillPluginConfined runs the real
// launcher and a real runner (SEALED_SERVICE_TESTS=1, as root, with node).

const skillPluginHelperEnv = "SEALED_SKILL_PLUGIN_HELPER"

// skillPluginHelper plays a runner: it reads mode from the staged
// plugin.json and answers the line protocol accordingly.
func skillPluginHelper(args []string) int {
	if len(args) < 1 {
		return 2
	}
	b, err := os.ReadFile(filepath.Join(args[len(args)-1], "plugin.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "no plugin.json:", err)
		return 2
	}
	var m struct {
		Mode string `json:"mode"`
	}
	_ = json.Unmarshal(b, &m)
	out := json.NewEncoder(os.Stdout)
	switch m.Mode {
	case "not-ready":
		fmt.Fprintln(os.Stderr, "the plugin did not load")
		_ = out.Encode(map[string]any{"ready": false, "error": "bad manifest"})
		return 1
	case "silent":
		time.Sleep(time.Minute)
		return 0
	case "no-hooks":
		_ = out.Encode(map[string]any{"ready": true, "hooks": []string{}})
	case "close-output":
		_ = out.Encode(map[string]any{"ready": true, "hooks": []string{"turn-stopping"}})
		os.Stdout.Close()
		time.Sleep(time.Minute)
		return 0
	default:
		fmt.Println("starting up") // stray output before the ready line
		_ = out.Encode(map[string]any{"ready": true, "hooks": []string{"turn-stopping", "tool-before"}, "tools": []string{"bash"}, "timeout_ms": 2000})
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 1<<20), 2<<20)
	for in.Scan() {
		var call struct {
			ID      uint64          `json:"id"`
			Hook    string          `json:"hook"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(in.Bytes(), &call) != nil {
			continue
		}
		switch m.Mode {
		case "hang":
			continue
		case "crash":
			fmt.Fprintln(os.Stderr, "crashed hard")
			return 3
		case "handler-error":
			_ = out.Encode(map[string]any{"id": call.ID, "error": "boom"})
		case "stray":
			fmt.Println("not json")
			_ = out.Encode(map[string]any{"id": call.ID + 100, "result": "wrong call"})
			_ = out.Encode(map[string]any{"id": call.ID, "result": map[string]any{"pid": os.Getpid()}})
		case "huge":
			_ = out.Encode(map[string]any{"id": call.ID, "result": strings.Repeat("x", maxSkillPluginReply+8192)})
		default:
			_ = out.Encode(map[string]any{"id": call.ID, "result": map[string]any{"hook": call.Hook, "payload": call.Payload, "pid": os.Getpid()}})
		}
	}
	return 0
}

type fakePluginLauncher struct {
	mu       sync.Mutex
	next     uint32
	reserved int
	refuse   error
}

func (f *fakePluginLauncher) skillPluginAdmission() error { return f.refuse }

func (f *fakePluginLauncher) skillPluginReserve(func()) (uint32, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	f.reserved++
	var once sync.Once
	return 30000 + f.next, func() {
		once.Do(func() { f.mu.Lock(); f.reserved--; f.mu.Unlock() })
	}, nil
}

func (f *fakePluginLauncher) held() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reserved
}

func (f *fakePluginLauncher) skillPluginCommand(uid uint32, staged, tmp string, lease RuntimeLease) (*isolatedCommand, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(self, staged)
	cmd.Env = append(os.Environ(), skillPluginHelperEnv+"=1")
	return &isolatedCommand{Cmd: cmd, release: lease.Release, cleanupResource: func(context.Context) error { return nil }}, nil
}

type pluginFixture struct {
	t      *testing.T
	skills string
	host   *SkillPlugins
	launch *fakePluginLauncher
	leases sync.WaitGroup
}

func newPluginFixture(t *testing.T) *pluginFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root (the staged temporary directory is handed to an identity)")
	}
	root := t.TempDir()
	f := &pluginFixture{t: t, skills: filepath.Join(root, "skills"), launch: &fakePluginLauncher{}}
	harness := filepath.Join(root, "harness")
	if err := os.MkdirAll(filepath.Join(harness, "src"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(harness, SkillPluginRunnerPath), []byte("// runner"), 0644); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(stage, 0755); err != nil {
		t.Fatal(err)
	}
	runner := func(context.Context) (RuntimeLease, error) {
		f.leases.Add(1)
		var once sync.Once
		return RuntimeLease{Hash: strings.Repeat("a", 64), Dir: harness, Release: func() { once.Do(f.leases.Done) }}, nil
	}
	f.host = newSkillPlugins(SkillPluginOptions{SkillsDir: f.skills, Runner: runner}, stage, f.launch, func(SkillPluginCaller) bool { return true })
	t.Cleanup(func() {
		f.host.Close()
		done := make(chan struct{})
		go func() { f.leases.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("a Harness lease was never released")
		}
		for wait := time.Now().Add(2 * time.Second); f.launch.held() != 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(wait) {
				t.Errorf("%d plugin identities still reserved", f.launch.held())
				break
			}
		}
	})
	return f
}

// write puts a plugin into skill: plugin.json with mode, plus extra files.
func (f *pluginFixture) write(skill, mode string, extra map[string]string) {
	f.t.Helper()
	dir := filepath.Join(f.skills, skill, "plugin")
	if err := os.RemoveAll(dir); err != nil {
		f.t.Fatal(err)
	}
	files := map[string]string{"plugin.json": fmt.Sprintf(`{"mode":%q}`, mode)}
	for k, v := range extra {
		files[k] = v
	}
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			f.t.Fatal(err)
		}
	}
}

func codeOf(err error) string {
	var pe *SkillPluginError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

var harnessCaller = SkillPluginCaller{PID: 4242, Start: 7}

func (f *pluginFixture) call(skill string, timeout time.Duration) (map[string]any, error) {
	raw, err := f.host.Call(context.Background(), harnessCaller, skill, "turn-stopping", json.RawMessage(`{"turn":1}`), timeout)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("answer %s: %v", raw, err)
	}
	return out, nil
}

func waitGone(t *testing.T, f *pluginFixture, skill string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		running := false
		for _, p := range f.host.List(harnessCaller) {
			if p["skill"] == skill && p["running"] == true {
				running = true
			}
		}
		if !running {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("plugin %s still runs", skill)
}

func TestSkillPluginLoadCallAndSameVersion(t *testing.T) {
	f := newPluginFixture(t)
	f.write("measured-claims", "echo", map[string]string{"index.mjs": "export {}"})
	info, err := f.host.Load(context.Background(), harnessCaller, "measured-claims")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Version) != 64 || strings.Join(info.Hooks, ",") != "turn-stopping,tool-before" || strings.Join(info.Tools, ",") != "bash" || info.TimeoutMS != 2000 {
		t.Fatalf("info = %+v", info)
	}
	out, err := f.call("measured-claims", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if out["hook"] != "turn-stopping" || fmt.Sprint(out["payload"]) != "map[turn:1]" {
		t.Fatalf("answer = %v", out)
	}
	pid := out["pid"]
	again, err := f.host.Load(context.Background(), harnessCaller, "measured-claims")
	if err != nil || again.Version != info.Version {
		t.Fatalf("reload of the same files: %+v %v", again, err)
	}
	out, err = f.call("measured-claims", time.Second)
	if err != nil || out["pid"] != pid {
		t.Fatalf("the same version restarted: %v %v (pid %v)", out, err, pid)
	}
}

func TestSkillPluginNewVersionReplacesAndFailedLoadKeepsOld(t *testing.T) {
	f := newPluginFixture(t)
	f.write("gate", "echo", nil)
	v1, err := f.host.Load(context.Background(), harnessCaller, "gate")
	if err != nil {
		t.Fatal(err)
	}
	first, _ := f.call("gate", time.Second)
	f.write("gate", "echo", map[string]string{"lib/more.mjs": "export const x = 1"})
	v2, err := f.host.Load(context.Background(), harnessCaller, "gate")
	if err != nil || v2.Version == v1.Version {
		t.Fatalf("new version: %+v %v", v2, err)
	}
	second, err := f.call("gate", time.Second)
	if err != nil || second["pid"] == first["pid"] {
		t.Fatalf("the new version did not replace the process: %v %v", second, err)
	}
	f.write("gate", "not-ready", nil)
	_, err = f.host.Load(context.Background(), harnessCaller, "gate")
	var pe *SkillPluginError
	if !errors.As(err, &pe) || pe.Code != SkillPluginInvalid || pe.Kept != v2.Version || !strings.Contains(pe.Message, "bad manifest") || !strings.Contains(pe.Detail, "did not load") {
		t.Fatalf("failed load = %#v", err)
	}
	third, err := f.call("gate", time.Second)
	if err != nil || third["pid"] != second["pid"] {
		t.Fatalf("the kept version stopped answering: %v %v", third, err)
	}
}

func TestSkillPluginLoadTimeout(t *testing.T) {
	f := newPluginFixture(t)
	old := skillPluginLoadTimeout
	skillPluginLoadTimeout = 300 * time.Millisecond
	t.Cleanup(func() { skillPluginLoadTimeout = old })
	f.write("slow", "silent", nil)
	_, err := f.host.Load(context.Background(), harnessCaller, "slow")
	if codeOf(err) != SkillPluginFailed || !strings.Contains(err.Error(), "ready") {
		t.Fatalf("err = %v", err)
	}
	f.write("empty", "no-hooks", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "empty"); codeOf(err) != SkillPluginInvalid || !strings.Contains(err.Error(), "no hook") {
		t.Fatalf("a plugin with no hook: %v", err)
	}
}

func TestSkillPluginTimeoutStopsTheProcess(t *testing.T) {
	f := newPluginFixture(t)
	f.write("stuck", "hang", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "stuck"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := f.call("stuck", 200*time.Millisecond); codeOf(err) != SkillPluginTimeout {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the timeout took %s", time.Since(start))
	}
	waitGone(t, f, "stuck")
	if _, err := f.call("stuck", time.Second); codeOf(err) != SkillPluginNotLoaded {
		t.Fatalf("a call after the stop: %v", err)
	}
	// Loading again starts it afresh.
	if _, err := f.host.Load(context.Background(), harnessCaller, "stuck"); err != nil {
		t.Fatal(err)
	}
}

func TestSkillPluginCrashIsReported(t *testing.T) {
	f := newPluginFixture(t)
	f.write("fragile", "crash", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "fragile"); err != nil {
		t.Fatal(err)
	}
	_, err := f.call("fragile", time.Second)
	var pe *SkillPluginError
	if !errors.As(err, &pe) || pe.Code != SkillPluginExited || !strings.Contains(pe.Detail, "crashed hard") {
		t.Fatalf("err = %#v", err)
	}
}

func TestSkillPluginHandlerErrorsAndStrayOutput(t *testing.T) {
	f := newPluginFixture(t)
	f.write("faulty", "handler-error", nil)
	f.write("noisy", "stray", nil)
	f.write("huge", "huge", nil)
	for _, s := range []string{"faulty", "noisy", "huge"} {
		if _, err := f.host.Load(context.Background(), harnessCaller, s); err != nil {
			t.Fatal(s, err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := f.call("faulty", time.Second); codeOf(err) != SkillPluginHandler || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("handler error %d: %v", i, err)
		}
	}
	out, err := f.call("noisy", time.Second)
	if err != nil || out["pid"] == nil {
		t.Fatalf("stray output: %v %v", out, err)
	}
	if _, err := f.call("huge", 2*time.Second); err == nil {
		t.Fatal("an answer over the bound was accepted")
	}
}

func TestSkillPluginDirectoryRules(t *testing.T) {
	f := newPluginFixture(t)
	for _, name := range []string{"", "../x", "a/b", ".system", " pad"} {
		if _, err := f.host.Load(context.Background(), harnessCaller, name); codeOf(err) != SkillPluginInvalid {
			t.Errorf("skill %q: %v", name, err)
		}
	}
	if _, err := f.host.Load(context.Background(), harnessCaller, "absent"); codeOf(err) != SkillPluginNotFound {
		t.Errorf("no plugin: %v", err)
	}
	f.write("nomanifest", "echo", nil)
	_ = os.Remove(filepath.Join(f.skills, "nomanifest", "plugin", "plugin.json"))
	_ = os.WriteFile(filepath.Join(f.skills, "nomanifest", "plugin", "index.mjs"), nil, 0644)
	if _, err := f.host.Load(context.Background(), harnessCaller, "nomanifest"); codeOf(err) != SkillPluginNotFound {
		t.Errorf("no plugin.json: %v", err)
	}
	f.write("linked", "echo", nil)
	if err := os.Symlink("/etc/passwd", filepath.Join(f.skills, "linked", "plugin", "passwd")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.host.Load(context.Background(), harnessCaller, "linked"); codeOf(err) != SkillPluginInvalid {
		t.Errorf("a link in the plugin: %v", err)
	}
	many := map[string]string{}
	for i := 0; i < MaxSkillPluginFiles; i++ {
		many[fmt.Sprintf("f%02d.mjs", i)] = ""
	}
	f.write("many", "echo", many)
	if _, err := f.host.Load(context.Background(), harnessCaller, "many"); codeOf(err) != SkillPluginInvalid {
		t.Errorf("too many files: %v", err)
	}
	f.write("big", "echo", map[string]string{"blob.bin": strings.Repeat("x", MaxSkillPluginBytes)})
	if _, err := f.host.Load(context.Background(), harnessCaller, "big"); codeOf(err) != SkillPluginInvalid {
		t.Errorf("too many bytes: %v", err)
	}
}

func TestSkillPluginCallersAreSeparateAndFollowTheirProcess(t *testing.T) {
	f := newPluginFixture(t)
	alive := map[SkillPluginCaller]bool{harnessCaller: true}
	var mu sync.Mutex
	f.host.alive = func(c SkillPluginCaller) bool { mu.Lock(); defer mu.Unlock(); return alive[c] }
	f.write("gate", "echo", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "gate"); err != nil {
		t.Fatal(err)
	}
	other := SkillPluginCaller{PID: 99, Start: 1}
	if _, err := f.host.Call(context.Background(), other, "gate", "turn-stopping", json.RawMessage(`{}`), time.Second); codeOf(err) != SkillPluginNotLoaded {
		t.Fatalf("another process reached the Harness's plugin: %v", err)
	}
	f.host.Reset(other) // nothing of the Harness's stops
	if _, err := f.call("gate", time.Second); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	alive[harnessCaller] = false
	mu.Unlock()
	f.host.reapOnce()
	if _, err := f.call("gate", time.Second); codeOf(err) != SkillPluginNotLoaded {
		t.Fatalf("a plugin outlived its process: %v", err)
	}
}

func TestSkillPluginUnavailable(t *testing.T) {
	f := newPluginFixture(t)
	f.write("gate", "echo", nil)
	f.launch.refuse = fmt.Errorf("%w: no Landlock", ErrIsolationUnavailable)
	if _, err := f.host.Load(context.Background(), harnessCaller, "gate"); codeOf(err) != SkillPluginUnavailable {
		t.Fatalf("no confinement: %v", err)
	}
	f.launch.refuse = nil
	f.host.runner = func(context.Context) (RuntimeLease, error) {
		dir := t.TempDir()
		return RuntimeLease{Hash: strings.Repeat("b", 64), Dir: dir, Release: func() {}}, nil
	}
	if _, err := f.host.Load(context.Background(), harnessCaller, "gate"); codeOf(err) != SkillPluginUnavailable || !strings.Contains(err.Error(), "runner") {
		t.Fatalf("a Harness without the runner: %v", err)
	}
}

func TestSkillPluginCallRules(t *testing.T) {
	f := newPluginFixture(t)
	f.write("gate", "echo", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "gate"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.host.Call(context.Background(), harnessCaller, "gate", "turn-stopping", json.RawMessage(`{not json`), time.Second); codeOf(err) != SkillPluginInvalid {
		t.Errorf("invalid payload: %v", err)
	}
	if _, err := f.host.Call(context.Background(), harnessCaller, "gate", "", json.RawMessage(`{}`), time.Second); codeOf(err) != SkillPluginInvalid {
		t.Errorf("no hook: %v", err)
	}
	f.host.Unload(harnessCaller, "gate")
	if _, err := f.call("gate", time.Second); codeOf(err) != SkillPluginNotLoaded {
		t.Errorf("after unload: %v", err)
	}
}

func TestProcessStartTellsProcessesApart(t *testing.T) {
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Skipf("no /proc here: %v", err)
	}
	if !callerAlive(SkillPluginCaller{PID: os.Getpid(), Start: start}) {
		t.Fatal("this process is not alive")
	}
	if callerAlive(SkillPluginCaller{PID: os.Getpid(), Start: start + 1}) {
		t.Fatal("a later process with this PID passed as this one")
	}
	cmd := exec.Command("true")
	if err := cmd.Run(); err == nil {
		if callerAlive(SkillPluginCaller{PID: cmd.Process.Pid, Start: start}) {
			t.Fatal("an ended process is alive")
		}
	}
}

// A runner that reports what its process may do, for the confinement test.
const confinedRunnerFixture = `import { createInterface } from 'node:readline'
import net from 'node:net'
import fs from 'node:fs'
const dir = process.argv[2]
const out = (o) => process.stdout.write(JSON.stringify(o) + '\n')
const refused = (f) => { try { f(); return false } catch { return true } }
out({ ready: true, hooks: ['turn-stopping'] })
for await (const line of createInterface({ input: process.stdin })) {
  const { id, payload } = JSON.parse(line)
  const tcp = await new Promise((r) => { try { const s = net.connect(payload.port, '127.0.0.1'); s.once('connect', () => { s.destroy(); r(false) }); s.once('error', () => r(true)) } catch { r(true) } })
  out({ id, result: {
    uid: process.getuid(),
    tcp_refused: tcp,
    proc_refused: refused(() => fs.readdirSync('/proc')),
    etc_refused: refused(() => fs.readFileSync('/etc/passwd')),
    staged_readonly: refused(() => fs.writeFileSync(dir + '/x', 'x')),
    tmp_writable: !refused(() => fs.writeFileSync(process.env.TMPDIR + '/x', 'x')),
  } })
}
`

// confinedPluginSetup: a real manager, a Harness package holding the fixture
// runner and a skill with a plugin, all in a root-owned directory the
// plugin's identity can traverse.
func confinedPluginSetup(t *testing.T) SkillPluginOptions {
	t.Helper()
	dir, err := os.MkdirTemp("/var/lib", "skillplugin-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(dir, strings.Repeat("c", 64))
	if err := os.MkdirAll(filepath.Join(harness, "src"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(harness, SkillPluginRunnerPath), []byte(confinedRunnerFixture), 0644); err != nil {
		t.Fatal(err)
	}
	skills := filepath.Join(dir, "skills")
	if err := os.MkdirAll(filepath.Join(skills, "gate", "plugin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skills, "gate", "plugin", "plugin.json"), []byte(`{"hooks":["turn-stopping"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	return SkillPluginOptions{SkillsDir: skills, Runner: func(context.Context) (RuntimeLease, error) {
		return RuntimeLease{Hash: filepath.Base(harness), Dir: harness, Release: func() {}}, nil
	}}
}

// On the dev runner (SEALED_SERVICE_TESTS=1, as root, Landlock ABI 6, node
// in the image): the plugin runs at a service identity with no TCP, no /proc,
// no /etc/passwd, a read-only copy and a writable private TMPDIR.
func TestSkillPluginConfined(t *testing.T) {
	root(t)
	if os.Getenv("SEALED_SERVICE_TESTS") != "1" {
		t.Skip("set SEALED_SERVICE_TESTS=1 as root on a kernel with Landlock ABI 6")
	}
	if _, err := privsep.LookPath("node"); err != nil {
		t.Skip("no node in this image")
	}
	opts := confinedPluginSetup(t)
	m, err := NewWithOptions(filepath.Join(t.TempDir(), "services"), "owner:identity", Options{AcquireRuntime: func(context.Context) (RuntimeLease, error) {
		return RuntimeLease{}, errors.New("unused")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	host, err := m.SkillPlugins(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	if _, err := host.Load(context.Background(), harnessCaller, "gate"); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	payload, _ := json.Marshal(map[string]any{"port": listener.Addr().(*net.TCPAddr).Port})
	raw, err := host.Call(context.Background(), harnessCaller, "gate", "turn-stopping", payload, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		UID            int  `json:"uid"`
		TCPRefused     bool `json:"tcp_refused"`
		ProcRefused    bool `json:"proc_refused"`
		EtcRefused     bool `json:"etc_refused"`
		StagedReadonly bool `json:"staged_readonly"`
		TmpWritable    bool `json:"tmp_writable"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.UID < 20000 || !got.TCPRefused || !got.ProcRefused || !got.EtcRefused || !got.StagedReadonly || !got.TmpWritable {
		t.Fatalf("confinement = %s", raw)
	}
}

// Where the kernel or the container lacks Landlock ABI 6, a load says so
// (SEALED_ISOLATION_EXPECT=unsupported, as root): skills keep working, their
// plugins do not run.
func TestSkillPluginUnsupportedProvider(t *testing.T) {
	root(t)
	if os.Getenv("SEALED_ISOLATION_EXPECT") != "unsupported" {
		t.Skip("set SEALED_ISOLATION_EXPECT=unsupported on a kernel or container without Landlock ABI 6")
	}
	opts := confinedPluginSetup(t)
	m, err := NewWithOptions(filepath.Join(t.TempDir(), "services"), "owner:identity", Options{AcquireRuntime: func(context.Context) (RuntimeLease, error) {
		return RuntimeLease{}, errors.New("unused")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	host, err := m.SkillPlugins(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	_, err = host.Load(context.Background(), harnessCaller, "gate")
	if codeOf(err) != SkillPluginUnavailable || !strings.Contains(err.Error(), "Landlock") {
		t.Fatalf("err = %v", err)
	}
}

// A plugin that closes its output but keeps running is stopped by the call
// that finds it so, and the next load starts a new process instead of
// reusing it.
func TestSkillPluginClosedOutputIsStopped(t *testing.T) {
	f := newPluginFixture(t)
	f.write("gate", "close-output", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "gate"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := f.call("gate", 10*time.Second); codeOf(err) != SkillPluginBadReply {
		t.Fatalf("call to a plugin without its output: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the call waited %s", time.Since(start))
	}
	waitGone(t, f, "gate")
	f.write("gate", "echo", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "gate"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.call("gate", time.Second); err != nil {
		t.Fatalf("the reloaded plugin: %v", err)
	}
}

// Valid JSON with newlines between its tokens still goes as one line.
func TestSkillPluginPayloadWithNewlines(t *testing.T) {
	f := newPluginFixture(t)
	f.write("gate", "echo", nil)
	if _, err := f.host.Load(context.Background(), harnessCaller, "gate"); err != nil {
		t.Fatal(err)
	}
	raw, err := f.host.Call(context.Background(), harnessCaller, "gate", "turn-stopping", json.RawMessage("{\n  \"turn\": 3,\n  \"reply\": \"a\\nb\"\n}"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Payload struct {
			Turn  int    `json:"turn"`
			Reply string `json:"reply"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Payload.Turn != 3 || out.Payload.Reply != "a\nb" {
		t.Fatalf("answer %s (%v)", raw, err)
	}
}

// One caller runs at most MaxSkillPluginsPerCaller plugins, and a process
// that cannot be identified (PID 0) loads none.
func TestSkillPluginPerCallerCapAndUnknownCaller(t *testing.T) {
	f := newPluginFixture(t)
	for i := 0; i <= MaxSkillPluginsPerCaller; i++ {
		f.write(fmt.Sprintf("gate%d", i), "echo", nil)
	}
	for i := 0; i < MaxSkillPluginsPerCaller; i++ {
		if _, err := f.host.Load(context.Background(), harnessCaller, fmt.Sprintf("gate%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.host.Load(context.Background(), harnessCaller, fmt.Sprintf("gate%d", MaxSkillPluginsPerCaller)); codeOf(err) != SkillPluginLimit {
		t.Fatalf("one more than the cap: %v", err)
	}
	if _, err := f.host.Load(context.Background(), SkillPluginCaller{}, "gate0"); codeOf(err) != SkillPluginInvalid {
		t.Fatalf("an unknown caller: %v", err)
	}
}

// Plugins, all callers and trials together, take at most MaxSkillPlugins of
// the worker slots, so executions keep room beside one-shot requests.
func TestSkillPluginReserveLeavesRoomForExecutions(t *testing.T) {
	if MaxSkillPlugins+MaxRequestWorkers >= MaxWorkers {
		t.Fatalf("plugins (%d) and requests (%d) can fill all %d worker slots", MaxSkillPlugins, MaxRequestWorkers, MaxWorkers)
	}
	m, err := NewWithOptions(filepath.Join(t.TempDir(), "services"), "owner:identity", Options{SkipResourceLimitsForTests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var releases []func()
	for i := 0; i < MaxSkillPlugins; i++ {
		_, release, err := m.skillPluginReserve(func() {})
		if err != nil {
			t.Fatalf("reserve %d: %v", i, err)
		}
		releases = append(releases, release)
	}
	if _, _, err := m.skillPluginReserve(func() {}); err == nil {
		t.Fatal("a plugin beyond MaxSkillPlugins was reserved")
	}
	releases[0]()
	_, release, err := m.skillPluginReserve(func() {})
	if err != nil {
		t.Fatalf("after a release: %v", err)
	}
	release()
	for _, r := range releases[1:] {
		r()
	}
}

// A plugin directory with more entries than a plugin may hold is refused
// without reading all of them.
func TestSkillPluginEntryBound(t *testing.T) {
	f := newPluginFixture(t)
	f.write("dirs", "echo", nil)
	for i := 0; i <= maxSkillPluginEntries; i++ {
		if err := os.Mkdir(filepath.Join(f.skills, "dirs", "plugin", fmt.Sprintf("d%03d", i)), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.host.Load(context.Background(), harnessCaller, "dirs"); codeOf(err) != SkillPluginInvalid || !strings.Contains(err.Error(), "files and directories") {
		t.Fatalf("a directory of many directories: %v", err)
	}
}
