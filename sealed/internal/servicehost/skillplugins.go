package servicehost

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"seal-verify/internal/logger"
	"seal-verify/internal/privsep"
	"seal-verify/internal/servicesandbox"
)

// Skill plugins. A skill the agent keeps may carry code — the directory
// $DSH_HOME/skills/<name>/plugin/ with plugin.json and Node modules — that
// the owner Harness calls around its turns and tool calls (0g-harness
// docs/SKILL_PLUGINS.md). That code never runs in the Harness: on a load,
// sealed copies the plugin directory as it is then into a root-owned
// directory and runs the running Harness package's runner
// (src/skill-plugin-runner.mjs) on the copy, at a service identity of its own
// and under a hosted service's confinement (servicesandbox) with no socket at
// all: no network, no model route, no credential or signing socket, the copy
// read-only, a private temporary directory. The Harness reaches it only
// through sealed (Call), one JSON line per call, and gets back what the
// plugin returned, nothing else.
//
// A plugin set belongs to the process that loaded it (Caller: the peer of the
// sign socket connection). When that process is gone its plugins stop, so
// they follow the Harness process's life; a load by any other process gets a
// set of its own and cannot replace the Harness's.

const (
	// SkillPluginDirName and SkillPluginManifestName locate a skill's plugin.
	SkillPluginDirName      = "plugin"
	SkillPluginManifestName = "plugin.json"
	// SkillPluginRunnerPath is the runner inside a Harness package.
	SkillPluginRunnerPath = "src/skill-plugin-runner.mjs"
	// MaxSkillPlugins bounds the plugin processes of every caller together,
	// trial loads included: they take at most this many of the MaxWorkers
	// slots, so executions a coordinator spawns always keep room beside
	// the MaxRequestWorkers one-shot requests, and their resident memory
	// together stays at MaxSkillPlugins × skillPluginResidentMB.
	MaxSkillPlugins = 4
	// MaxSkillPluginsPerCaller bounds one process's running plugins.
	MaxSkillPluginsPerCaller = 4
	// MaxSkillPluginFiles and MaxSkillPluginBytes bound one plugin directory.
	MaxSkillPluginFiles = 64
	MaxSkillPluginBytes = 1 << 20
	// maxSkillPluginEntries bounds the directory entries (files and
	// directories) a plugin read looks at, so a huge directory costs no
	// more than a small one.
	maxSkillPluginEntries = 2 * MaxSkillPluginFiles
	// MaxSkillPluginCallTimeout bounds one call, its wait for an earlier call
	// to the same plugin included.
	MaxSkillPluginCallTimeout = 30 * time.Second
	// MaxSkillPluginPayload bounds what one call sends.
	MaxSkillPluginPayload = 1 << 20
	// maxSkillPluginReply bounds what one call returns.
	maxSkillPluginReply = 256 << 10
	// skillPluginProcesses is each plugin process's RLIMIT_NPROC and its
	// share of the service process budget (Node needs at least 16).
	skillPluginProcesses = minNodeProcesses
	// skillPluginMemoryMB is virtual address space (Node reserves far more
	// than it touches); skillPluginResidentMB is what the watcher enforces.
	skillPluginMemoryMB   = 8192
	skillPluginResidentMB = 128
	// skillPluginService labels a plugin's worker slot; it is no valid
	// service id, so no service operation ever matches it.
	skillPluginService      = "(skill plugin)"
	maxSkillPluginDepth     = 8
	skillPluginStderrTail   = 4 << 10
	skillPluginStageDirName = ".skill-plugins" // no service id starts with a dot
)

// skillPluginLoadTimeout bounds the runner's start, to its ready line (a
// variable for tests).
var skillPluginLoadTimeout = 10 * time.Second

// Skill plugin error codes (SkillPluginError.Code).
const (
	SkillPluginUnavailable = "unavailable" // no confinement or no runner here
	SkillPluginNotFound    = "not_found"   // the skill has no plugin directory
	SkillPluginInvalid     = "invalid"     // the directory breaks a rule (size, links)
	SkillPluginFailed      = "failed"      // the runner did not come up
	SkillPluginLimit       = "limit"       // too many plugins or no identity
	SkillPluginNotLoaded   = "not_loaded"  // a call to a plugin this caller has not loaded
	SkillPluginTimeout     = "timeout"     // the call took too long; the process was stopped
	SkillPluginExited      = "exited"      // the process ended by itself (a crash)
	SkillPluginHandler     = "handler"     // the plugin's handler failed (process keeps running)
	SkillPluginBadReply    = "bad_reply"   // the process answered something unreadable
)

// SkillPluginError is a load or call failure. Kept names the version still
// running after a failed load, if any; Detail is the end of the runner's
// stderr for a failed start or a crash.
type SkillPluginError struct {
	Code    string `json:"code"`
	Message string `json:"error"`
	Detail  string `json:"detail,omitempty"`
	Kept    string `json:"kept,omitempty"`
}

func (e *SkillPluginError) Error() string { return e.Code + ": " + e.Message }

func pluginErr(code, format string, args ...any) *SkillPluginError {
	return &SkillPluginError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// SkillPluginCaller is the process a plugin set belongs to: a PID and that
// process's start time (so a reused PID is another caller). A caller whose
// process is unknown (PID 0) loads nothing.
type SkillPluginCaller struct {
	PID   int
	Start uint64
}

// SkillPluginInfo is what a loaded plugin declares (its ready line).
type SkillPluginInfo struct {
	Skill     string   `json:"skill"`
	Version   string   `json:"version"`
	Hooks     []string `json:"hooks"`
	Tools     []string `json:"tools,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
}

// SkillPluginOptions is trusted wiring from sealed's main.
type SkillPluginOptions struct {
	// SkillsDir is the agent's skill directory ($DSH_HOME/skills).
	SkillsDir string
	// ProposalsDir holds the Harness's skill proposals (0g-harness
	// docs/SKILL_PROPOSALS.md): <ProposalsDir>/<id>/frozen/<skill>/ is a
	// skill as a proposal would install it, which Trial starts once.
	ProposalsDir string
	// Runner pins the package the Harness process runs; its runner executes
	// every plugin.
	Runner func(context.Context) (RuntimeLease, error)
}

// skillPluginLauncher is what the plugin host needs from the service manager:
// admission, an identity with its share of the budget, and the confined
// command. Tests supply their own.
type skillPluginLauncher interface {
	skillPluginAdmission() error
	skillPluginReserve(cancel func()) (uid uint32, release func(), err error)
	skillPluginCommand(uid uint32, staged, tmp string, lease RuntimeLease) (*isolatedCommand, error)
}

// SkillPlugins runs skill plugins for the processes that load them.
type SkillPlugins struct {
	skillsDir    string
	proposalsDir string
	// loading lets one load or trial at a time read a directory and start
	// a runner: concurrent loads cannot multiply what sealed reads.
	loading   chan struct{}
	stageRoot string
	runner    func(context.Context) (RuntimeLease, error)
	launch    skillPluginLauncher
	alive     func(SkillPluginCaller) bool
	mu        sync.Mutex
	callers   map[SkillPluginCaller]map[string]*skillPlugin
	closed    bool
	stop      chan struct{}
}

// SkillPlugins returns the plugin host on this manager's identities, budget
// and confinement. Copies an earlier sealed left are removed.
func (m *Manager) SkillPlugins(o SkillPluginOptions) (*SkillPlugins, error) {
	root := filepath.Join(m.programs, skillPluginStageDirName)
	if err := discardDir(root); err != nil {
		return nil, err
	}
	if err := privsep.MkdirAll(root, 0755); err != nil {
		return nil, err
	}
	return newSkillPlugins(o, root, m, callerAlive), nil
}

func newSkillPlugins(o SkillPluginOptions, stageRoot string, launch skillPluginLauncher, alive func(SkillPluginCaller) bool) *SkillPlugins {
	p := &SkillPlugins{skillsDir: o.SkillsDir, proposalsDir: o.ProposalsDir, loading: make(chan struct{}, 1), stageRoot: stageRoot, runner: o.Runner, launch: launch, alive: alive,
		callers: map[SkillPluginCaller]map[string]*skillPlugin{}, stop: make(chan struct{})}
	go p.reapCallers()
	return p
}

// validSkillName: one directory name below the skill directory, as the
// skills role carries it; dot names (the skill provider's .system) are not
// skills.
func validSkillName(name string) bool {
	return name != "" && len(name) <= 128 && utf8.ValidString(name) && !strings.HasPrefix(name, ".") &&
		!strings.ContainsAny(name, "/\\\x00") && name == strings.TrimSpace(name)
}

type pluginFile struct {
	rel  string
	data []byte
}

// readSkillPlugin reads a plugin directory through privsep (the tree is the
// agent's: a link anywhere, a special file or a directory deeper than the
// limit refuses the whole plugin) and returns its files in path order.
func readSkillPlugin(dir string) ([]pluginFile, error) {
	var files []pluginFile
	total, entriesLeft := 0, maxSkillPluginEntries
	var walk func(abs, rel string, depth int) error
	walk = func(abs, rel string, depth int) error {
		if depth > maxSkillPluginDepth {
			return pluginErr(SkillPluginInvalid, "%s is nested deeper than %d directories", rel, maxSkillPluginDepth)
		}
		entries, err := privsep.ReadDirLimit(abs, entriesLeft)
		if errors.Is(err, privsep.ErrTooManyEntries) {
			return pluginErr(SkillPluginInvalid, "more than %d files and directories", maxSkillPluginEntries)
		}
		if err != nil {
			return err
		}
		entriesLeft -= len(entries)
		for _, e := range entries {
			childRel := e.Name()
			if rel != "" {
				childRel = rel + "/" + e.Name()
			}
			full := filepath.Join(abs, e.Name())
			switch {
			case e.IsDir():
				if err := walk(full, childRel, depth+1); err != nil {
					return err
				}
			case e.IsRegular():
				if len(files) >= MaxSkillPluginFiles {
					return pluginErr(SkillPluginInvalid, "more than %d files", MaxSkillPluginFiles)
				}
				data, err := privsep.ReadFile(full, int64(MaxSkillPluginBytes-total))
				if errors.Is(err, privsep.ErrTooLarge) {
					return pluginErr(SkillPluginInvalid, "more than %d bytes", MaxSkillPluginBytes)
				}
				if err != nil {
					return err
				}
				total += len(data)
				files = append(files, pluginFile{rel: childRel, data: data})
			default:
				return pluginErr(SkillPluginInvalid, "%s is not a regular file or directory", childRel)
			}
		}
		return nil
	}
	if err := walk(dir, "", 0); err != nil {
		var pe *SkillPluginError
		if errors.As(err, &pe) {
			return nil, pe
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, pluginErr(SkillPluginNotFound, "no plugin directory")
		}
		if privsep.Refused(dir, err) {
			return nil, pluginErr(SkillPluginInvalid, "refused: %v", err)
		}
		return nil, pluginErr(SkillPluginInvalid, "read: %v", err)
	}
	found := false
	for _, f := range files {
		if f.rel == SkillPluginManifestName {
			found = true
		}
	}
	if !found {
		return nil, pluginErr(SkillPluginNotFound, "no %s", SkillPluginManifestName)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	return files, nil
}

// pluginVersion is the sha256 of the plugin's files: each path, its length
// and its bytes, in path order.
func pluginVersion(files []pluginFile) string {
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s\x00%d\x00", f.rel, len(f.data))
		h.Write(f.data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// stage writes the files into a fresh root-owned directory the plugin's
// identity can read and not change.
func (p *SkillPlugins) stage(files []pluginFile) (string, error) {
	dir, err := os.MkdirTemp(p.stageRoot, "p-")
	if err != nil {
		return "", err
	}
	if err := privsep.Chmod(dir, 0755); err != nil {
		_ = privsep.RemoveAll(dir)
		return "", err
	}
	for _, f := range files {
		full := filepath.Join(dir, filepath.FromSlash(f.rel))
		if err := privsep.MkdirAll(filepath.Dir(full), 0755); err != nil {
			_ = privsep.RemoveAll(dir)
			return "", err
		}
		if err := privsep.WriteFile(full, f.data, 0644); err != nil {
			_ = privsep.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}

// skillPlugin is one running plugin process.
type skillPlugin struct {
	info SkillPluginInfo
	// mu orders end() against the process's start: an end before the
	// start is seen by start, which then stops the process itself.
	mu      sync.Mutex
	cmd     *isolatedCommand
	stdin   io.WriteCloser
	lines   chan []byte
	exited  chan struct{}
	stopped atomic.Bool // sealed ended it (timeout, replace, unload, caller gone)
	// outClosed: the process closed its output; the line protocol is gone
	// even if the process still runs.
	outClosed atomic.Bool
	stderr    *tailBuffer
	slot      chan struct{} // one call at a time
	nextID    atomic.Uint64
}

// end stops the process; the wait goroutine releases everything.
func (sp *skillPlugin) end() {
	sp.stopped.Store(true)
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.cmd != nil && sp.cmd.Process != nil {
		_ = sp.cmd.Process.Kill()
	}
}

func (sp *skillPlugin) running() bool {
	if sp.outClosed.Load() {
		return false
	}
	select {
	case <-sp.exited:
		return false
	default:
		return true
	}
}

// acquireLoad waits for the load slot (SkillPlugins.loading).
func (p *SkillPlugins) acquireLoad(ctx context.Context) (func(), error) {
	select {
	case p.loading <- struct{}{}:
		return func() { <-p.loading }, nil
	case <-ctx.Done():
		return nil, pluginErr(SkillPluginLimit, "another plugin load is still running")
	}
}

// Load starts the skill's plugin for caller as it is on disk now. The same
// version already running is kept as it is. A plugin that fails to start
// leaves the caller's running version (if any) in place, named in Kept.
func (p *SkillPlugins) Load(ctx context.Context, caller SkillPluginCaller, skill string) (SkillPluginInfo, error) {
	if caller.PID <= 0 {
		return SkillPluginInfo{}, pluginErr(SkillPluginInvalid, "the calling process is unknown")
	}
	if !validSkillName(skill) {
		return SkillPluginInfo{}, pluginErr(SkillPluginInvalid, "invalid skill name")
	}
	if p.skillsDir == "" {
		return SkillPluginInfo{}, pluginErr(SkillPluginUnavailable, "no skill directory")
	}
	done, err := p.acquireLoad(ctx)
	if err != nil {
		return SkillPluginInfo{}, p.keep(caller, skill, err)
	}
	defer done()
	files, err := readSkillPlugin(filepath.Join(p.skillsDir, skill, SkillPluginDirName))
	if err != nil {
		return SkillPluginInfo{}, p.keep(caller, skill, err)
	}
	version := pluginVersion(files)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return SkillPluginInfo{}, pluginErr(SkillPluginUnavailable, "plugin host closed")
	}
	set := p.callers[caller]
	if cur := set[skill]; cur != nil && cur.info.Version == version && cur.running() {
		p.mu.Unlock()
		return cur.info, nil
	}
	if set[skill] == nil && len(set) >= MaxSkillPluginsPerCaller {
		p.mu.Unlock()
		return SkillPluginInfo{}, pluginErr(SkillPluginLimit, "at most %d skill plugins run at once", MaxSkillPluginsPerCaller)
	}
	p.mu.Unlock()

	sp, err := p.start(ctx, skill, version, files)
	if err != nil {
		return SkillPluginInfo{}, p.keep(caller, skill, err)
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		sp.end()
		return SkillPluginInfo{}, pluginErr(SkillPluginUnavailable, "plugin host closed")
	}
	if p.callers[caller] == nil {
		p.callers[caller] = map[string]*skillPlugin{}
	}
	if p.callers[caller][skill] == nil && len(p.callers[caller]) >= MaxSkillPluginsPerCaller {
		p.mu.Unlock()
		sp.end()
		return SkillPluginInfo{}, pluginErr(SkillPluginLimit, "at most %d skill plugins run at once", MaxSkillPluginsPerCaller)
	}
	old := p.callers[caller][skill]
	p.callers[caller][skill] = sp
	p.mu.Unlock()
	if old != nil {
		old.end()
	}
	return sp.info, nil
}

// validProposalID is a skill proposal's id as the Harness makes one.
var validProposalID = regexp.MustCompile(`^p-[a-z0-9]{6,40}$`)

// Trial starts the plugin of skill as proposal `proposal` would install it
// (<ProposalsDir>/<proposal>/frozen/<skill>/plugin), waits for its ready
// line and stops it: whether a proposed plugin loads, under the same
// confinement and rules as Load. It belongs to no caller and changes no
// running plugin.
func (p *SkillPlugins) Trial(ctx context.Context, proposal, skill string) (SkillPluginInfo, error) {
	if !validSkillName(skill) || !validProposalID.MatchString(proposal) {
		return SkillPluginInfo{}, pluginErr(SkillPluginInvalid, "invalid proposal or skill name")
	}
	if p.proposalsDir == "" {
		return SkillPluginInfo{}, pluginErr(SkillPluginUnavailable, "no proposal directory")
	}
	done, err := p.acquireLoad(ctx)
	if err != nil {
		return SkillPluginInfo{}, err
	}
	defer done()
	files, err := readSkillPlugin(filepath.Join(p.proposalsDir, proposal, "frozen", skill, SkillPluginDirName))
	if err != nil {
		var pe *SkillPluginError
		if errors.As(err, &pe) {
			return SkillPluginInfo{}, pe
		}
		return SkillPluginInfo{}, pluginErr(SkillPluginFailed, "%v", err)
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return SkillPluginInfo{}, pluginErr(SkillPluginUnavailable, "plugin host closed")
	}
	sp, err := p.start(ctx, skill, pluginVersion(files), files)
	if err != nil {
		return SkillPluginInfo{}, err
	}
	sp.end()
	<-sp.exited
	return sp.info, nil
}

// keep names the version still running for a failed load.
func (p *SkillPlugins) keep(caller SkillPluginCaller, skill string, err error) error {
	var pe *SkillPluginError
	if !errors.As(err, &pe) {
		pe = pluginErr(SkillPluginFailed, "%v", err)
	}
	p.mu.Lock()
	if cur := p.callers[caller][skill]; cur != nil && cur.running() {
		pe.Kept = cur.info.Version
	}
	p.mu.Unlock()
	return pe
}

// readyLine is the runner's first line.
type readyLine struct {
	Ready     bool     `json:"ready"`
	Error     string   `json:"error"`
	Hooks     []string `json:"hooks"`
	Tools     []string `json:"tools"`
	TimeoutMS int      `json:"timeout_ms"`
}

func (p *SkillPlugins) start(ctx context.Context, skill, version string, files []pluginFile) (*skillPlugin, error) {
	if err := p.launch.skillPluginAdmission(); err != nil {
		return nil, pluginErr(SkillPluginUnavailable, "%v", err)
	}
	if p.runner == nil {
		return nil, pluginErr(SkillPluginUnavailable, "no Harness runtime")
	}
	lease, err := p.runner(ctx)
	if err != nil {
		return nil, pluginErr(SkillPluginUnavailable, "Harness runtime: %v", err)
	}
	if _, err := privsep.Lstat(filepath.Join(lease.Dir, SkillPluginRunnerPath)); err != nil {
		lease.Release()
		return nil, pluginErr(SkillPluginUnavailable, "the running Harness package has no skill plugin runner")
	}
	staged, err := p.stage(files)
	if err != nil {
		lease.Release()
		return nil, pluginErr(SkillPluginFailed, "stage: %v", err)
	}
	sp := &skillPlugin{info: SkillPluginInfo{Skill: skill, Version: version}, lines: make(chan []byte, 4),
		exited: make(chan struct{}), stderr: &tailBuffer{max: skillPluginStderrTail}, slot: make(chan struct{}, 1)}
	uid, release, err := p.launch.skillPluginReserve(sp.end)
	if err != nil {
		lease.Release()
		_ = privsep.RemoveAll(staged)
		return nil, pluginErr(SkillPluginLimit, "%v", err)
	}
	tmp := staged + "-tmp"
	cleanup := func() {
		release()
		_ = privsep.RemoveAll(staged)
		_ = privsep.RemoveAll(tmp)
	}
	if err := privateDir(tmp, uid); err != nil {
		lease.Release()
		cleanup()
		return nil, pluginErr(SkillPluginFailed, "prepare: %v", err)
	}
	cmd, err := p.launch.skillPluginCommand(uid, staged, tmp, lease) // owns lease from here
	if err != nil {
		cleanup()
		return nil, pluginErr(SkillPluginFailed, "prepare: %v", err)
	}
	sp.mu.Lock()
	sp.cmd = cmd
	sp.mu.Unlock()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cmd.beginCleanup()
		cleanup()
		return nil, pluginErr(SkillPluginFailed, "start: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cmd.beginCleanup()
		cleanup()
		return nil, pluginErr(SkillPluginFailed, "start: %v", err)
	}
	cmd.Stderr = sp.stderr
	cmd.WaitDelay = 250 * time.Millisecond
	// An end() that came first (the manager closing while this started)
	// left no process to stop: stop it here.
	sp.mu.Lock()
	err = cmd.Start()
	if err == nil && sp.stopped.Load() {
		_ = cmd.Process.Kill()
	}
	sp.mu.Unlock()
	if err != nil {
		cleanup()
		return nil, pluginErr(SkillPluginFailed, "start: %v", err)
	}
	sp.stdin = stdin
	go sp.read(stdout)
	go func() {
		_ = cmd.Wait() // reaps the identity and releases the lease
		cleanup()
		close(sp.exited)
	}()

	timer := time.NewTimer(skillPluginLoadTimeout)
	defer timer.Stop()
	failAs := func(code, format string, args ...any) (*skillPlugin, error) {
		sp.end()
		<-sp.exited
		e := pluginErr(code, format, args...)
		e.Detail = sp.stderr.String()
		return nil, e
	}
	fail := func(format string, args ...any) (*skillPlugin, error) {
		return failAs(SkillPluginFailed, format, args...)
	}
	for {
		select {
		case <-ctx.Done():
			return fail("load cancelled")
		case <-timer.C:
			return fail("the runner did not report ready within %s", skillPluginLoadTimeout)
		case <-sp.exited:
			return fail("the runner exited before it was ready")
		case line, ok := <-sp.lines:
			if !ok {
				return fail("the runner closed its output before it was ready")
			}
			var r readyLine
			if json.Unmarshal(line, &r) != nil {
				continue // not the ready line; the runner logs to stderr, so this is stray output
			}
			// What the runner refuses is the plugin's own content (its
			// manifest, its entry): invalid, not a failure to start.
			if !r.Ready {
				return failAs(SkillPluginInvalid, "%s", clip(r.Error, 1000))
			}
			info, err := readyInfo(sp.info, r)
			if err != nil {
				return failAs(SkillPluginInvalid, "%v", err)
			}
			sp.info = info
			return sp, nil
		}
	}
}

// readyInfo checks what the runner declared: a few short names.
func readyInfo(info SkillPluginInfo, r readyLine) (SkillPluginInfo, error) {
	short := func(list []string, max int) error {
		if len(list) > max {
			return fmt.Errorf("more than %d names", max)
		}
		for _, s := range list {
			if s == "" || len(s) > 128 || !utf8.ValidString(s) {
				return fmt.Errorf("invalid name")
			}
		}
		return nil
	}
	if len(r.Hooks) == 0 {
		return info, fmt.Errorf("the plugin declares no hook")
	}
	if err := short(r.Hooks, 16); err != nil {
		return info, fmt.Errorf("hooks: %v", err)
	}
	if err := short(r.Tools, 64); err != nil {
		return info, fmt.Errorf("tools: %v", err)
	}
	if r.TimeoutMS < 0 || time.Duration(r.TimeoutMS)*time.Millisecond > MaxSkillPluginCallTimeout {
		return info, fmt.Errorf("timeout_ms out of range")
	}
	info.Hooks, info.Tools, info.TimeoutMS = r.Hooks, r.Tools, r.TimeoutMS
	return info, nil
}

// read splits the process's stdout into lines. A line over the bound stops
// the process: the protocol has no such line.
func (sp *skillPlugin) read(stdout io.Reader) {
	defer func() {
		sp.outClosed.Store(true)
		close(sp.lines)
	}()
	r := bufio.NewReaderSize(stdout, 64<<10)
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxSkillPluginReply+4096 {
			sp.end()
			return
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(bytes.TrimSpace(buf)) > 0 {
			line := append([]byte(nil), bytes.TrimSpace(buf)...)
			select {
			case sp.lines <- line:
			case <-sp.exited:
				return
			}
		}
		buf = buf[:0]
		if err != nil {
			return
		}
	}
}

// callReply is one answer line.
type callReply struct {
	ID     *uint64         `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *string         `json:"error"`
}

// Call sends one hook call to the caller's plugin of skill and returns what
// it answered. A call that is not answered within timeout stops the process
// (SkillPluginTimeout): a handler stuck in a loop cannot be interrupted any
// other way.
func (p *SkillPlugins) Call(ctx context.Context, caller SkillPluginCaller, skill, hook string, payload json.RawMessage, timeout time.Duration) (json.RawMessage, error) {
	if hook == "" || len(hook) > 128 || !utf8.ValidString(hook) {
		return nil, pluginErr(SkillPluginInvalid, "invalid hook name")
	}
	if len(payload) > MaxSkillPluginPayload || !json.Valid(payload) {
		return nil, pluginErr(SkillPluginInvalid, "payload must be JSON of at most %d bytes", MaxSkillPluginPayload)
	}
	// One line per call: valid JSON may still hold newlines between its
	// tokens.
	var compact bytes.Buffer
	if err := json.Compact(&compact, payload); err != nil {
		return nil, pluginErr(SkillPluginInvalid, "payload must be JSON")
	}
	payload = compact.Bytes()
	if timeout <= 0 || timeout > MaxSkillPluginCallTimeout {
		timeout = MaxSkillPluginCallTimeout
	}
	p.mu.Lock()
	sp := p.callers[caller][skill]
	p.mu.Unlock()
	if sp == nil {
		return nil, pluginErr(SkillPluginNotLoaded, "skill %s has no plugin loaded", skill)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case sp.slot <- struct{}{}:
		defer func() { <-sp.slot }()
	case <-ctx.Done():
		return nil, pluginErr(SkillPluginTimeout, "an earlier call to this plugin is still running")
	case <-sp.exited:
		return nil, sp.gone()
	}
	if !sp.running() {
		return nil, sp.gone()
	}
	id := sp.nextID.Add(1)
	var line bytes.Buffer
	line.WriteString(`{"id":`)
	line.WriteString(strconv.FormatUint(id, 10))
	line.WriteString(`,"hook":`)
	hk, _ := json.Marshal(hook)
	line.Write(hk)
	line.WriteString(`,"payload":`)
	line.Write(payload)
	line.WriteString("}\n")
	wrote := make(chan error, 1)
	go func() { _, err := sp.stdin.Write(line.Bytes()); wrote <- err }()
	for {
		select {
		case err := <-wrote:
			if err != nil {
				return nil, sp.gone()
			}
			wrote = nil
		case <-ctx.Done():
			sp.end()
			return nil, pluginErr(SkillPluginTimeout, "no answer within %s; the plugin process was stopped", timeout)
		case <-sp.exited:
			return nil, sp.gone()
		case raw, ok := <-sp.lines:
			if !ok {
				// Output closed: a crash ends the process at once; one
				// that keeps running without its output is stopped.
				select {
				case <-sp.exited:
					return nil, sp.gone()
				case <-time.After(500 * time.Millisecond):
					sp.end()
					return nil, pluginErr(SkillPluginBadReply, "the plugin closed its output; the process was stopped")
				case <-ctx.Done():
					sp.end()
					return nil, pluginErr(SkillPluginTimeout, "no answer within %s; the plugin process was stopped", timeout)
				}
			}
			var r callReply
			if json.Unmarshal(raw, &r) != nil || r.ID == nil || *r.ID != id {
				continue // stray output, or the answer to a call that timed out
			}
			if r.Error != nil {
				return nil, pluginErr(SkillPluginHandler, "%s", clip(*r.Error, 1000))
			}
			if len(r.Result) > maxSkillPluginReply {
				return nil, pluginErr(SkillPluginBadReply, "answer larger than %d bytes", maxSkillPluginReply)
			}
			if len(r.Result) == 0 {
				return json.RawMessage("null"), nil
			}
			return r.Result, nil
		}
	}
}

// gone is the error for a call to a process that has ended, or that closed
// its output (then it is stopped here: without its output it can answer
// nothing).
func (sp *skillPlugin) gone() error {
	// A crash closes the output a moment before the process is reaped.
	select {
	case <-sp.exited:
	case <-time.After(300 * time.Millisecond):
		if sp.outClosed.Load() && !sp.stopped.Load() {
			sp.end()
			return pluginErr(SkillPluginBadReply, "the plugin closed its output; the process was stopped")
		}
	}
	if sp.stopped.Load() {
		return pluginErr(SkillPluginNotLoaded, "the plugin process was stopped; load it again")
	}
	e := pluginErr(SkillPluginExited, "the plugin process exited")
	e.Detail = sp.stderr.String()
	return e
}

// Unload stops the caller's plugin of skill.
func (p *SkillPlugins) Unload(caller SkillPluginCaller, skill string) {
	p.mu.Lock()
	sp := p.callers[caller][skill]
	if sp != nil {
		delete(p.callers[caller], skill)
		if len(p.callers[caller]) == 0 {
			delete(p.callers, caller)
		}
	}
	p.mu.Unlock()
	if sp != nil {
		sp.end()
	}
}

// Reset stops every plugin of caller (a Harness that starts its plugins
// afresh).
func (p *SkillPlugins) Reset(caller SkillPluginCaller) {
	p.mu.Lock()
	set := p.callers[caller]
	delete(p.callers, caller)
	p.mu.Unlock()
	for _, sp := range set {
		sp.end()
	}
}

// List is the caller's loaded plugins with whether each still runs.
func (p *SkillPlugins) List(caller SkillPluginCaller) []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []map[string]any{}
	for _, sp := range p.callers[caller] {
		out = append(out, map[string]any{"skill": sp.info.Skill, "version": sp.info.Version, "hooks": sp.info.Hooks, "running": sp.running()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["skill"].(string) < out[j]["skill"].(string) })
	return out
}

// Close stops every plugin.
func (p *SkillPlugins) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.stop)
	var all []*skillPlugin
	for _, set := range p.callers {
		for _, sp := range set {
			all = append(all, sp)
		}
	}
	p.callers = map[SkillPluginCaller]map[string]*skillPlugin{}
	p.mu.Unlock()
	for _, sp := range all {
		sp.end()
	}
}

// reapCallers stops the plugins of callers whose process is gone.
func (p *SkillPlugins) reapCallers() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-tick.C:
			p.reapOnce()
		}
	}
}

func (p *SkillPlugins) reapOnce() {
	p.mu.Lock()
	var gone []SkillPluginCaller
	for c := range p.callers {
		if c.PID != 0 && !p.alive(c) {
			gone = append(gone, c)
		}
	}
	p.mu.Unlock()
	for _, c := range gone {
		logger.Logf("skill plugins: process %d ended; stopping its plugins", c.PID)
		p.Reset(c)
	}
}

// callerAlive: the process exists and is the one that loaded (same start
// time).
func callerAlive(c SkillPluginCaller) bool {
	start, err := ProcessStart(c.PID)
	return err == nil && start == c.Start
}

// ProcessStart is a process's start time in clock ticks since boot (field 22
// of /proc/<pid>/stat), which tells a process from a later one with its PID.
func ProcessStart(pid int) (uint64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid")
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// The command name (field 2) is in parentheses and may hold spaces.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, fmt.Errorf("malformed stat")
	}
	fields := strings.Fields(string(b[i+1:]))
	// fields[0] is field 3 (state); field 22 is fields[19].
	if len(fields) < 20 {
		return 0, fmt.Errorf("malformed stat")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.ToValidUTF8(string(t.b), "")
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "…"
}

// ── the service manager's side ─────────────────────────────────────────────

func (m *Manager) skillPluginAdmission() error { return m.admission() }

// skillPluginReserve takes an identity and the plugin's share of the worker
// slots and process budget. cancel stops the plugin when the manager closes.
func (m *Manager) skillPluginReserve(cancel func()) (uint32, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, nil, fmt.Errorf("service hosting closed")
	}
	if len(m.workers) >= MaxWorkers {
		return 0, nil, fmt.Errorf("service worker limit reached")
	}
	plugins := 0
	for _, w := range m.workers {
		if w.service == skillPluginService {
			plugins++
		}
	}
	if plugins >= MaxSkillPlugins {
		return 0, nil, fmt.Errorf("at most %d skill plugins run at once", MaxSkillPlugins)
	}
	if m.processesInUseLocked()+skillPluginProcesses > MaxServiceProcesses {
		return 0, nil, ErrProcessBudget
	}
	uid, err := m.allocateIdentityLocked()
	if err != nil {
		return 0, nil, err
	}
	w := &worker{service: skillPluginService, cancel: cancel, done: make(chan struct{}), processes: skillPluginProcesses}
	m.workers[uid] = w
	var once sync.Once
	return uid, func() {
		once.Do(func() {
			m.mu.Lock()
			delete(m.workers, uid)
			close(w.done)
			m.mu.Unlock()
		})
	}, nil
}

// skillPluginCommand is the confined launch of a plugin's runner: Node from
// the image, the runner from the leased Harness package, the staged copy
// read-only, a private temporary directory, and no socket.
func (m *Manager) skillPluginCommand(uid uint32, staged, tmp string, lease RuntimeLease) (_ *isolatedCommand, err error) {
	defer func() {
		if err != nil && lease.Release != nil {
			lease.Release()
		}
	}()
	sys := imageSystem()
	node, err := privsep.LookPath("node")
	if err != nil {
		return nil, err
	}
	if real, rerr := filepath.EvalSymlinks(node); rerr == nil {
		node = real
	}
	if !withinAny(node, sys.readExec) {
		return nil, fmt.Errorf("node is outside the image's system directories")
	}
	p := servicesandbox.Policy{
		UID:       uid,
		ReadExec:  append(append([]string(nil), sys.readExec...), lease.Dir),
		ReadOnly:  append(append([]string(nil), sys.readOnly...), staged),
		Devices:   sys.devices,
		ReadWrite: []string{tmp},
		Dir:       staged,
		Env:       []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + tmp, "TMPDIR=" + tmp},
		Program:   node,
		Args:      []string{filepath.Join(lease.Dir, SkillPluginRunnerPath), staged},
		Limits:    servicesandbox.Limits{AddressSpace: skillPluginMemoryMB << 20, Processes: skillPluginProcesses, Files: 64, FileSize: 16 << 20},
	}
	if err = p.Validate(); err != nil {
		return nil, err
	}
	cmd, err := privsep.RootSelf(context.Background(), "sealed-service-launcher", p.LauncherArgs()...)
	if err != nil {
		return nil, err
	}
	return &isolatedCommand{Cmd: cmd, uid: uid, runtimeHash: lease.Hash, release: lease.Release, watcher: m.watcher,
		limits: limits{residentBytes: skillPluginResidentMB << 20, diskDirs: []string{tmp}, diskBytes: temporaryFilesystemBytes}}, nil
}
