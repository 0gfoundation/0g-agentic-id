package framework

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"seal-verify/internal/privsep"
)

// StateDir holds sealed's own per-container state: its bookkeeping
// (credentials, the merge journal, owner records), the framework process's
// logs (log/) and download scratch space (tmp/). It is root-owned 0700 and
// lives outside every tree handed to the agent user, so nothing in it is
// agent-writable and none of it is chain-tracked; it lives and dies with the
// container.
//
// A var so tests can redirect it into t.TempDir(). Production code never
// reassigns it.
var StateDir = "/var/lib/sealed"

// StatePath is the path of one state file.
func StatePath(name string) string { return filepath.Join(StateDir, name) }

// StateSubdir creates (if needed) and returns a directory under StateDir.
// An empty name is StateDir itself.
func StateSubdir(name string) (string, error) {
	dir := StateDir
	if name != "" {
		dir = filepath.Join(StateDir, name)
	}
	if err := privsep.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// ReadState reads one state file. A missing file satisfies
// errors.Is(err, fs.ErrNotExist).
func ReadState(name string) ([]byte, error) {
	return ReadStateUpTo(name, privsep.LimitConfig)
}

func ReadStateUpTo(name string, limit int64) ([]byte, error) {
	return privsep.ReadFile(StatePath(name), limit)
}

// WriteState atomically replaces one state file (mode 0600).
func WriteState(name string, data []byte) error {
	if _, err := StateSubdir(""); err != nil {
		return err
	}
	return privsep.WriteFile(StatePath(name), data, 0o600)
}

func WriteStateSync(name string, data []byte) error {
	if _, err := StateSubdir(""); err != nil {
		return err
	}
	return privsep.WriteFileSync(StatePath(name), data, 0o600)
}

func OverwriteState(name string, data []byte, fill byte) error {
	return privsep.Overwrite(StatePath(name), data, fill)
}

// RemoveState removes one state file; a missing file is not an error.
func RemoveState(name string) error {
	if err := privsep.Remove(StatePath(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// LogPath is where a framework process's stdout/stderr go (OpenLog) and
// what SubprocessLogPath reports for /log/agent.
func LogPath(name string) string { return filepath.Join(StateDir, "log", name+".log") }

// OpenLog opens LogPath(name) empty for the framework process's output, and
// its last lines from the previous process open it: the manager restarts a
// crashed process within a second or two, so a log emptied on open would
// erase why it died (the stack trace it wrote to stderr). The previous log's
// last prevLogKeep bytes stay at LogPath(name)+".1"; the log itself is
// emptied in place, which frees its space at once. The log directory is
// root-only, and no file is opened, read or written through a link at its
// name.
func OpenLog(name string) (*os.File, error) {
	if _, err := StateSubdir("log"); err != nil {
		return nil, err
	}
	p := LogPath(name)
	head := keepPreviousLog(p)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	if len(head) > 0 {
		_, _ = f.Write(head)
	}
	return f, nil
}

const (
	// How much of the previous process's log opens the new one.
	prevLogLines, prevLogBytes = 40, 16 << 10
	// prevLogKeep caps the previous log kept at <log>.1: its last 8 MiB, as
	// much of a log as /log/agent reads.
	prevLogKeep = 8 << 20
	// The block the previous process's last lines stand in.
	prevLogBegin = "--- the previous process's last lines"
	prevLogEnd   = "--- the previous process ends here ---\n"
)

// keepPreviousLog returns what opens the new log at p: the last lines of the
// non-empty regular file there (at most prevLogLines, from its last
// prevLogBytes, ending in a newline) in a block that names when it was last
// written, and keeps its last prevLogKeep bytes at p.1 (replacing an older
// one; when that write fails the block is returned all the same). A log that holds nothing past the block it opened with (its process
// wrote nothing) is not kept again: the same block opens the new log and p.1
// stays, so a process that dies before writing a line does not push out the
// one before it. A missing or empty file, or anything but a regular file at
// p, gives nothing and is left in place (a link at the name is then refused
// by OpenLog's O_NOFOLLOW open).
func keepPreviousLog(p string) []byte {
	fi, err := privsep.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil
	}
	if fi.Size() <= 2*prevLogBytes {
		if data, err := privsep.ReadFile(p, 2*prevLogBytes); err == nil &&
			bytes.HasPrefix(data, []byte(prevLogBegin)) && bytes.HasSuffix(data, []byte(prevLogEnd)) {
			return data
		}
	}
	data, err := privsep.ReadTail(p, prevLogKeep)
	if err != nil {
		return nil
	}
	// Best effort: the block below does not depend on it, and a full disk
	// (the likely reason it fails) is exactly when the crash lines matter.
	_ = privsep.WriteFile(p+".1", data, 0o644)
	if int64(len(data)) > prevLogBytes {
		data = data[len(data)-prevLogBytes:]
	}
	if fi.Size() > prevLogBytes {
		// Drop the line the window cut, unless it is the only one: a single
		// long line keeps its last part.
		if i := bytes.IndexByte(data, '\n'); i >= 0 && i < len(data)-1 {
			data = data[i+1:]
		}
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1]
	}
	if len(lines) > prevLogLines {
		lines = lines[len(lines)-prevLogLines:]
	}
	tail := bytes.Join(lines, nil)
	if len(tail) == 0 {
		return nil
	}
	if tail[len(tail)-1] != '\n' {
		tail = append(tail, '\n')
	}
	when := fi.ModTime().UTC().Format("2006-01-02 15:04:05 UTC")
	return []byte(fmt.Sprintf("%s (its log last written %s) ---\n%s%s", prevLogBegin, when, tail, prevLogEnd))
}
