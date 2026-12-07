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
	return privsep.ReadFile(StatePath(name), privsep.LimitConfig)
}

// WriteState atomically replaces one state file (mode 0600).
func WriteState(name string, data []byte) error {
	if _, err := StateSubdir(""); err != nil {
		return err
	}
	return privsep.WriteFile(StatePath(name), data, 0o600)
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

// OpenLog opens LogPath(name) empty for the framework process's output.
// The previous process's log is kept as LogPath(name)+".1" and its last
// lines open the new log: the manager restarts a crashed process within a
// second or two, so a log emptied on open would erase why it died (the
// stack trace it wrote to stderr). The log directory is root-only, and no
// file is opened, read or renamed through a link at its name.
func OpenLog(name string) (*os.File, error) {
	if _, err := StateSubdir("log"); err != nil {
		return nil, err
	}
	p := LogPath(name)
	tail := keepPreviousLog(p)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	if len(tail) > 0 {
		fmt.Fprintf(f, "--- the previous process's last lines (all of its log: %s.1) ---\n%s--- the previous process ends here ---\n", filepath.Base(p), tail)
	}
	return f, nil
}

// How much of the previous process's log opens the new one.
const prevLogLines, prevLogBytes = 40, 16 << 10

// keepPreviousLog renames a non-empty regular file at p to p.1 (replacing
// an older one) and returns its last lines: at most prevLogLines, from its
// last prevLogBytes, ending in a newline. A missing or empty file, or
// anything but a regular file at p, gives nothing and is left in place (a
// link at the name is then refused by OpenLog's O_NOFOLLOW open).
func keepPreviousLog(p string) []byte {
	fi, err := privsep.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil
	}
	data, err := privsep.ReadTail(p, prevLogBytes)
	if err != nil {
		return nil
	}
	if fi.Size() > prevLogBytes {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:] // drop the line the window cut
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
	if len(tail) > 0 && tail[len(tail)-1] != '\n' {
		tail = append(tail, '\n')
	}
	if err := privsep.Rename(p, p+".1"); err != nil {
		return nil
	}
	return tail
}
