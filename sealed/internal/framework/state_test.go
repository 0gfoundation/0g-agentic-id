package framework

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// OpenLog is one of the few direct os calls outside privsep
// (allowedDirectCalls): its file is opened O_NOFOLLOW, so a link planted at
// the log's name is refused rather than followed.
func TestOpenLogRefusesALink(t *testing.T) {
	prev := StateDir
	StateDir = t.TempDir()
	t.Cleanup(func() { StateDir = prev })
	if err := os.MkdirAll(filepath.Join(StateDir, "log"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, LogPath("fw")); err != nil {
		t.Fatal(err)
	}
	f, err := OpenLog("fw")
	if err == nil {
		f.Close()
		t.Fatal("OpenLog followed a link at the log's name")
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("OpenLog = %v, want ELOOP", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep\n" {
		t.Fatalf("link target changed: %q", b)
	}
}

// A crashed process's last words survive the restart that follows within a
// second or two: the new log opens with the previous log's last lines, and
// the previous log stays at <name>.log.1.
func TestOpenLogKeepsThePreviousProcessTail(t *testing.T) {
	prev := StateDir
	StateDir = t.TempDir()
	t.Cleanup(func() { StateDir = prev })

	f, err := OpenLog("fw")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 1; i <= 100; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	b.WriteString("Error: certificate has expired\n")
	f.WriteString(b.String())
	f.Close()

	g, err := OpenLog("fw")
	if err != nil {
		t.Fatal(err)
	}
	g.WriteString("new process\n")
	g.Close()

	got, _ := os.ReadFile(LogPath("fw"))
	s := string(got)
	if !strings.HasPrefix(s, "--- the previous process's last lines (its log last written ") || !strings.Contains(s, " UTC) ---\nline 62\n") {
		t.Fatalf("new log does not open with the previous tail:\n%s", s)
	}
	if !strings.Contains(s, "\nline 62\n") || strings.Contains(s, "\nline 61\n") { // 39 numbered lines and the error line
		t.Fatalf("want the last %d lines exactly:\n%s", prevLogLines, s)
	}
	if !strings.Contains(s, "Error: certificate has expired\n--- the previous process ends here ---\nnew process\n") {
		t.Fatalf("crash line, end marker or new output missing:\n%s", s)
	}
	old, _ := os.ReadFile(LogPath("fw") + ".1")
	if string(old) != b.String() {
		t.Fatalf("previous log not kept at .1 (%d bytes, want %d)", len(old), b.Len())
	}

	// A first start (no log yet) and an empty previous log add nothing.
	h, err := OpenLog("fresh")
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	k, err := OpenLog("fresh")
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	if got, _ := os.ReadFile(LogPath("fresh")); len(got) != 0 {
		t.Fatalf("empty previous log produced %q", got)
	}
}

// Over prevLogBytes: the line the window cuts is dropped and a last line with
// no newline gets one. Over prevLogKeep: .1 keeps only the last prevLogKeep
// bytes, and the log is emptied in place.
func TestOpenLogBoundsWhatItKeeps(t *testing.T) {
	prev := StateDir
	StateDir = t.TempDir()
	t.Cleanup(func() { StateDir = prev })

	f, err := OpenLog("big")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 1023) + "\n"
	for i := 0; i < (prevLogKeep/len(line))+64; i++ {
		f.WriteString(line)
	}
	f.WriteString("panic: no newline at the end")
	f.Close()
	fi, _ := os.Stat(LogPath("big"))

	g, err := OpenLog("big")
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
	old, _ := os.ReadFile(LogPath("big") + ".1")
	if len(old) != prevLogKeep || !strings.HasSuffix(string(old), "panic: no newline at the end") {
		t.Fatalf(".1 holds %d bytes (want %d, ending with the last line)", len(old), prevLogKeep)
	}
	got, _ := os.ReadFile(LogPath("big"))
	s := string(got)
	if int64(len(got)) >= fi.Size() || !strings.HasSuffix(s, "panic: no newline at the end\n--- the previous process ends here ---\n") {
		t.Fatalf("new log (%d bytes) does not end with the newline-terminated last line and the end marker", len(got))
	}
	body := s[strings.Index(s, "---\n")+4:]
	if first := body[:strings.Index(body, "\n")+1]; first != line {
		t.Fatalf("the cut first line was kept: %q", first[:40])
	}
}

// A process that wrote nothing does not push out the one before it: its log,
// only the block it opened with, opens the next one as it is, and .1 still
// holds the crashed process's log.
func TestOpenLogCarriesTheBlockPastAnEmptyProcess(t *testing.T) {
	prev := StateDir
	StateDir = t.TempDir()
	t.Cleanup(func() { StateDir = prev })

	f, err := OpenLog("cf")
	if err != nil {
		t.Fatal(err)
	}
	crash := "starting\nError: certificate has expired\n"
	f.WriteString(crash)
	f.Close()
	g, err := OpenLog("cf") // writes nothing and dies
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
	b, _ := os.ReadFile(LogPath("cf"))
	if !strings.HasSuffix(string(b), "Error: certificate has expired\n--- the previous process ends here ---\n") {
		t.Fatalf("second log:\n%s", b)
	}
	h, err := OpenLog("cf")
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	if c, _ := os.ReadFile(LogPath("cf")); string(c) != string(b) {
		t.Fatalf("the block was not carried as it is:\n%s\nwant\n%s", c, b)
	}
	if old, _ := os.ReadFile(LogPath("cf") + ".1"); string(old) != crash {
		t.Fatalf(".1 = %q, want the crashed process's log", old)
	}
}

// The crash lines survive a .1 that cannot be written (a directory in its
// place stands in for a full disk), and a log that is one long line keeps
// its last part.
func TestOpenLogKeepsTheBlockWithoutDotOne(t *testing.T) {
	prev := StateDir
	StateDir = t.TempDir()
	t.Cleanup(func() { StateDir = prev })

	f, err := OpenLog("full")
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("starting\nError: no space left on device\n")
	f.Close()
	if err := os.Mkdir(LogPath("full")+".1", 0o700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenLog("full")
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
	if got, _ := os.ReadFile(LogPath("full")); !strings.Contains(string(got), "Error: no space left on device\n--- the previous process ends here ---\n") {
		t.Fatalf("crash lines lost when .1 could not be written:\n%s", got)
	}

	h, err := OpenLog("long")
	if err != nil {
		t.Fatal(err)
	}
	h.WriteString(strings.Repeat("y", prevLogBytes+100) + "\n")
	h.Close()
	k, err := OpenLog("long")
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	if got, _ := os.ReadFile(LogPath("long")); !strings.Contains(string(got), strings.Repeat("y", 1000)+"\n--- the previous process ends here ---\n") {
		t.Fatalf("a single long line lost its tail (%d bytes)", len(got))
	}
}
