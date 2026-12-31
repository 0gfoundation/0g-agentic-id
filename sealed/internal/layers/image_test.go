package layers

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrunePackages_LeavesWhatTheImageBrought(t *testing.T) {
	packages, compiled := PackagesDir, CompiledDir
	PackagesDir, CompiledDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { PackagesDir, CompiledDir = packages, compiled })
	ofTheImage, downloaded := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	for _, dir := range []string{
		filepath.Join(PackagesDir, ofTheImage), filepath.Join(PackagesDir, downloaded), filepath.Join(CompiledDir, ofTheImage),
	} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := CompiledFor(ofTheImage); got != filepath.Join(CompiledDir, ofTheImage) {
		t.Fatalf("%q", got)
	}
	for _, none := range []string{downloaded, "", "..", strings.ToUpper(ofTheImage), "0x" + ofTheImage} {
		if got := CompiledFor(none); got != "" {
			t.Fatalf("%q for %q", got, none)
		}
	}
	PrunePackages()
	if !HarnessInstalled(ofTheImage) || HarnessInstalled(downloaded) {
		t.Fatalf("the image's stays: %v, the other goes: %v", HarnessInstalled(ofTheImage), !HarnessInstalled(downloaded))
	}
}

type slowly struct {
	io.Reader
	reached chan struct{}
	goOn    chan struct{}
	once    bool
}

func (s *slowly) Read(p []byte) (int, error) {
	if !s.once {
		s.once = true
		close(s.reached)
		<-s.goOn
	}
	return s.Reader.Read(p)
}

func TestPrunePackages_LeavesAnInstallThatRuns(t *testing.T) {
	usePackagesDir(t)
	left := filepath.Join(PackagesDir, ".install-left-behind")
	if err := os.MkdirAll(left, 0o755); err != nil {
		t.Fatal(err)
	}
	tgz := makePackage(t, []tarEntry{{name: "./bin/0g-harness.mjs", typ: tar.TypeReg, mode: 0o755, body: "x"}})
	hash := sum(tgz)
	from := &slowly{Reader: bytes.NewReader(tgz), reached: make(chan struct{}), goOn: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- InstallHarness(from, hash) }()
	<-from.reached
	PrunePackages()
	if _, err := os.Stat(left); err != nil {
		t.Fatal("it cleans up beside an install")
	}
	close(from.goOn)
	if err := <-done; err != nil || !HarnessInstalled(hash) {
		t.Fatalf("%v", err)
	}
	PrunePackages(hash)
	if _, err := os.Stat(left); err == nil || !HarnessInstalled(hash) {
		t.Fatal("what was left behind stays, or the package went")
	}
}
