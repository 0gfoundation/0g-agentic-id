package layers

import (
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
