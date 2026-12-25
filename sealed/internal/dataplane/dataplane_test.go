package dataplane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Where the images that build the download CLI install it (their
// COPY --from=storage-builder line): a root-only PATH directory, where
// privsep.RootCommand resolves it.
const installedStorageClient = "/usr/local/bin/0g-storage-client"

// Well-known test key; never used outside tests.
const testSealPrivHex = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"

const testRoot = "0x1111111111111111111111111111111111111111111111111111111111111111"

func assertNoKey(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(strings.ToLower(s), testSealPrivHex) {
		t.Fatalf("%s carries the signing key: %q", what, s)
	}
}

// dockerStage returns the lines of the build stage named name in a
// Dockerfile: from its FROM line up to the next FROM line.
func dockerStage(df, name string) string {
	var out []string
	in := false
	for _, line := range strings.Split(df, "\n") {
		if strings.HasPrefix(line, "FROM ") {
			in = strings.HasSuffix(line, " AS "+name)
		}
		if in {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// TestDockerfiles_BuildOnlyTheDownloadCLI checks the image's storage-builder
// stage: it builds only the download CLI, at its STORAGE_CLIENT_VERSION
// (TestDockerfile_StorageClientMatchesGoMod keeps that equal to the SDK
// sealed uploads with), rather than from a floating clone, reads no go.mod,
// and installs it at the path sealed runs. No image builds or installs an upload helper. It also
// pins which image that is, as the docs name it (TRUST_MODEL.md, QUIRKS.md,
// ARCHITECTURE.md).
func TestDockerfiles_BuildOnlyTheDownloadCLI(t *testing.T) {
	files, err := filepath.Glob("../../images/*/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	var checked []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		df := string(b)
		if strings.Contains(df, "zg-upload") {
			t.Errorf("%s still mentions the removed zg-upload helper", f)
		}
		if !strings.Contains(df, " AS storage-builder\n") {
			continue
		}
		checked = append(checked, f)
		stage := dockerStage(df, "storage-builder")
		for _, want := range []string{
			"\nARG STORAGE_CLIENT_VERSION=",
			`go install -ldflags="-s -w" "github.com/0gfoundation/0g-storage-client@${STORAGE_CLIENT_VERSION}"`,
		} {
			if !strings.Contains(stage, want) {
				t.Errorf("%s: storage-builder stage missing %q", f, want)
			}
		}
		var instructions []string
		for _, line := range strings.Split(stage, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				instructions = append(instructions, line)
			}
		}
		for _, unwanted := range []string{"go.mod", "go list"} {
			if strings.Contains(strings.Join(instructions, "\n"), unwanted) {
				t.Errorf("%s: storage-builder stage names %q; it installs the CLI at its STORAGE_CLIENT_VERSION alone", f, unwanted)
			}
		}
		if strings.Contains(stage, "git clone") {
			t.Errorf("%s: builds 0g-storage-client from a git clone; build it at the go.mod version", f)
		}
		want := "COPY --from=storage-builder /out/0g-storage-client " + installedStorageClient + "\n"
		if !strings.Contains(df, want) {
			t.Errorf("%s: missing %q", f, want)
		}
		if n := strings.Count(df, "COPY --from=storage-builder "); n != 1 {
			t.Errorf("%s: %d COPY --from=storage-builder lines, want exactly the CLI's", f, n)
		}
	}
	slices.Sort(checked)
	want := []string{"../../images/harness/Dockerfile"}
	if !slices.Equal(checked, want) {
		t.Fatalf("Dockerfiles with a storage-builder stage = %q, want %q (update the image lists in TRUST_MODEL.md/.zh.md, QUIRKS.md, ARCHITECTURE.md/.zh.md and downloadTo's comment)", checked, want)
	}
}

// TestGoMod_DoesNotReplaceStorageClient: the images install the download
// CLI from upstream at the version go.mod requires, so a replace of
// 0g-storage-client would have sealed upload with one client and download
// with another. go list -m reports the required version even for a
// replaced module, so the version alone does not show it.
func TestGoMod_DoesNotReplaceStorageClient(t *testing.T) {
	b, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "//")
		if left, _, ok := strings.Cut(line, "=>"); ok && strings.Contains(left, "github.com/0gfoundation/0g-storage-client") {
			t.Errorf("go.mod:%d replaces 0g-storage-client; the images' CLI would no longer match the SDK sealed links", i+1)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func storageClientArg(t *testing.T) string {
	t.Helper()
	stage := dockerStage(readFile(t, "../../images/harness/Dockerfile"), "storage-builder")
	var versions []string
	for _, line := range strings.Split(stage, "\n") {
		if v, ok := strings.CutPrefix(line, "ARG STORAGE_CLIENT_VERSION="); ok {
			versions = append(versions, strings.TrimSpace(v))
		}
	}
	if len(versions) != 1 || versions[0] == "" {
		t.Fatalf("storage-builder stage sets STORAGE_CLIENT_VERSION %d times (%q), want once with a version", len(versions), versions)
	}
	return versions[0]
}

func goModRequire(t *testing.T, gomod, module string) string {
	t.Helper()
	var versions []string
	for _, line := range strings.Split(gomod, "\n") {
		line, _, _ = strings.Cut(line, "//")
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "require" {
			f = f[1:]
		}
		if len(f) == 2 && f[0] == module {
			versions = append(versions, f[1])
		}
	}
	if len(versions) != 1 {
		t.Fatalf("go.mod requires %s %d times (%q), want once", module, len(versions), versions)
	}
	return versions[0]
}

func TestDockerfile_StorageClientMatchesGoMod(t *testing.T) {
	const module = "github.com/0gfoundation/0g-storage-client"
	arg := storageClientArg(t)
	req := goModRequire(t, readFile(t, "../../go.mod"), module)
	if arg != req {
		t.Fatalf("the image installs %s@%s (STORAGE_CLIENT_VERSION in images/harness/Dockerfile), but go.mod requires %s; set both to the same version", module, arg, req)
	}
}

func TestGoModRequire_ReadsTheRequire(t *testing.T) {
	const module = "github.com/0gfoundation/0g-storage-client"
	for _, c := range []struct{ name, gomod, want string }{
		{"block", "module x\n\nrequire (\n\t// note\n\t" + module + " v1.2.3\n\tgithub.com/0gfoundation/0g-storage-client-other v9.9.9\n)\n", "v1.2.3"},
		{"single line", "module x\nrequire " + module + " v1.0.0 // indirect\n", "v1.0.0"},
	} {
		if got := goModRequire(t, c.gomod, module); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
