// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package arch

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// These checks hold #3154: the integration image is named by its inputs, not
// the tree, and the suites run the checkout streamed in at run time.

const itSourceScript = "build/docker/devcontainer/it-source.sh"

// makeItImage prints `make -s it-image` with vars on the command line.
func makeItImage(t *testing.T, vars ...string) string {
	t.Helper()
	args := append([]string{"-s", "--no-print-directory", "it-image", "APT_REFRESH=test", "APK_INDEX_SUM=none"}, vars...)
	cmd := exec.Command("make", args...)
	cmd.Dir = repoRoot(t)
	cmd.Env = makeEnv()
	out, err := cmd.Output()
	require.NoError(t, err, "make -s it-image %v", vars)
	tag := strings.TrimSpace(string(out))
	require.Regexp(t, `^go-trusted-platform-ci-it:[0-9a-f]{16}$`, tag)
	return tag
}

// writeProbe writes an untracked, unignored file at the repository root for
// the test's duration: a tree change no image input sees.
func writeProbe(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(repoRoot(t), name)
	_, err := os.Lstat(p)
	require.True(t, errors.Is(err, os.ErrNotExist), "%s already exists", p)
	require.NoError(t, os.WriteFile(p, []byte("a tree change no image input sees\n"), 0o600))
	t.Cleanup(func() { _ = os.Remove(p) })
	return name
}

// TestITImageTagIgnoresTheTree: a tree change outside the image's inputs (an
// untracked file here; a merge-queue ref's new tree in CI) names the same
// image, so the queue pulls main's; the inputs still move it.
func TestITImageTagIgnoresTheTree(t *testing.T) {
	before := makeItImage(t)
	writeProbe(t, "it-image-tag-probe-3154.txt")
	require.Equal(t, before, makeItImage(t), "an untracked file outside the image's inputs moved the integration image tag")

	require.NotEqual(t, before, makeItImage(t, "IT_WARM_CACHE=0"), "the stage is an input")
	require.NotEqual(t, before, makeItImage(t, "APK_INDEX_SUM=other"), "the package keys are an input")
	require.NotEqual(t, before, makeItImage(t, "TEST_BUILD_TAGS=integration other"), "the warm cache's build tags are an input")

	inputs := makeVariable(t, "IT_BASE_INPUTS")
	for _, f := range []string{"go.mod", "go.sum", "build/docker/devcontainer/Dockerfile", "scripts/tool-pins.sh", itSourceScript} {
		require.Contains(t, inputs, f, "the integration image tag does not hash %s", f)
	}
}

// tarNames lists the entries of a tar stream.
func tarNames(t *testing.T, data []byte) []string {
	t.Helper()
	var names []string
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names
		}
		require.NoError(t, err)
		names = append(names, h.Name)
	}
}

// TestITSourceTarIsTheCheckout: the stream integration-test pipes into the
// service holds the tracked files and the untracked ones .gitignore keeps,
// and nothing git ignores.
func TestITSourceTarIsTheCheckout(t *testing.T) {
	probe := writeProbe(t, "it-source-tar-probe-3154.txt")
	cmd := exec.Command("make", "-s", "--no-print-directory", "it-source-tar", "APT_REFRESH=test")
	cmd.Dir = repoRoot(t)
	cmd.Env = makeEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, "make -s it-source-tar: %s", stderr.String())
	names := tarNames(t, out)
	for _, f := range []string{"Makefile", "go.sum", "build/docker/devcontainer/run-integration-tests.sh", itSourceScript, probe} {
		require.Contains(t, names, f)
	}
	for _, n := range names {
		require.False(t, n == ".git" || strings.HasPrefix(n, ".git/"), "the stream carries git metadata: %s", n)
		require.NotEqual(t, ".devcontainer/.env", n, "the stream carries the forge credential file")
	}
}

// TestIntegrationTestStreamsTheCheckout: the suites' compose run reads the
// stream on stdin, with the source mode it-source.sh requires, and the
// service runs it-source.sh, which the image carries before the tree's copy.
func TestIntegrationTestStreamsTheCheckout(t *testing.T) {
	out := makeDryRun(t, []string{"integration-test"}, "IT_PREBUILT=1")
	var run string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "run -T --rm -e GO_TRUSTED_PLATFORM_IT_SOURCE=stdin integration ") {
			run = line
		}
	}
	require.NotEmpty(t, run, "integration-test does not run the integration service on the streamed checkout:\n%s", out)
	require.Contains(t, out, "tar --null --no-recursion -T - -cf -; } | HOST_UID=", "the compose run does not read the checkout's tar on stdin")

	data, err := os.ReadFile(filepath.Join(repoRoot(t), devcontainerCompose))
	require.NoError(t, err)
	var doc struct {
		Services map[string]struct {
			Entrypoint []string `yaml:"entrypoint"`
		} `yaml:"services"`
	}
	require.NoError(t, yaml.Unmarshal(data, &doc))
	require.Equal(t, []string{"/usr/local/bin/entrypoint.sh", "bash", "/usr/local/lib/devcontainer/it-source.sh"}, doc.Services["integration"].Entrypoint)

	df, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", "Dockerfile"))
	require.NoError(t, err)
	cp := strings.Index(string(df), "COPY "+itSourceScript+" /usr/local/lib/devcontainer/it-source.sh")
	tree := strings.Index(string(df), "COPY . /workspace")
	require.GreaterOrEqual(t, cp, 0, "the image does not carry it-source.sh")
	require.Less(t, cp, tree, "it-source.sh is copied after the tree, so a tree change rebuilds its layer")
}

// tarOf builds a tar stream of files (name to content, mode 0755).
func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

// runItSource runs it-source.sh with source mode src on a workspace holding a
// file of the image's tree, with stdin.
func runItSource(t *testing.T, src string, stdin []byte, args ...string) (workspace, out string, err error) {
	t.Helper()
	workspace = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(workspace, "stale-from-image.txt"), []byte("image tree\n"), 0o600))
	cmd := exec.Command("bash", append([]string{filepath.Join(repoRoot(t), itSourceScript)}, args...)...)
	cmd.Env = append(os.Environ(), "GO_TRUSTED_PLATFORM_IT_WORKSPACE="+workspace, "GO_TRUSTED_PLATFORM_IT_SOURCE="+src)
	cmd.Stdin = bytes.NewReader(stdin)
	b, err := cmd.CombinedOutput()
	return workspace, string(b), err
}

// TestITSourceRunsTheStreamedTree: it-source.sh replaces the image's tree
// with the stream and runs the stream's own runner with its arguments, and
// refuses before any runner starts on an unset or unknown source, a stream
// that is not a tar, and a tree without the runner.
func TestITSourceRunsTheStreamedTree(t *testing.T) {
	runner := "#!/bin/bash\necho \"ran in $PWD: $*\"\n"
	stream := tarOf(t, map[string]string{
		"build/docker/devcontainer/run-integration-tests.sh": runner,
		"pkg/x/x.go": "package x\n",
	})

	t.Run("the streamed tree runs", func(t *testing.T) {
		ws, out, err := runItSource(t, "stdin", stream, "leg-1", "integration tags")
		require.NoError(t, err, out)
		require.Contains(t, out, "ran in "+ws+": leg-1 integration tags")
		require.NoFileExists(t, filepath.Join(ws, "stale-from-image.txt"), "a file of the image's tree survived")
		require.FileExists(t, filepath.Join(ws, "pkg", "x", "x.go"))
	})

	for name, tc := range map[string]struct {
		src   string
		stdin []byte
		want  string
	}{
		"an unset source":       {"", stream, "GO_TRUSTED_PLATFORM_IT_SOURCE is unset"},
		"an unknown source":     {"image", stream, "unknown GO_TRUSTED_PLATFORM_IT_SOURCE"},
		"a stream not a tar":    {"stdin", []byte("not a tar archive, just text long enough to be read as a header block"), "could not unpack"},
		"an empty stream":       {"stdin", nil, "could not unpack"},
		"a tree with no runner": {"stdin", tarOf(t, map[string]string{"pkg/x/x.go": "package x\n"}), "has no build/docker/devcontainer/run-integration-tests.sh"},
	} {
		t.Run(name, func(t *testing.T) {
			_, out, err := runItSource(t, tc.src, tc.stdin, "all", "integration")
			require.Error(t, err, "it-source.sh accepted %s: %s", name, out)
			require.Contains(t, out, tc.want)
			require.NotContains(t, out, "ran in ", "a runner started on %s", name)
		})
	}
}
