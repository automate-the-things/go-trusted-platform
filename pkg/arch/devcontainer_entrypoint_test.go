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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// entrypointGoStub answers `go version` and, for a build, writes a program at
// the -o path that names itself and its arguments.
const entrypointGoStub = `#!/bin/bash
echo "go $*" >> "$ENTRYPOINT_STUB_LOG"
out=
while [ $# -gt 0 ]; do
  [ "$1" = -o ] && out=$2
  shift
done
[ -n "$out" ] || { echo "go version stub"; exit 0; }
printf '#!/bin/bash\necho "fresh platformd $1"\n' > "$out"
chmod +x "$out"
`

// entrypointHarness runs the devcontainer's entrypoint.sh on the host: the
// container's paths point below a temporary root, and PATH holds the stubs and
// the few host tools the script needs, so a tool without a stub is missing.
type entrypointHarness struct {
	t      *testing.T
	root   string
	bin    string
	bash   string
	script string
}

func newEntrypointHarness(t *testing.T) *entrypointHarness {
	t.Helper()
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	// A short root: a Unix socket path is limited to 108 bytes.
	root, err := os.MkdirTemp("", "dc-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	h := &entrypointHarness{t: t, root: root, bin: filepath.Join(root, "bin"), bash: bash, script: filepath.Join(root, "entrypoint.sh")}
	require.NoError(t, os.MkdirAll(h.bin, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "ws", "bin"), 0o755))
	for _, name := range []string{"cat", "chmod", "head", "mkdir", "sleep"} {
		path, err := exec.LookPath(name)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(path, filepath.Join(h.bin, name)))
	}
	h.stub("go", entrypointGoStub)
	h.stub("make", "#!/bin/bash\necho \"make $*\" >> \"$ENTRYPOINT_STUB_LOG\"\necho 'tag_a tag_b'\n")
	h.stub("pgrep", "#!/bin/bash\nexit 1\n")
	for _, name := range []string{"swtpm", "qemu-system-x86_64", "ovs-vsctl", "xorriso", "tpm2_startup", "cryptsetup"} {
		h.stub(name, "#!/bin/bash\necho '"+name+" stub 1.0'\necho 'second line'\n")
	}
	text := strings.NewReplacer(
		"/usr/local/lib/devcontainer/", filepath.Join(repoRoot(t), "build", "docker", "devcontainer")+"/",
		"/usr/local/go/bin:", "",
		"/workspace", filepath.Join(root, "ws"),
		"/tmp/platformd", filepath.Join(root, "platformd"),
		"/run/platformd", filepath.Join(root, "run-platformd"),
	).Replace(devcontainerFile(t, "entrypoint.sh"))
	require.NoError(t, writeExecutable(h.script, []byte(text), 0o755))
	return h
}

func (h *entrypointHarness) stub(name, body string) {
	h.t.Helper()
	require.NoError(h.t, writeExecutable(filepath.Join(h.bin, name), []byte(body), 0o755))
}

func (h *entrypointHarness) remove(name string) {
	h.t.Helper()
	require.NoError(h.t, os.Remove(filepath.Join(h.bin, name)))
}

// run runs bash with args in the harness's environment.
func (h *entrypointHarness) run(args ...string) (string, error) {
	cmd := exec.Command(h.bash, args...)
	cmd.Dir = h.root
	cmd.Env = []string{
		"PATH=" + h.bin,
		"HOME=" + h.root,
		"GOPATH=" + filepath.Join(h.root, "gopath"),
		"PLATFORM_SOCKET_PATH=" + h.socket(),
		"ENTRYPOINT_STUB_LOG=" + filepath.Join(h.root, "calls.log"),
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (h *entrypointHarness) socket() string { return filepath.Join(h.root, "p.sock") }

// TestDevcontainerVerifyFailsOnAMissingTool: `make devcontainer-verify` is the
// check of the image, so it fails when a tool is missing or cannot run.
func TestDevcontainerVerifyFailsOnAMissingTool(t *testing.T) {
	t.Parallel()
	h := newEntrypointHarness(t)
	out, err := h.run(h.script, "verify")
	require.NoError(t, err, out)
	require.Contains(t, out, "swtpm:        swtpm stub 1.0\n")
	require.NotContains(t, out, "second line")
	require.NotContains(t, out, "NOT FOUND")

	for tool, label := range map[string]string{
		"go":                 "Go:",
		"swtpm":              "swtpm:",
		"qemu-system-x86_64": "QEMU:",
		"ovs-vsctl":          "OVS:",
		"xorriso":            "xorriso:",
	} {
		t.Run(tool, func(t *testing.T) {
			h := newEntrypointHarness(t)
			h.remove(tool)
			out, err := h.run(h.script, "verify")
			require.Error(t, err, "verify passes without %s:\n%s", tool, out)
			require.Regexp(t, `(?m)^`+label+` +NOT FOUND$`, out)
			require.Contains(t, out, "Device Status:", "the report stops at the missing tool")

			h.stub(tool, "#!/bin/bash\necho 'cannot open shared object file' >&2\nexit 127\n")
			out, err = h.run(h.script, "verify")
			require.Error(t, err, "verify passes although %s cannot run:\n%s", tool, out)
			require.Regexp(t, `(?m)^`+label+` +CANNOT RUN`, out)
		})
	}
}

// TestDevcontainerPlatformdStartBuildsTheMountedSource: a bin/platformd in the
// workspace may be older than the source, so platformd-start never runs it.
func TestDevcontainerPlatformdStartBuildsTheMountedSource(t *testing.T) {
	h := newEntrypointHarness(t)
	stale := filepath.Join(h.root, "ws", "bin", "platformd")
	body := []byte("#!/bin/bash\necho 'stale platformd'\n")
	require.NoError(t, writeExecutable(stale, body, 0o755))
	l, err := net.Listen("unix", h.socket())
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	out, err := h.run(h.script, "platformd-start")
	require.NoError(t, err, out)
	require.Contains(t, out, "fresh platformd serve")
	require.NotContains(t, out, "stale platformd")
	after, err := os.ReadFile(stale)
	require.NoError(t, err)
	require.Equal(t, body, after, "platformd-start writes into the mounted workspace")
	calls, err := os.ReadFile(filepath.Join(h.root, "calls.log"))
	require.NoError(t, err)
	require.Contains(t, string(calls), "-tags tag_a tag_b ", "platformd is built without the tags of make build")

	h.stub("go", "#!/bin/bash\necho 'build failed' >&2\nexit 1\n")
	out, err = h.run(h.script, "platformd-start")
	require.Error(t, err, "platformd-start passes although the build failed:\n%s", out)
	require.NotContains(t, out, "platformd serve")
}

// TestDevcontainerImageBuildFailsOnAMissingTool runs the Dockerfile's own
// check of the installed tools.
func TestDevcontainerImageBuildFailsOnAMissingTool(t *testing.T) {
	t.Parallel()
	var step string
	for _, run := range dockerfileRuns(devcontainerFile(t, "Dockerfile")) {
		if strings.Contains(run.Text, "=== Installation Verification ===") {
			step = run.Text
		}
	}
	require.NotEmpty(t, step, "the Dockerfile has no installation check")
	h := newEntrypointHarness(t)
	out, err := h.run("-c", step)
	require.NoError(t, err, out)
	for _, tool := range []string{"go", "swtpm", "qemu-system-x86_64", "ovs-vsctl", "xorriso", "tpm2_startup", "cryptsetup"} {
		h := newEntrypointHarness(t)
		h.remove(tool)
		out, err := h.run("-c", step)
		require.Error(t, err, "the image builds without %s:\n%s", tool, out)
		require.Contains(t, out, tool+" is not installed")
	}
}
