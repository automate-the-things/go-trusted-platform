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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// swtpmStub stands in for swtpm: `exec -a swtpm` keeps the command line a
// real `swtpm socket` has, and the test binary (takeoverDaemonEnv) serves the
// --server socket until SIGTERM.
const swtpmStub = `#!/bin/bash
path=
for a in "$@"; do
    case "$a" in
        type=unixio,path=*) [ -z "$path" ] && path="${a#type=unixio,path=}" ;;
    esac
done
ARCH_TEST_TAKEOVER_DAEMON="$path" exec -a swtpm "$ARCH_TEST_BIN" "$@"
`

// swtpmSetupStub writes a fresh random permanent state, as swtpm_setup does,
// and counts its runs in $SWTPM_SETUP_LOG.
const swtpmSetupStub = `#!/bin/bash
dir=
while [ $# -gt 0 ]; do
    [ "$1" = --tpmstate ] && dir="$2"
    shift
done
head -c 32 /dev/urandom > "$dir/tpm2-00.permall"
echo run >> "$SWTPM_SETUP_LOG"
`

type swtpmHarness struct {
	t       *testing.T
	root    string
	dir     string
	pidfile string
	env     []string
}

func newSwtpmHarness(t *testing.T) *swtpmHarness {
	t.Helper()
	// A short root: a Unix socket path is limited to 108 bytes.
	root, err := os.MkdirTemp("", "swtpm-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bin := filepath.Join(root, "bin")
	require.NoError(t, os.Mkdir(bin, 0o755))
	for name, body := range map[string]string{
		"swtpm":         swtpmStub,
		"swtpm_setup":   swtpmSetupStub,
		"swtpm_localca": "#!/bin/bash\nexit 0\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755))
	}
	self, err := os.Executable()
	require.NoError(t, err)
	h := &swtpmHarness{
		t:       t,
		root:    root,
		dir:     filepath.Join(root, "tpm"),
		pidfile: filepath.Join(root, "swtpm.pid"),
	}
	h.env = append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"ARCH_TEST_BIN="+self,
		"SWTPM_DIR="+h.dir,
		"SWTPM_PIDFILE="+h.pidfile,
		"SWTPM_SETUP_LOG="+filepath.Join(root, "setup.log"),
		"WAIT_FOR_INTERVAL=0.05",
	)
	t.Cleanup(func() { _, _ = h.run("stop_swtpm") })
	return h
}

// run sources the devcontainer's swtpm libraries and runs fn.
func (h *swtpmHarness) run(fn string) (string, error) {
	lib := filepath.Join(repoRoot(h.t), "build", "docker", "devcontainer")
	script := "set -e\n" +
		"source " + filepath.Join(lib, "wait-for.sh") + "\n" +
		"source " + filepath.Join(lib, "swtpm-provision.sh") + "\n" +
		"source " + filepath.Join(lib, "swtpm-instance.sh") + "\n" +
		fn + "\n"
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = h.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (h *swtpmHarness) start() int {
	h.t.Helper()
	out, err := h.run("start_swtpm")
	require.NoError(h.t, err, out)
	raw, err := os.ReadFile(h.pidfile)
	require.NoError(h.t, err)
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	require.NoError(h.t, err)
	require.True(h.t, alive(pid), "swtpm %d is not running after start_swtpm:\n%s", pid, out)
	return pid
}

func (h *swtpmHarness) permall() []byte {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.dir, "tpm2-00.permall"))
	require.NoError(h.t, err)
	return b
}

func (h *swtpmHarness) setupRuns() int {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.root, "setup.log"))
	require.NoError(h.t, err)
	return strings.Count(string(b), "run")
}

func alive(pid int) bool {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(stat)
	if i := strings.LastIndex(s, ") "); i >= 0 && len(s) > i+2 {
		return s[i+2] != 'Z'
	}
	return true
}

// TestDevcontainerSwtpmStartReusesItsOwnInstance pins #3108 (Codex P1 on
// #3084): `entrypoint.sh swtpm-start` run again reuses the healthy instance,
// a restart keeps the provisioned state (the EK the TPM identity rests on),
// and neither start nor stop touches an emulator on another state directory,
// such as a QEMU guest's.
func TestDevcontainerSwtpmStartReusesItsOwnInstance(t *testing.T) {
	h := newSwtpmHarness(t)

	// The unrelated emulator: a `swtpm socket` on its own state directory.
	other := filepath.Join(h.root, "guest")
	require.NoError(t, os.Mkdir(other, 0o755))
	guest := exec.Command(filepath.Join(h.root, "bin", "swtpm"), "socket", "--tpm2",
		"--tpmstate", "dir="+other, "--server", "type=unixio,path="+filepath.Join(other, "swtpm.sock"))
	guest.Env = h.env
	require.NoError(t, guest.Start())
	exited := make(chan struct{})
	go func() { _ = guest.Wait(); close(exited) }()
	t.Cleanup(func() { _ = guest.Process.Signal(syscall.SIGTERM); <-exited })
	require.Eventually(t, func() bool {
		fi, err := os.Stat(filepath.Join(other, "swtpm.sock"))
		return err == nil && fi.Mode()&os.ModeSocket != 0
	}, 10*time.Second, 20*time.Millisecond, "the guest emulator never served its socket")

	first := h.start()
	state := h.permall()
	require.Equal(t, 1, h.setupRuns())

	// Started again while healthy: the same instance, the same state.
	require.Equal(t, first, h.start(), "a second swtpm-start replaced the running instance")
	require.Equal(t, state, h.permall(), "a second swtpm-start reprovisioned the TPM")
	require.Equal(t, 1, h.setupRuns())

	// Stopped and started: a new process on the preserved state.
	out, err := h.run("stop_swtpm")
	require.NoError(t, err, out)
	require.Eventually(t, func() bool { return !alive(first) }, 5*time.Second, 20*time.Millisecond, "stop_swtpm left its instance running")
	second := h.start()
	require.NotEqual(t, first, second)
	require.Equal(t, state, h.permall(), "a restart lost the provisioned TPM state")
	require.Equal(t, 1, h.setupRuns())

	// A stale pid file and a dead instance's socket do not count as running.
	require.NoError(t, syscall.Kill(second, syscall.SIGKILL))
	require.Eventually(t, func() bool { return !alive(second) }, 5*time.Second, 20*time.Millisecond)
	require.NoError(t, os.WriteFile(h.pidfile, []byte("999999\n"), 0o644))
	third := h.start()
	require.NotEqual(t, second, third)

	select {
	case <-exited:
		t.Fatal("start_swtpm or stop_swtpm killed the emulator on another state directory")
	default:
	}
}
