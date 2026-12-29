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
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// platformdStub records its arguments. An --init start then does what
// INIT_FAILURE says: fail with that message, or serve until it is stopped.
const platformdStub = `#!/bin/bash
if [ "$1" = --init ] && [ -n "$INIT_FAILURE" ]; then
  echo "init" >> "$STUB_LOG"
  echo "$INIT_FAILURE" >&2
  exit 3
fi
trap 'echo stopped >> "$STUB_LOG"; exit 0' TERM
[ "$1" = --init ] && echo "init" >> "$STUB_LOG" || echo "$*" >> "$STUB_LOG"
while :; do sleep 0.05; done
`

// localhostExample is one entrypoint of examples/docker/localhost, run on the
// host with the container's paths below a temporary root.
type localhostExample struct {
	t       *testing.T
	root    string
	cmd     *exec.Cmd
	done    chan error
	initErr string
}

// newLocalhostExample prepares role's entrypoint. platformd's port is a closed
// one unless listen is set.
func newLocalhostExample(t *testing.T, role string, listen bool) *localhostExample {
	t.Helper()
	e := &localhostExample{t: t, root: t.TempDir(), done: make(chan error, 1)}
	// The image creates the platform directory, so it proves nothing about init.
	for _, dir := range []string{"tmp", "data/trusted-data/platform"} {
		require.NoError(t, os.MkdirAll(filepath.Join(e.root, dir), 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(e.root, "platformd"), []byte(platformdStub), 0o755))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	if listen {
		t.Cleanup(func() { _ = listener.Close() })
	} else {
		require.NoError(t, listener.Close())
	}

	repo := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(repo, "examples", "docker", "localhost", role, "entrypoint.sh"))
	require.NoError(t, err)
	text := strings.NewReplacer(
		"/usr/local/lib/wait-for.sh", filepath.Join(repo, "build", "docker", "devcontainer", "wait-for.sh"),
		"/usr/local/bin/platformd", filepath.Join(e.root, "platformd"),
		"/opt/trusted-platform", filepath.Join(e.root, "data"),
		"127.0.0.1/8443", "127.0.0.1/"+port,
		"127.0.0.1/9443", "127.0.0.1/"+port,
		"/tmp/", filepath.Join(e.root, "tmp")+"/",
	).Replace(string(script))
	require.NoError(t, os.WriteFile(filepath.Join(e.root, "entrypoint.sh"), []byte(text), 0o755))
	return e
}

func (e *localhostExample) marker() string {
	return filepath.Join(e.root, "data", "trusted-data", ".initialized")
}

// start runs the entrypoint in its own process group, which the test ends.
func (e *localhostExample) start() {
	e.t.Helper()
	e.cmd = exec.Command("bash", filepath.Join(e.root, "entrypoint.sh"))
	e.cmd.Env = append(os.Environ(), "TPM_SIMULATOR=false", "INIT_FAILURE="+e.initErr, "STUB_LOG="+filepath.Join(e.root, "calls.log"))
	e.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(e.t, e.cmd.Start())
	e.t.Cleanup(func() { _ = syscall.Kill(-e.cmd.Process.Pid, syscall.SIGKILL) })
	go func() { e.done <- e.cmd.Wait() }()
}

func (e *localhostExample) calls() []string {
	data, _ := os.ReadFile(filepath.Join(e.root, "calls.log"))
	return strings.Fields(strings.ReplaceAll(string(data), "serve --enable-mtls", "serve"))
}

func (e *localhostExample) waitCalls(want ...string) {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return len(e.calls()) >= len(want) }, 10*time.Second, 20*time.Millisecond)
	require.Equal(e.t, want, e.calls())
}

// waitExit returns the entrypoint's exit status.
func (e *localhostExample) waitExit() int {
	e.t.Helper()
	select {
	case <-e.done:
		return e.cmd.ProcessState.ExitCode()
	case <-time.After(10 * time.Second):
		e.t.Fatal("the entrypoint did not end")
		return -1
	}
}

// TestLocalhostExampleStopReachesPlatformd pins that the container's stop
// signal, which goes to the entrypoint alone, stops platformd on the first and
// on later starts.
func TestLocalhostExampleStopReachesPlatformd(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		for start, call := range map[string]string{"first": "init", "later": "serve"} {
			t.Run(role+" "+start, func(t *testing.T) {
				e := newLocalhostExample(t, role, false)
				if start == "later" {
					require.NoError(t, os.WriteFile(e.marker(), nil, 0o644))
				}
				e.start()
				e.waitCalls(call)
				require.NoError(t, e.cmd.Process.Signal(syscall.SIGTERM))
				require.Equal(t, 0, e.waitExit())
				require.Equal(t, []string{call, "stopped"}, e.calls())
			})
		}
	}
}

// TestLocalhostExampleMarksAListeningPlatform pins that a first start counts as
// done once platformd listens, without waiting for it to stop.
func TestLocalhostExampleMarksAListeningPlatform(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			e := newLocalhostExample(t, role, true)
			e.start()
			require.Eventually(t, func() bool {
				_, err := os.Stat(e.marker())
				return err == nil
			}, 10*time.Second, 20*time.Millisecond)
		})
	}
}

// TestLocalhostExampleFailedInitEndsTheContainer pins that a failed first start
// ends the container with platformd's status and is not marked as done.
func TestLocalhostExampleFailedInitEndsTheContainer(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			e := newLocalhostExample(t, role, false)
			e.initErr = "FATAL: App initialization failed: the TPM is in lockout"
			e.start()
			require.Equal(t, 3, e.waitExit())
			require.Equal(t, []string{"init"}, e.calls())
			require.NoFileExists(t, e.marker())
		})
	}
}

// TestLocalhostExampleClientAcceptsAFailedEnrollment pins the one accepted
// failure: the message the ACME client gives when the server cannot validate
// the enrollment challenge.
func TestLocalhostExampleClientAcceptsAFailedEnrollment(t *testing.T) {
	e := newLocalhostExample(t, "client", false)
	e.initErr = "FATAL: App initialization failed: enrollment failed: authorization failed: acme: authorization error"
	e.start()
	e.waitCalls("init", "serve")
	require.FileExists(t, e.marker())
	require.NoError(t, e.cmd.Process.Signal(syscall.SIGTERM))
	require.Equal(t, 0, e.waitExit())
}
