// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package swtpm

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startStandIn starts script under sh as a stand-in for the swtpm daemon and
// waits until it prints "ready", so any signal disposition it sets is in
// place before the test signals it. stdin stays open until the test ends.
func startStandIn(t *testing.T, script string) *SWTPM {
	t.Helper()

	cmd := exec.Command("sh", "-c", script)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := stdin.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	})
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())

	line, err := bufio.NewReader(stdout).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "ready\n", line)

	s := &SWTPM{
		config: &Config{StateDir: t.TempDir()},
		logger: logging.DefaultLogger(),
		cmd:    cmd,
		pid:    cmd.Process.Pid,
	}
	s.watchExit(cmd)
	return s
}

func exitSignal(t *testing.T, err error) syscall.Signal {
	t.Helper()

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	require.True(t, status.Signaled())
	return status.Signal()
}

func TestStop_ProcessExitsOnSIGTERM(t *testing.T) {
	s := startStandIn(t, "echo ready; exec cat")
	exitCh := s.exitCh

	require.NoError(t, s.Stop())

	<-exitCh
	assert.Equal(t, syscall.SIGTERM, exitSignal(t, s.exitErr))
	assert.False(t, s.IsRunning())
	assert.Nil(t, s.cmd)
}

func TestStop_KillsProcessThatIgnoresSIGTERM(t *testing.T) {
	restore := stopGracePeriod
	stopGracePeriod = 0
	t.Cleanup(func() { stopGracePeriod = restore })

	s := startStandIn(t, `trap "" TERM; echo ready; exec cat`)
	exitCh := s.exitCh

	require.NoError(t, s.Stop())

	<-exitCh
	assert.Equal(t, syscall.SIGKILL, exitSignal(t, s.exitErr))
	assert.False(t, s.IsRunning())
}

func TestStop_WithoutProcessReportsNotRunning(t *testing.T) {
	s := &SWTPM{
		config: &Config{StateDir: t.TempDir()},
		logger: logging.DefaultLogger(),
	}

	require.ErrorIs(t, s.Stop(), ErrNotRunning)
}

// stateFile is the file swtpm keeps the permanent TPM state in.
const stateFile = "tpm2-00.permall"

// selfEndingSWTPM is a stand-in swtpm that changes the state "old" to "new" in
// the directory it runs in and ends by itself, as swtpm does when QEMU quits.
// On any other state it idles until it is signalled.
const selfEndingSWTPM = `#!/bin/sh
state="${3#dir=}/` + stateFile + `"
if [ "$(cat "$state")" = old ]; then
	printf new > "$state"
	exit 0
fi
exec sleep 300
`

// newRelocatedSWTPM returns an SWTPM with the state "old" whose socket path is
// past the Unix limit, so Start runs it from a run directory.
func newRelocatedSWTPM(t *testing.T) *SWTPM {
	t.Helper()

	root, err := os.MkdirTemp("/tmp", "swtpm-")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(root)) })
	stateDir := filepath.Join(root, "bundle", "tpm")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, stateFile), []byte("old"), 0o600))
	return &SWTPM{
		config: &Config{StateDir: stateDir, SocketPath: filepath.Join(stateDir, strings.Repeat("s", unixSocketPathMax), "swtpm.sock")},
		logger: logging.DefaultLogger(),
	}
}

func readState(t *testing.T, dir string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	require.NoError(t, err)
	return string(data)
}

func TestStop_ProcessEndedByItself(t *testing.T) {
	fakeSWTPMScriptOnPath(t, selfEndingSWTPM)
	s := newRelocatedSWTPM(t)
	configured := s.SocketPath()
	require.NoError(t, s.Start(context.Background()))
	runDir := filepath.Dir(s.SocketPath())
	<-s.exitCh
	require.False(t, s.IsRunning())

	require.NoError(t, s.Stop())

	assert.Equal(t, "new", readState(t, s.StateDir()))
	assert.NoDirExists(t, runDir)
	assert.Equal(t, configured, s.SocketPath())
	require.ErrorIs(t, s.Stop(), ErrNotRunning)
}

// A daemon that ended by itself leaves nothing to stop, so the next Start does
// the clean-up and begins with the state the ended daemon left.
func TestStart_AfterProcessEndedByItself(t *testing.T) {
	fakeSWTPMScriptOnPath(t, selfEndingSWTPM)
	s := newRelocatedSWTPM(t)
	require.NoError(t, s.Start(context.Background()))
	ended := filepath.Dir(s.SocketPath())
	<-s.exitCh

	require.NoError(t, s.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, s.Stop()) })

	assert.Equal(t, "new", readState(t, filepath.Dir(s.SocketPath())))
	assert.NoDirExists(t, ended)
	assert.True(t, s.IsRunning())
	require.ErrorIs(t, s.Start(context.Background()), ErrAlreadyRunning)
}

// The process can end after Stop saw it running and before Stop signals it.
func TestStop_ProcessEndsBeforeTheSignal(t *testing.T) {
	fakeSWTPMScriptOnPath(t, selfEndingSWTPM)
	s := newRelocatedSWTPM(t)
	require.NoError(t, s.Start(context.Background()))
	<-s.exitCh
	s.exited.Store(false)
	require.ErrorIs(t, s.cmd.Process.Signal(syscall.SIGTERM), os.ErrProcessDone)

	require.NoError(t, s.Stop())

	assert.Equal(t, "new", readState(t, s.StateDir()))
	assert.Nil(t, s.cmd)
}

// While the newest state cannot be copied back, the run directory holds its
// only copy: it stays, and no daemon starts on the older state.
func TestStart_RefusesWhileTheStateCannotBeCopiedBack(t *testing.T) {
	fakeSWTPMScriptOnPath(t, selfEndingSWTPM)
	s := newRelocatedSWTPM(t)
	require.NoError(t, s.Start(context.Background()))
	runDir := filepath.Dir(s.SocketPath())
	<-s.exitCh

	// A state file that is a symbolic link is never written.
	target := filepath.Join(s.StateDir(), stateFile)
	require.NoError(t, os.Rename(target, target+".old"))
	require.NoError(t, os.Symlink(target+".old", target))

	require.ErrorIs(t, s.Stop(), ErrNotOwned)
	require.ErrorIs(t, s.Start(context.Background()), ErrNotOwned)
	assert.False(t, s.IsRunning())
	assert.Equal(t, "new", readState(t, runDir))

	require.NoError(t, os.Remove(target))
	require.NoError(t, s.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, s.Stop()) })
	assert.Equal(t, "new", readState(t, filepath.Dir(s.SocketPath())))
	assert.NoDirExists(t, runDir)
}
