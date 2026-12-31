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

package commands

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/vpn"
)

// lockHelperSocket names, for the test binary run as a helper process, the
// control socket whose lock it takes.
const lockHelperSocket = "GATEWAYD_TEST_LOCK_SOCKET"

var errLockTest = errors.New("the start ends here")

// requireLocked requires err to be the refusal of process name's lock in dir.
func requireLocked(t *testing.T, err error, name, dir string) {
	t.Helper()
	var locked *serviceLockedError
	require.ErrorAs(t, err, &locked)
	assert.Equal(t, serviceLockedError{process: name, path: filepath.Join(dir, name+".lock")}, *locked)
}

// lockedDefinitions are the processes that have a clean-up step.
func lockedDefinitions() []process.Definition {
	var out []process.Definition
	for _, def := range process.Definitions() {
		if def.HasCleanup {
			out = append(out, def)
		}
	}
	return out
}

// allInOneConfig is a gateway whose services gatewayd serve hosts itself, with
// dir as its runtime directory.
func allInOneConfig(t *testing.T, dir string) string {
	t.Helper()
	return bgpOnlyConfig(t) + fmt.Sprintf("process:\n  enabled: false\n  runtime-dir: %s\n", dir)
}

// messageHandler calls on with every message logged.
type messageHandler struct {
	slog.Handler
	on func(message string)
}

func (h messageHandler) Handle(_ context.Context, record slog.Record) error {
	h.on(record.Message)
	return nil
}

func TestServiceLock_CleanupRefusedBeforeTheSocketIsBound(t *testing.T) {
	for _, def := range lockedDefinitions() {
		t.Run(def.Name, func(t *testing.T) {
			dir := shortSocketDir(t)
			opts := serviceTestOptions(t)
			opts.socket = filepath.Join(dir, def.Name+".sock")
			cleanup := newCleanupRun()
			cleanup.hub = true
			var refused error
			deps := newWireGuardRun(true).deps()
			deps.enterHardened = func(process.Definition, uint32, uint32) error {
				refused = cleanup.clean(t, def.Name, dir)
				return errLockTest
			}

			require.ErrorIs(t, serveProcess(context.Background(), def.Name, opts, deps, testLogger()), errLockTest)
			requireLocked(t, refused, def.Name, dir)
			assert.True(t, cleanup.hub)
			assert.Empty(t, cleanup.ipsec)
			assert.Empty(t, cleanup.routes)

			cleanup.hub = false
			assert.NoError(t, cleanup.clean(t, def.Name, dir), "a process that has ended holds nothing")
		})
	}
}

// The wireguard process removes a stale hub first and creates its own before
// it binds its socket.
func TestServiceLock_WireguardHoldsItAroundItsHub(t *testing.T) {
	dir := shortSocketDir(t)
	opts := serviceTestOptions(t)
	opts.socket = filepath.Join(dir, process.WireGuardProcess+".sock")
	cleanup := newCleanupRun()
	cleanup.hub = true
	var atRemoval, atCreation error
	deps := newWireGuardRun(true).deps()
	deps.removeStaleVPNHub = func(*slog.Logger) error {
		atRemoval = cleanup.clean(t, process.WireGuardProcess, dir)
		return nil
	}
	deps.vpnDataPlanes = func(*ServeConfig, *vpnHubKey, *slog.Logger) ([]vpn.ManagedDataPlane, error) {
		atCreation = cleanup.clean(t, process.WireGuardProcess, dir)
		return nil, errLockTest
	}

	require.ErrorIs(t, serveProcess(context.Background(), process.WireGuardProcess, opts, deps, testLogger()), errLockTest)
	requireLocked(t, atRemoval, process.WireGuardProcess, dir)
	requireLocked(t, atCreation, process.WireGuardProcess, dir)
	assert.True(t, cleanup.hub)
}

func TestServiceLock_StartRefusedWhileTheCleanupWorks(t *testing.T) {
	t.Run("supervised", func(t *testing.T) {
		dir := shortSocketDir(t)
		opts := serviceTestOptions(t)
		opts.socket = filepath.Join(dir, process.WireGuardProcess+".sock")
		start := newWireGuardRun(true).deps()
		removals := 0
		start.removeStaleVPNHub = func(*slog.Logger) error { removals++; return errLockTest }
		var refused error
		deps := newCleanupRun().deps()
		deps.removeHub = func(*slog.Logger) error {
			refused = serveProcess(context.Background(), process.WireGuardProcess, opts, start, testLogger())
			return nil
		}

		require.NoError(t, cleanupProcess(context.Background(), process.WireGuardProcess, cleanupOptions{serviceOptions: opts}, deps, testLogger()))
		requireLocked(t, refused, process.WireGuardProcess, dir)
		assert.Zero(t, removals, "the refused start changes nothing in the kernel")
	})
	t.Run("all in one", func(t *testing.T) {
		dir := shortSocketDir(t)
		removals := fakeHubRemoval(t, nil, nil)
		v := serveConfig(t, allInOneConfig(t, dir))
		signals := make(chan os.Signal, 1)
		signals <- syscall.SIGTERM
		var refused error
		deps := newCleanupRun().deps()
		deps.cleanRoutes = func(rib.Config) error {
			refused = serve(v, testLogger(), signals, (&sweepRecorder{}).sweep)
			return nil
		}
		opts := cleanupOptions{serviceOptions: serviceOptions{socket: filepath.Join(dir, process.RIBProcess+".sock")}}

		require.NoError(t, cleanupProcess(context.Background(), process.RIBProcess, opts, deps, testLogger()))
		requireLocked(t, refused, process.RIBProcess, dir)
		assert.Zero(t, *removals, "the refused start changes nothing in the kernel")
		assert.Len(t, signals, 1, "a refused start must not reach the wait for a stop")
	})
}

// In all-in-one mode no service binds a control socket: the locks alone tell
// that the services run, from before the first kernel change to the last.
func TestServiceLock_CleanupRefusedInAllInOneMode(t *testing.T) {
	dir := shortSocketDir(t)
	cleanup := newCleanupRun()
	refused := map[string]error{}
	logger := slog.New(messageHandler{Handler: slog.NewTextHandler(io.Discard, nil), on: func(message string) {
		switch message {
		case "Gateway daemon started", "Gateway daemon stopped":
			refused[message] = cleanup.clean(t, process.RIBProcess, dir)
		}
	}})
	removal := supervisorRemoveVPNHub
	t.Cleanup(func() { supervisorRemoveVPNHub = removal })
	supervisorRemoveVPNHub = func(*slog.Logger) error {
		refused["first kernel change"] = cleanup.clean(t, process.RIBProcess, dir)
		return nil
	}
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM

	require.NoError(t, serve(serveConfig(t, allInOneConfig(t, dir)), logger, signals, (&sweepRecorder{}).sweep))

	require.Len(t, refused, 3)
	for at, err := range refused {
		t.Run(at, func(t *testing.T) { requireLocked(t, err, process.RIBProcess, dir) })
	}
	assert.Empty(t, cleanup.routes)
	assert.NoError(t, cleanup.clean(t, process.RIBProcess, dir), "a gateway that has ended holds nothing")
}

// gatewayd serve takes the locks of the services it hosts and of no other; with
// the supervised model its children take them.
func TestServiceLock_AllInOneLocksEveryHostedService(t *testing.T) {
	dir := shortSocketDir(t)
	cfg := newWireGuardRun(true).loaded
	cfg.Process = &process.Settings{RuntimeDir: dir}
	cleanup := newCleanupRun()

	unlock, err := lockHostedServices(cfg, testLogger())
	require.NoError(t, err)
	requireLocked(t, cleanup.clean(t, process.WireGuardProcess, dir), process.WireGuardProcess, dir)
	requireLocked(t, cleanup.clean(t, "vpn", dir), "vpn", dir)
	require.NoError(t, cleanup.clean(t, "datapath", dir), "no datapath service is enabled")

	_, err = lockHostedServices(cfg, testLogger())
	var locked *serviceLockedError
	require.ErrorAs(t, err, &locked, "a second gateway does not wait")
	unlock()

	cfg.Process.Enabled = true
	unlock, err = lockHostedServices(cfg, testLogger())
	require.NoError(t, err)
	defer unlock()
	require.NoError(t, cleanup.clean(t, process.WireGuardProcess, dir))
}

// TestServiceLock_CleanupRunsAfterTheHolderWasKilled kills a process that
// holds the lock: the kernel frees it, and the file left does not matter.
func TestServiceLock_CleanupRunsAfterTheHolderWasKilled(t *testing.T) {
	if socket := os.Getenv(lockHelperSocket); socket != "" {
		def, err := process.DefinitionByName(process.WireGuardProcess)
		require.NoError(t, err)
		lock, err := lockService(def, socket, -1)
		require.NoError(t, err)
		defer lock.release()
		fmt.Println("held")
		_, _ = io.Copy(io.Discard, os.Stdin) // until killed
		return
	}
	dir := shortSocketDir(t)
	holder := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	holder.Env = append(os.Environ(), lockHelperSocket+"="+filepath.Join(dir, process.WireGuardProcess+".sock"))
	stdin, err := holder.StdinPipe()
	require.NoError(t, err)
	defer func() { _ = stdin.Close() }()
	stdout, err := holder.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, holder.Start())
	line, err := bufio.NewReader(stdout).ReadString('\n')
	assert.NoError(t, err)
	assert.Equal(t, "held\n", line)

	run := newCleanupRun()
	run.hub = true
	whileHeld := run.clean(t, process.WireGuardProcess, dir)
	require.NoError(t, holder.Process.Kill())
	require.Error(t, holder.Wait(), "the holder was killed")

	requireLocked(t, whileHeld, process.WireGuardProcess, dir)
	assert.True(t, run.hub)
	require.FileExists(t, filepath.Join(dir, process.WireGuardProcess+".lock"))
	require.NoError(t, run.clean(t, process.WireGuardProcess, dir))
	assert.False(t, run.hub)
}

// Who can open a lock file can hold it: only the vpn process, whose clean-up
// runs under the service account, lets the group in.
func TestServiceLock_FileModes(t *testing.T) {
	dir := shortSocketDir(t)
	for _, def := range lockedDefinitions() {
		lock, err := lockService(def, filepath.Join(dir, def.Name+".sock"), -1)
		require.NoError(t, err)
		lock.release()
		info, err := os.Stat(filepath.Join(dir, def.Name+".lock"))
		require.NoError(t, err)
		want := os.FileMode(0o600)
		if def.Unprivileged {
			want = 0o640
		}
		assert.Equal(t, want, info.Mode().Perm(), def.Name)
	}
}

func TestServiceLock_RefusesWhatIsNoLockFile(t *testing.T) {
	def, err := process.DefinitionByName(process.WireGuardProcess)
	require.NoError(t, err)
	_, err = lockService(def, "", -1)
	require.Error(t, err, "without a socket there is no directory to lock in")

	dir := shortSocketDir(t)
	target := filepath.Join(dir, "target")
	require.NoError(t, os.Symlink(target, filepath.Join(dir, process.WireGuardProcess+".lock")))
	_, err = lockService(def, filepath.Join(dir, process.WireGuardProcess+".sock"), -1)
	require.ErrorIs(t, err, syscall.ELOOP)
	assert.NoFileExists(t, target)
}

// The service account cannot create the runtime directory, and the vpn step
// needs none when no process of the gateway serves.
func TestServiceLock_CleanupWithoutARuntimeDirectory(t *testing.T) {
	for _, def := range lockedDefinitions() {
		dir := filepath.Join(shortSocketDir(t), "none")
		require.NoError(t, newCleanupRun().clean(t, def.Name, dir), def.Name)
		if def.Unprivileged {
			assert.NoDirExists(t, dir)
		}
	}
}
