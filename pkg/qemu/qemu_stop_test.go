package qemu

import (
	"context"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startChild starts a long-lived child process standing in for QEMU and
// returns it with a reap function that waits for it exactly once.
func startChild(t *testing.T) (*exec.Cmd, func()) {
	t.Helper()
	sleepPath, err := exec.LookPath("sleep")
	require.NoError(t, err)
	cmd := exec.Command(sleepPath, "60")
	require.NoError(t, cmd.Start())

	var once sync.Once
	reap := func() { once.Do(func() { _ = cmd.Wait() }) }
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		reap()
	})
	return cmd, reap
}

// childVM returns a running VM whose process is a real child process.
func childVM(t *testing.T, qmpPath string) (*VM, *exec.Cmd, func()) {
	t.Helper()
	cmd, reap := startChild(t)
	vm := &VM{config: &Config{QMPSocketPath: qmpPath}, logger: logging.DefaultLogger(), cmd: cmd}
	vm.running.Store(true)
	return vm, cmd, reap
}

// exited reports whether the child terminated (signalled or exited).
func exited(t *testing.T, cmd *exec.Cmd, reap func()) bool {
	t.Helper()
	reap()
	return cmd.ProcessState != nil && !cmd.ProcessState.Success()
}

func TestVM964_StopWithTimeoutGracefulViaQMP(t *testing.T) {
	srv := newFakeQMP(t, nil)
	vm, cmd, reap := childVM(t, srv.path)
	// The fake QEMU exits when it receives the ACPI power button event.
	srv.setOnCommand(func(execute string) {
		if execute == "system_powerdown" {
			_ = cmd.Process.Kill()
			reap()
		}
	})
	require.NoError(t, vm.ConnectMonitor(context.Background()))
	assert.Equal(t, cmd.Process.Pid, vm.GetPID())

	require.NoError(t, vm.StopWithTimeout(5*time.Second))
	assert.False(t, vm.IsRunning())
	assert.Nil(t, vm.Monitor())
	assert.Equal(t, "system_powerdown", srv.last(t).Execute)
}

func TestVM964_StopWithTimeoutFallsBackToSIGTERM(t *testing.T) {
	tests := []struct {
		name    string
		replies map[string]string
	}{
		{"guest ignores powerdown", nil},
		{"powerdown rejected", map[string]string{"system_powerdown": qmpGenericError}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newFakeQMP(t, tt.replies)
			vm, cmd, reap := childVM(t, srv.path)
			require.NoError(t, vm.ConnectMonitor(context.Background()))

			require.NoError(t, vm.StopWithTimeout(200*time.Millisecond))
			assert.False(t, vm.IsRunning())
			assert.Nil(t, vm.Monitor())
			require.True(t, exited(t, cmd, reap))
			status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			require.True(t, ok)
			assert.Equal(t, syscall.SIGTERM, status.Signal())
		})
	}
}

func TestVM964_StopWithoutMonitorSendsSIGTERM(t *testing.T) {
	vm, cmd, reap := childVM(t, "")

	require.NoError(t, vm.StopWithTimeout(time.Second))
	assert.False(t, vm.IsRunning())
	assert.True(t, exited(t, cmd, reap))
}

func TestVM964_StopAndForceStopWithoutProcess(t *testing.T) {
	stops := map[string]func(vm *VM) error{
		"stop":       func(vm *VM) error { return vm.StopWithTimeout(time.Second) },
		"force stop": func(vm *VM) error { return vm.ForceStop() },
	}
	for name, stop := range stops {
		t.Run(name, func(t *testing.T) {
			vm := &VM{config: &Config{}, logger: logging.DefaultLogger()}
			assert.ErrorIs(t, stop(vm), ErrVMNotRunning)

			// Marked running but no process: the flag is corrected.
			vm.running.Store(true)
			assert.ErrorIs(t, stop(vm), ErrVMNotRunning)
			assert.False(t, vm.IsRunning())
		})
	}
}

func TestVM964_ForceStopKillsProcessAndClosesMonitor(t *testing.T) {
	srv := newFakeQMP(t, nil)
	vm, cmd, reap := childVM(t, srv.path)
	require.NoError(t, vm.ConnectMonitor(context.Background()))

	require.NoError(t, vm.ForceStop())
	assert.False(t, vm.IsRunning())
	assert.Nil(t, vm.Monitor())
	require.True(t, exited(t, cmd, reap))
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	assert.Equal(t, syscall.SIGKILL, status.Signal())
}
