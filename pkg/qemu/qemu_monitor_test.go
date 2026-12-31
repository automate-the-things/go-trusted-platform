package qemu

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runningVM returns a VM marked running whose QMP socket is the fake server.
func runningVM(t *testing.T, srv *fakeQMP) *VM {
	t.Helper()
	vm := &VM{config: &Config{QMPSocketPath: srv.path}, logger: logging.DefaultLogger()}
	vm.running.Store(true)
	return vm
}

func TestVM964_MonitorLifecycle(t *testing.T) {
	srv := newFakeQMP(t, map[string]string{
		"query-status": `{"return":{"running":true,"singlestep":false,"status":"running"}}`,
	})
	vm := runningVM(t, srv)
	ctx := context.Background()

	assert.Nil(t, vm.Monitor())
	require.NoError(t, vm.ConnectMonitor(ctx))
	require.NotNil(t, vm.Monitor())
	assert.True(t, vm.Monitor().IsConnected())

	var already ErrMonitorAlreadyConnected
	assert.True(t, errors.As(vm.ConnectMonitor(ctx), &already))

	status, err := vm.VMStatus(ctx)
	require.NoError(t, err)
	assert.Equal(t, VMStatusRunning, status)

	operations := []struct {
		execute string
		call    func() error
	}{
		{"stop", func() error { return vm.Pause(ctx) }},
		{"cont", func() error { return vm.Resume(ctx) }},
		{"system_reset", func() error { return vm.Reset(ctx) }},
	}
	for _, op := range operations {
		require.NoError(t, op.call())
		assert.Equal(t, op.execute, srv.last(t).Execute)
	}

	require.NoError(t, vm.DisconnectMonitor())
	assert.Nil(t, vm.Monitor())
	require.NoError(t, vm.DisconnectMonitor())
}

func TestVM964_MonitorOperationGuards(t *testing.T) {
	ctx := context.Background()
	srv := newFakeQMP(t, nil)

	stopped := &VM{config: &Config{QMPSocketPath: srv.path}, logger: logging.DefaultLogger()}
	notConnected := runningVM(t, srv)

	operations := map[string]func(vm *VM) error{
		"pause":   func(vm *VM) error { return vm.Pause(ctx) },
		"resume":  func(vm *VM) error { return vm.Resume(ctx) },
		"reset":   func(vm *VM) error { return vm.Reset(ctx) },
		"status":  func(vm *VM) error { _, err := vm.VMStatus(ctx); return err },
		"connect": func(vm *VM) error { return vm.ConnectMonitor(ctx) },
	}
	for name, op := range operations {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, op(stopped), ErrVMNotRunning)
			if name != "connect" {
				var target ErrMonitorNotConnected
				assert.True(t, errors.As(op(notConnected), &target))
			}
		})
	}
}

func TestVM964_ConnectMonitorSocketMissing(t *testing.T) {
	vm := &VM{
		config: &Config{QMPSocketPath: filepath.Join(t.TempDir(), "absent.sock")},
		logger: logging.DefaultLogger(),
	}
	vm.running.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	var target ErrMonitorSocketNotFound
	assert.True(t, errors.As(vm.ConnectMonitor(ctx), &target))
	assert.Nil(t, vm.Monitor())
}
