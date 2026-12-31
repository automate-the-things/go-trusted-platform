package qemu

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeQEMUConfig returns a boot-ready config whose QEMU binary is script.
func fakeQEMUConfig(t *testing.T, script string) *Config {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"OVMF_CODE.fd": "mock", "OVMF_VARS.fd": "mock", "test.qcow2": "mock"}
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
	}
	binary := filepath.Join(dir, "qemu-system-x86_64")
	require.NoError(t, os.WriteFile(binary, []byte(script), 0o755))
	return &Config{
		DiskPath:    filepath.Join(dir, "test.qcow2"),
		Memory:      1024,
		CPUs:        1,
		DiskSize:    "1G",
		WorkDir:     dir,
		OVMFCode:    filepath.Join(dir, "OVMF_CODE.fd"),
		OVMFVars:    filepath.Join(dir, "OVMF_VARS.fd"),
		QEMUBinary:  binary,
		NetworkMode: "none",
	}
}

func TestVM964_StartCapturesOutputWithSerialLogFile(t *testing.T) {
	config := fakeQEMUConfig(t, "#!/bin/sh\necho qemu-says-hello\nexit 0\n")
	config.SerialLogFile = filepath.Join(config.WorkDir, "serial.log")
	vm, err := NewVM(config, nil)
	require.NoError(t, err)

	require.NoError(t, vm.Start(context.Background(), string(BootModeBoot)))
	assert.ErrorIs(t, vm.Start(context.Background(), string(BootModeBoot)), ErrVMAlreadyRunning)
	require.NoError(t, vm.Wait())
	assert.Contains(t, vm.stdoutBuf.String(), "qemu-says-hello")
}

func TestVM964_StartFailures(t *testing.T) {
	t.Run("invalid mode", func(t *testing.T) {
		vm, err := NewVM(fakeQEMUConfig(t, "#!/bin/sh\n"), nil)
		require.NoError(t, err)
		assert.ErrorIs(t, vm.Start(context.Background(), "teleport"), ErrInvalidMode)
	})

	t.Run("binary cannot be executed", func(t *testing.T) {
		config := fakeQEMUConfig(t, "#!/bin/sh\n")
		require.NoError(t, os.Chmod(config.QEMUBinary, 0o644))
		vm, err := NewVM(config, nil)
		require.NoError(t, err)

		assert.ErrorIs(t, vm.Start(context.Background(), string(BootModeBoot)), ErrQEMUFailed)
		assert.False(t, vm.IsRunning())
		assert.Empty(t, vm.runtimeDir)
	})
}
