package compute

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An adopted receiver is a managed instance: the receiving QEMU writes its
// serial transcript and serves its console socket at the paths StreamVMLogs
// and AttachConsole read under the instance's WorkDir (#2463).
func TestReceiverQEMUConfig_AdoptedInstanceHasConsoleAndLog(t *testing.T) {
	orch := newOpsOrchestrator(t)
	orch.config.MigrationTLS = &fakeServerTLS{dir: t.TempDir()}
	orch.config.QEMUBinary = filepath.Join(t.TempDir(), "qemu-system-x86_64")
	require.NoError(t, os.WriteFile(orch.config.QEMUBinary, []byte("#!/bin/sh\nexec sleep 60\n"), 0o755))

	workDir := filepath.Join(orch.config.WorkDir, "incoming-console")
	require.NoError(t, os.MkdirAll(workDir, 0o755))
	qcfg, createDisk, err := receiverQEMUConfig(orch, MigrationSpec{
		InstanceID: "vm-migrated",
		Config:     &InstanceConfig{Memory: 512, CPUs: 1, DiskSize: "1G"},
	}, workDir)
	require.NoError(t, err)
	assert.True(t, createDisk, "a cold receiver streams into a fresh disk")
	assert.Equal(t, filepath.Join(workDir, "serial.log"), qcfg.SerialLogFile)
	assert.Equal(t, filepath.Join(workDir, "console.sock"), qcfg.ConsoleSocketPath)

	fw := t.TempDir()
	qcfg.Arch = qemu.ArchX86_64
	qcfg.OVMFCode = filepath.Join(fw, "OVMF_CODE.fd")
	qcfg.OVMFVars = filepath.Join(fw, "OVMF_VARS.fd")
	require.NoError(t, os.WriteFile(qcfg.OVMFCode, nil, 0o600))
	require.NoError(t, os.WriteFile(qcfg.OVMFVars, nil, 0o600))
	vm, err := qemu.NewVM(qcfg, logging.DefaultLogger())
	require.NoError(t, err)
	cfg := vm.GetConfig()
	require.NoError(t, os.WriteFile(cfg.DiskPath, []byte("disk"), 0o600))
	nvram := cfg.GetNVRAMPath()
	require.NoError(t, os.MkdirAll(filepath.Dir(nvram), 0o755))
	require.NoError(t, os.WriteFile(nvram, []byte("vars"), 0o600))
	_, err = vm.StartIncoming(context.Background(), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = vm.Stop() })

	id := receiveInto(t, orch, &fakeIncomingReceiver{port: 5000, vm: vm})
	require.NoError(t, orch.FinalizeIncoming(context.Background(), id, true))

	orch.mu.RLock()
	var inst *qemuInstance
	for _, candidate := range orch.instances {
		if candidate.vm == vm {
			inst = candidate
		}
	}
	orch.mu.RUnlock()
	require.NotNil(t, inst, "the committed receiver must be adopted")

	assert.Equal(t, cfg.SerialLogFile, serialLogPath(inst),
		"StreamVMLogs must read the transcript the receiving QEMU writes")
	assert.Equal(t, cfg.ConsoleSocketPath, consoleSocketPath(inst),
		"AttachConsole must dial the socket the receiving QEMU serves")
	require.NoError(t, orch.Close())
}
