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

package compute

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// newSNPOrchestrator is an x86_64 KVM orchestrator with SNP firmware and an
// injected host probe of an SNP-capable EPYC host.
func newSNPOrchestrator(t *testing.T) *QEMUOrchestrator {
	t.Helper()
	orch := newOpsOrchestrator(t)
	orch.config.Arch = qemu.ArchX86_64
	orch.config.EnableKVM = true
	orch.config.OVMFSNP = writePlaceholder(t, t.TempDir(), "OVMF.snp.fd")
	orch.snpProbe = func() (qemu.SNPHost, error) { return qemu.SNPHost{CBitPos: 51, ReducedPhysBits: 1}, nil }
	return orch
}

// snpSpec is a valid SNP VM spec.
func snpSpec() VMSpec {
	return VMSpec{DisableTPM: true, SNP: &SNPConfig{Policy: qemu.SNPDefaultPolicy, HostData: make([]byte, qemu.SNPHostDataSize)}}
}

func TestQEMUSNP_LaunchArguments(t *testing.T) {
	orch := newSNPOrchestrator(t)
	spec := snpSpec()
	spec.SNP.HostData[0] = 0xaa

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "snp"}, spec)
	require.NoError(t, err)

	require.NotNil(t, inst.Config.SNP)
	assert.Equal(t, qemu.SNPDefaultPolicy, inst.Config.SNP.Policy)
	assert.False(t, inst.Config.TPMEnabled)
	spec.SNP.HostData[0] = 0
	assert.Equal(t, byte(0xaa), inst.Config.SNP.HostData[0], "the instance keeps its own copy of the SNP block")

	orch.mu.RLock()
	qi := orch.instances[inst.ID]
	orch.mu.RUnlock()
	qcfg := qi.vm.GetConfig()
	require.NotNil(t, qcfg.SNP, "the SNP block reaches the QEMU launch")
	assert.Equal(t, qemu.SNPDefaultPolicy, qcfg.SNP.Policy)
	assert.Equal(t, byte(0xaa), qcfg.SNP.HostData[0])
	assert.Equal(t, orch.config.OVMFSNP, qcfg.SNP.Firmware, "the firmware is ovmfsnp")
	assert.True(t, qcfg.EnableKVM)
	assert.Empty(t, qcfg.TPMSocket, "no host swtpm for an SNP guest")
	require.NotNil(t, qcfg.SNPProbe)
	host, err := qcfg.SNPProbe()
	require.NoError(t, err)
	assert.Equal(t, uint32(51), host.CBitPos, "the launch probes through the orchestrator's seam")

	got, err := orch.Get(context.Background(), inst.ID)
	require.NoError(t, err)
	got.Config.SNP.HostData[0] = 0
	assert.Equal(t, byte(0xaa), inst.Config.SNP.HostData[0], "a returned instance does not share the SNP block")

	t.Run("a plain VM carries no SNP block", func(t *testing.T) {
		plain, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "plain"}, VMSpec{DisableTPM: true})
		require.NoError(t, err)
		assert.Nil(t, plain.Config.SNP)
		orch.mu.RLock()
		pq := orch.instances[plain.ID]
		orch.mu.RUnlock()
		assert.Nil(t, pq.vm.GetConfig().SNP)
	})
}

func TestQEMUSNP_SpecValidation(t *testing.T) {
	assert.False(t, snpSpec().IsDefault(), "an SNP block is not the default VM")

	tests := []struct {
		name    string
		mutate  func(*QEMUOrchestrator, *VMSpec)
		wantErr string
	}{
		{name: "valid"},
		{name: "aarch64 guest", mutate: func(o *QEMUOrchestrator, _ *VMSpec) { o.config.Arch = qemu.ArchAArch64 }, wantErr: "x86_64"},
		{name: "KVM off", mutate: func(o *QEMUOrchestrator, _ *VMSpec) { o.config.EnableKVM = false }, wantErr: "enablekvm"},
		{name: "no SNP firmware", mutate: func(o *QEMUOrchestrator, _ *VMSpec) { o.config.OVMFSNP = "" }, wantErr: "ovmfsnp"},
		{name: "vTPM", mutate: func(_ *QEMUOrchestrator, s *VMSpec) { s.DisableTPM = false }, wantErr: "disable_tpm"},
		{name: "Secure Boot", mutate: func(_ *QEMUOrchestrator, s *VMSpec) { s.SecureBoot = true }, wantErr: "SMM"},
		{name: "GPU", mutate: func(_ *QEMUOrchestrator, s *VMSpec) { s.GPUs = []string{"0000:01:00.0"} }, wantErr: "GPU"},
		{name: "debug policy", mutate: func(_ *QEMUOrchestrator, s *VMSpec) { s.SNP.Policy |= qemu.SNPPolicyDebug }, wantErr: "debugging"},
		{name: "no must-be-one bit", mutate: func(_ *QEMUOrchestrator, s *VMSpec) { s.SNP.Policy = qemu.SNPPolicySMT }, wantErr: "bit 17"},
		{name: "short host data", mutate: func(_ *QEMUOrchestrator, s *VMSpec) { s.SNP.HostData = []byte{1} }, wantErr: "host data"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orch := newSNPOrchestrator(t)
			spec := snpSpec()
			if tt.mutate != nil {
				tt.mutate(orch, &spec)
			}

			err := orch.checkVMSpec(spec)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, ErrInvalidVMSpec)
			assert.Contains(t, err.Error(), tt.wantErr)

			inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "snp"}, spec)
			assert.Nil(t, inst)
			assert.ErrorIs(t, err, ErrInvalidVMSpec)
			assertNothingCreated(t, orch)
		})
	}
}

func TestQEMUSNP_FirmwareKeyDecodesFromTheComputeSection(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("compute:\n  enablekvm: true\n  ovmfsnp: /opt/edk2/OVMF.snp.fd\n")))
	var file struct {
		Compute *OrchestratorConfig `mapstructure:"compute"`
	}
	require.NoError(t, v.Unmarshal(&file))
	require.NotNil(t, file.Compute)
	assert.Equal(t, "/opt/edk2/OVMF.snp.fd", file.Compute.OVMFSNP, "the key the refusal names is the key the loader reads")
	assert.True(t, file.Compute.EnableKVM)
}

func TestQEMUSNP_RefusedWithoutHostSupport(t *testing.T) {
	orch := newSNPOrchestrator(t)
	orch.snpProbe = func() (qemu.SNPHost, error) {
		return qemu.SNPHost{}, &qemu.SentinelCauseError{Sentinel: qemu.ErrSNPUnavailable, Cause: fs.ErrNotExist}
	}

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "snp"}, snpSpec())

	assert.Nil(t, inst, "never a plain guest instead")
	assert.ErrorIs(t, err, ErrInvalidVMSpec)
	assert.ErrorIs(t, err, qemu.ErrSNPUnavailable)
	assertNothingCreated(t, orch)
}

func TestQEMUSNP_RefusesMigrateSnapshotSuspend(t *testing.T) {
	orch := newSNPOrchestrator(t)
	coordinator := &fakeCoordinator{}
	orch.config.MigrationCoordinator = coordinator
	orch.config.MigrationTLS = &fakeTLSProvider{}
	orch.snapshotOpsFor = func(context.Context, *qemuInstance) (vmSnapshotOps, error) {
		t.Fatal("no QMP command is sent for an SNP guest")
		return nil, nil
	}
	dir := t.TempDir()
	cfg := &InstanceConfig{DiskPath: filepath.Join(dir, "disk.qcow2"), WorkDir: dir, SNP: &SNPConfig{Policy: qemu.SNPDefaultPolicy}}
	insertVMInstance(t, orch, "snp-vm", true, cfg)
	ctx := context.Background()

	_, err := orch.MigrateVM(ctx, "snp-vm", "dest.example:10443", MigrateOptions{})
	assert.ErrorIs(t, err, ErrSNPGuestUnsupported, "migrate")
	assert.False(t, coordinator.prepared, "no destination is prepared for an SNP guest")
	_, err = orch.CreateSnapshot(ctx, "snp-vm", "s1")
	assert.ErrorIs(t, err, ErrSNPGuestUnsupported, "snapshot")
	assert.ErrorIs(t, orch.Suspend(ctx, "snp-vm"), ErrSNPGuestUnsupported, "suspend")
	assert.ErrorIs(t, orch.Resume(ctx, "snp-vm"), ErrSNPGuestUnsupported, "resume")

	state, err := orch.lifecycle.GetState("snp-vm")
	require.NoError(t, err)
	assert.Equal(t, StateRunning, state, "a refused operation leaves the guest as it was")
}

func TestQEMUSNP_RefusesHotplug(t *testing.T) {
	orch := newSNPOrchestrator(t)
	host := &fakeNetHost{}
	host.install(orch)
	disk := &fakeDiskMon{}
	imgCalls := installDiskSeams(t, disk, nil)
	dir := t.TempDir()
	newConfig := func() *InstanceConfig {
		return &InstanceConfig{WorkDir: dir, NetworkMode: "bridge", MACAddress: "52:54:00:00:00:01",
			SNP: &SNPConfig{Policy: qemu.SNPDefaultPolicy}}
	}
	insertVMInstance(t, orch, "running", true, newConfig())
	insertVMInstance(t, orch, "stopped", false, newConfig())
	ctx := context.Background()

	_, err := orch.AttachDisk(ctx, "running", DiskAttachRequest{ID: "d1", Path: filepath.Join(dir, "d1.qcow2"), SizeGB: 1})
	assert.ErrorIs(t, err, ErrSNPGuestUnsupported, "disk")
	assert.Empty(t, *imgCalls, "no image is made for a refused disk")
	assert.Empty(t, disk.blockdevAdd)
	assert.Empty(t, disk.deviceAdd)

	_, err = orch.AttachInterface(ctx, "running", InterfaceRequest{Network: "blue"})
	assert.ErrorIs(t, err, ErrSNPGuestUnsupported, "network interface")
	assert.Empty(t, host.log, "no port is opened and no device is added")
	assert.Len(t, listInterfaces(t, orch, "running"), 1)

	_, err = orch.AttachInterface(ctx, "stopped", InterfaceRequest{Network: "blue"})
	require.NoError(t, err, "a stopped guest has the interface on its next command line")
	assert.Len(t, listInterfaces(t, orch, "stopped"), 2)
}

// assertNothingCreated checks a refused create left no work directory and
// no instance behind.
func assertNothingCreated(t *testing.T, orch *QEMUOrchestrator) {
	t.Helper()
	entries, err := os.ReadDir(orch.config.WorkDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "no work directory is made for a refused VM")
	instances, err := orch.List(context.Background(), nil)
	require.NoError(t, err)
	assert.Empty(t, instances)
}
