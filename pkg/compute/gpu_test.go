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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// fakePCIDevice is a PCI device in a fake sysfs tree.
type fakePCIDevice struct {
	address string
	class   string
	driver  string
	rom     []byte
}

// fakeSysfs writes a PCI device tree under a temp root and returns the
// root and the ROM reader that serves the devices' ROMs.
func fakeSysfs(t *testing.T, devices ...fakePCIDevice) (string, func(string) ([]byte, error)) {
	t.Helper()
	root := t.TempDir()
	roms := map[string][]byte{}
	for i, d := range devices {
		dir := filepath.Join(root, "bus", "pci", "devices", d.address)
		require.NoError(t, os.MkdirAll(dir, 0o755))
		for name, value := range map[string]string{
			"vendor": "0x1234", "device": "0x5678", "subsystem_vendor": "0x1234",
			"subsystem_device": "0x0001", "class": d.class, "revision": "0xa1",
		} {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o644))
		}
		if d.driver != "" {
			require.NoError(t, os.Symlink("../../../bus/pci/drivers/"+d.driver, filepath.Join(dir, "driver")))
		}
		require.NoError(t, os.Symlink("../../../kernel/iommu_groups/"+string(rune('1'+i)), filepath.Join(dir, "iommu_group")))
		if d.rom != nil {
			roms[filepath.Join(dir, "rom")] = d.rom
		}
	}
	return root, func(path string) ([]byte, error) { return roms[path], nil }
}

func gpuDevice(address string) fakePCIDevice {
	return fakePCIDevice{address: address, class: "0x030200", driver: pciDriverVFIO, rom: []byte("gpu firmware image")}
}

// newGPUOrchestrator is a fake-host orchestrator reading GPUs from a fake
// sysfs tree.
func newGPUOrchestrator(t *testing.T, devices ...fakePCIDevice) *QEMUOrchestrator {
	t.Helper()
	orch := newSWTPMTestOrchestrator(t, &fakeHost{})
	orch.gpuSysfsRoot, orch.readGPUROM = fakeSysfs(t, devices...)
	return orch
}

type fakeGPUAttestor struct {
	err   error
	calls int
	nonce []byte
}

func (a *fakeGPUAttestor) Report(_ context.Context, inv GPUInventory, nonce []byte) (*GPUAttestationReport, error) {
	a.calls++
	a.nonce = nonce
	if a.err != nil {
		return nil, a.err
	}
	return &GPUAttestationReport{Format: "test", Nonce: nonce, Evidence: []byte("report of " + inv.Address), CollectedAt: time.Now()}, nil
}

func TestCreateWithSpec_AssignedGPUInManifestWithInventory(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"), gpuDevice("0000:02:00.0"))

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"01:00.0"}})
	require.NoError(t, err)

	require.Len(t, inst.GPUs, 1)
	g := inst.GPUs[0]
	sum := sha256.Sum256([]byte("gpu firmware image"))
	assert.Equal(t, GPUInventory{
		Address: "0000:01:00.0", VendorID: "0x1234", DeviceID: "0x5678",
		SubsystemVendorID: "0x1234", SubsystemDeviceID: "0x0001",
		Class: "0x030200", Revision: "0xa1", Driver: pciDriverVFIO, IOMMUGroup: "1",
		ROMSHA256: hex.EncodeToString(sum[:]),
	}, g.Inventory)
	assert.Equal(t, GPUReportUnsupported, g.ReportStatus, "no attestor: the report is recorded unsupported, never faked")
	assert.Nil(t, g.Report)

	got, err := orch.Get(context.Background(), inst.ID)
	require.NoError(t, err)
	assert.Equal(t, inst.GPUs, got.GPUs, "the manifest is kept with the unit")

	devices := orch.instances[inst.ID].vm.GetConfig().VFIODevices
	require.Len(t, devices, 1, "only the assigned GPU is passed through")
	assert.Equal(t, "0000:01:00.0", devices[0].Address)
}

func TestCreateWithSpec_UnassignedGPUNotVisible(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{})
	require.NoError(t, err)

	assert.Empty(t, inst.GPUs)
	assert.Empty(t, orch.instances[inst.ID].vm.GetConfig().VFIODevices, "a unit with no GPU assigned sees none")
}

func TestCreateWithSpec_GPUHeldByAnotherUnitRefused(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))
	profile := &entities.DeviceProfile{Name: "vm"}
	first, err := orch.CreateWithSpec(context.Background(), profile, VMSpec{GPUs: []string{"0000:01:00.0"}})
	require.NoError(t, err)

	second, err := orch.CreateWithSpec(context.Background(), profile, VMSpec{GPUs: []string{"01:00.0"}})
	assert.Nil(t, second)
	assert.ErrorIs(t, err, ErrGPUAssigned)

	require.NoError(t, orch.Delete(context.Background(), first.ID))
	third, err := orch.CreateWithSpec(context.Background(), profile, VMSpec{GPUs: []string{"01:00.0"}})
	require.NoError(t, err, "a deleted unit's GPU is free again")
	assert.Len(t, third.GPUs, 1)
}

func TestCreateWithSpec_GPUReportCollected(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))
	attestor := &fakeGPUAttestor{}
	orch.SetGPUAttestor(attestor)

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"01:00.0"}})
	require.NoError(t, err)

	require.Len(t, inst.GPUs, 1)
	assert.Equal(t, GPUReportCollected, inst.GPUs[0].ReportStatus)
	require.NotNil(t, inst.GPUs[0].Report)
	assert.Equal(t, []byte("report of 0000:01:00.0"), inst.GPUs[0].Report.Evidence)
	assert.Len(t, attestor.nonce, gpuNonceSize)
	assert.Equal(t, attestor.nonce, inst.GPUs[0].Report.Nonce)
}

func TestCreateWithSpec_GPUReportUnsupportedByAttestor(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))
	orch.SetGPUAttestor(&fakeGPUAttestor{err: ErrGPUReportUnsupported})

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"01:00.0"}})
	require.NoError(t, err)

	assert.Equal(t, GPUReportUnsupported, inst.GPUs[0].ReportStatus)
	assert.Nil(t, inst.GPUs[0].Report)
}

func TestCreateWithSpec_GPURefusals(t *testing.T) {
	failing := errors.New("device did not answer")
	for name, tc := range map[string]struct {
		device   fakePCIDevice
		attestor GPUAttestor
		want     error
	}{
		"absent":           {device: gpuDevice("0000:09:00.0"), want: ErrGPUNotFound},
		"not a GPU":        {device: fakePCIDevice{address: "0000:01:00.0", class: "0x020000", driver: pciDriverVFIO}, want: ErrInvalidVMSpec},
		"not vfio-bound":   {device: fakePCIDevice{address: "0000:01:00.0", class: "0x030000", driver: "host-gpu"}, want: ErrInvalidVMSpec},
		"report fails":     {device: gpuDevice("0000:01:00.0"), attestor: &fakeGPUAttestor{err: failing}, want: failing},
		"empty report":     {device: gpuDevice("0000:01:00.0"), attestor: emptyGPUAttestor{}, want: nil},
		"invalid in spec":  {device: gpuDevice("0000:01:00.0"), want: ErrInvalidVMSpec},
		"needs trusted VM": {device: gpuDevice("0000:01:00.0"), want: ErrInvalidVMSpec},
	} {
		t.Run(name, func(t *testing.T) {
			orch := newGPUOrchestrator(t, tc.device)
			if tc.attestor != nil {
				orch.SetGPUAttestor(tc.attestor)
			}
			spec := VMSpec{GPUs: []string{"0000:01:00.0"}}
			switch name {
			case "invalid in spec":
				spec.GPUs = []string{"gpu0"}
			case "needs trusted VM":
				spec.DisableTPM = true
			}

			inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, spec)

			assert.Nil(t, inst)
			require.Error(t, err)
			if tc.want != nil {
				assert.ErrorIs(t, err, tc.want)
			}
			entries, readErr := os.ReadDir(orch.config.WorkDir)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "a refused unit leaves no work directory")
			assert.Empty(t, orch.instances)
		})
	}
}

type emptyGPUAttestor struct{}

func (emptyGPUAttestor) Report(context.Context, GPUInventory, []byte) (*GPUAttestationReport, error) {
	return &GPUAttestationReport{Format: "test"}, nil
}

func TestVMSpecValidate_GPUs(t *testing.T) {
	assert.NoError(t, VMSpec{GPUs: []string{"01:00.0", "0000:02:00.0"}}.Validate())
	assert.ErrorIs(t, VMSpec{GPUs: []string{"01:00.0", "0000:01:00.0"}}.Validate(), ErrInvalidVMSpec)
	assert.ErrorIs(t, VMSpec{GPUs: []string{"bad"}}.Validate(), ErrInvalidVMSpec)
	assert.ErrorIs(t, VMSpec{GPUs: []string{"01:00.0"}, DisableTPM: true}.Validate(), ErrInvalidVMSpec)
	assert.False(t, VMSpec{GPUs: []string{"01:00.0"}}.IsDefault())
}

func TestCloneInstance_CopiesGPUManifest(t *testing.T) {
	in := &Instance{GPUs: []AssignedGPU{{
		Inventory:    GPUInventory{Address: "0000:01:00.0"},
		ReportStatus: GPUReportCollected,
		Report:       &GPUAttestationReport{Evidence: []byte("r"), Nonce: []byte("n")},
	}}, Config: &InstanceConfig{GPUs: []string{"0000:01:00.0"}}}

	out := cloneInstance(in)
	out.GPUs[0].Report.Evidence[0] = 'x'
	out.GPUs[0].Inventory.Address = "changed"
	out.Config.GPUs[0] = "changed"

	assert.Equal(t, []byte("r"), in.GPUs[0].Report.Evidence)
	assert.Equal(t, "0000:01:00.0", in.GPUs[0].Inventory.Address)
	assert.Equal(t, "0000:01:00.0", in.Config.GPUs[0])
}

func TestReadSysfsROM_AbsentROM(t *testing.T) {
	b, err := readSysfsROM(filepath.Join(t.TempDir(), "rom"))
	require.NoError(t, err)
	assert.Nil(t, b)
	assert.Equal(t, "", romDigest(readSysfsROM, filepath.Join(t.TempDir(), "rom")))
}
