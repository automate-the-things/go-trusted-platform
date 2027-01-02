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
	"encoding/binary"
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
	// config is the device's configuration space; nil means a full space
	// with no report capability (pciConfig()).
	config []byte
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
		config := d.config
		if config == nil {
			config = pciConfig()
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, "config"), config, 0o644))
	}
	return root, func(path string) ([]byte, error) { return roms[path], nil }
}

// pciConfig returns a 4 KiB PCI configuration space whose extended
// capability list holds caps in order (an AER capability when none).
func pciConfig(caps ...uint16) []byte {
	config := make([]byte, pciConfigSpaceSize)
	if len(caps) == 0 {
		caps = []uint16{0x0001}
	}
	offset := pciExtCapOffset
	for i, id := range caps {
		next := 0
		if i < len(caps)-1 {
			next = offset + 0x40
		}
		binary.LittleEndian.PutUint32(config[offset:], uint32(id)|1<<16|uint32(next)<<20)
		offset = next
	}
	return config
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

func TestCreateWithSpec_ResultEditsLeaveReservation(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))
	profile := &entities.DeviceProfile{Name: "vm"}
	first, err := orch.CreateWithSpec(context.Background(), profile, VMSpec{GPUs: []string{"0000:01:00.0"}})
	require.NoError(t, err)
	require.Len(t, first.GPUs, 1)

	first.GPUs[0].Inventory.Address = ""
	first.GPUs[0].Inventory.ROMSHA256 = "edited"
	first.Config.GPUs[0] = "0000:02:00.0"
	first.GPUs = nil

	stored, err := orch.Get(context.Background(), first.ID)
	require.NoError(t, err)
	require.Len(t, stored.GPUs, 1, "the stored manifest keeps its GPU")
	assert.Equal(t, "0000:01:00.0", stored.GPUs[0].Inventory.Address)
	assert.NotEqual(t, "edited", stored.GPUs[0].Inventory.ROMSHA256)
	assert.Equal(t, []string{"0000:01:00.0"}, stored.Config.GPUs)

	second, err := orch.CreateWithSpec(context.Background(), profile, VMSpec{GPUs: []string{"01:00.0"}})
	assert.Nil(t, second)
	assert.ErrorIs(t, err, ErrGPUAssigned, "an edit to the result frees no GPU")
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

func TestCreateWithSpec_DefaultAttestorChecksReportSupport(t *testing.T) {
	doe := gpuDevice("0000:01:00.0")
	doe.config = pciConfig(0x0001, 0x000b, pciExtCapIDDOE)
	plain := gpuDevice("0000:02:00.0")
	plain.config = pciConfig(0x0001, 0x000b)
	orch := newGPUOrchestrator(t, doe, plain)
	orch.gpuAttestor = nil
	// The DOE device's SPDM responder signs its measurements and speaks no
	// SPDM version this host does: it has a report the host cannot collect.
	responder := newFakeSPDMResponder()
	responder.versions = []uint16{0x1000}
	device := spdmDevice(responder)
	device.offset = pciExtCapOffset + 0x80
	orch.openGPUConfig = func(string) (pciConfigSpace, error) { return device, nil }
	profile := &entities.DeviceProfile{Name: "vm"}

	inst, err := orch.CreateWithSpec(context.Background(), profile, VMSpec{GPUs: []string{"02:00.0"}})
	require.NoError(t, err)
	assert.Equal(t, GPUReportUnsupported, inst.GPUs[0].ReportStatus, "no DOE mailbox: no report support")

	inst, err = orch.CreateWithSpec(context.Background(), profile, VMSpec{GPUs: []string{"01:00.0"}})
	assert.Nil(t, inst)
	assert.ErrorIs(t, err, ErrGPUReportUnavailable, "a device with report support is never recorded unsupported")
}

func TestPCIGPUAttestor_Report(t *testing.T) {
	short := gpuDevice("0000:01:00.0")
	short.config = make([]byte, 64)
	loop := gpuDevice("0000:02:00.0")
	loop.config = pciConfig()
	binary.LittleEndian.PutUint32(loop.config[pciExtCapOffset:], 0x0001|1<<16|uint32(pciExtCapOffset)<<20)
	bad := gpuDevice("0000:03:00.0")
	bad.config = pciConfig()
	binary.LittleEndian.PutUint32(bad.config[pciExtCapOffset:], 0x0001|1<<16|0x42<<20)
	empty := gpuDevice("0000:04:00.0")
	empty.config = make([]byte, pciConfigSpaceSize)
	root, _ := fakeSysfs(t, short, loop, bad, empty)
	attestor := &PCIGPUAttestor{SysfsRoot: root}

	for address, want := range map[string]error{
		"0000:01:00.0": nil, // short: an error, not unsupported
		"0000:02:00.0": nil, // loop
		"0000:03:00.0": nil, // malformed next pointer
		"0000:09:00.0": nil, // absent
		"0000:04:00.0": ErrGPUReportUnsupported,
	} {
		t.Run(address, func(t *testing.T) {
			report, err := attestor.Report(context.Background(), GPUInventory{Address: address}, nil)
			assert.Nil(t, report)
			require.Error(t, err)
			if want != nil {
				assert.ErrorIs(t, err, want)
				return
			}
			assert.NotErrorIs(t, err, ErrGPUReportUnsupported, "an unreadable capability list is never taken as no report support")
		})
	}
}

func TestNewQEMUOrchestrator_DefaultGPUAttestorIsPCI(t *testing.T) {
	orch := newSWTPMTestOrchestrator(t, &fakeHost{})
	assert.Nil(t, orch.gpuAttestor, "the default attestor is resolved at collection time")
	device := &fakeDOEDevice{errStatus: true}
	doe, open := doeGPU("0000:01:00.0", device)
	orch.gpuSysfsRoot, orch.readGPUROM = fakeSysfs(t, doe)
	orch.openGPUConfig = open
	_, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"01:00.0"}})
	require.Error(t, err, "production init asks the device, it does not record unsupported")
	assert.NotErrorIs(t, err, ErrGPUReportUnsupported)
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
			orch.lifecycle.mu.RLock()
			defer orch.lifecycle.mu.RUnlock()
			assert.Empty(t, orch.lifecycle.states, "a refused unit leaves no lifecycle state")
			assert.Empty(t, orch.lifecycle.timestamps, "a refused unit leaves no lifecycle timestamp")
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
	digest, err := romDigest(readSysfsROM, filepath.Join(t.TempDir(), "rom"))
	require.NoError(t, err)
	assert.Equal(t, "", digest, "an absent ROM is no ROM digest and no error")
}

// TestCreateWithSpec_ROMDisableFailureRefusesUnit proves a GPU whose option
// ROM attribute cannot be disabled after its read refuses the unit, with
// the cleanup error, instead of passing as a GPU without a ROM.
func TestCreateWithSpec_ROMDisableFailureRefusesUnit(t *testing.T) {
	orch := newGPUOrchestrator(t, gpuDevice("0000:01:00.0"))
	disableFails := errors.New("disable failed")
	attr := &romAttr{writeErr: map[string]error{"0\n": disableFails}}
	orch.readGPUROM = func(path string) ([]byte, error) {
		return readROMAttr(path, attr.write, func(string) ([]byte, error) { return []byte("rom"), nil })
	}

	inst, err := orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"0000:01:00.0"}})

	assert.Nil(t, inst)
	assert.ErrorIs(t, err, disableFails)
	assert.ErrorIs(t, err, errROMLeftEnabled)
	assert.Empty(t, orch.instances)
	assert.Empty(t, orch.lifecycle.ListInstances())

	// A ROM that cannot be read, its attribute disabled again, is a GPU
	// without a ROM digest, as an absent ROM is.
	attr.writeErr = nil
	orch.readGPUROM = func(path string) ([]byte, error) {
		return readROMAttr(path, attr.write, func(string) ([]byte, error) { return nil, errors.New("no valid ROM image") })
	}
	inst, err = orch.CreateWithSpec(context.Background(), &entities.DeviceProfile{Name: "vm"}, VMSpec{GPUs: []string{"0000:01:00.0"}})
	require.NoError(t, err)
	assert.Equal(t, "", inst.GPUs[0].Inventory.ROMSHA256)
	assert.False(t, attr.enabled, "the ROM attribute is left disabled")
}

// romAttr records the writes to a fake PCI ROM sysfs attribute and keeps
// its enabled state the way the kernel does: only "0\n" disables it.
type romAttr struct {
	writes   []string
	enabled  bool
	writeErr map[string]error
}

func (a *romAttr) write(_ string, value []byte) error {
	a.writes = append(a.writes, string(value))
	if err := a.writeErr[string(value)]; err != nil {
		return err
	}
	a.enabled = string(value) != "0\n"
	return nil
}

func TestReadROMAttr_EnableReadDisable(t *testing.T) {
	readFails := errors.New("read failed")
	disableFails := errors.New("disable failed")
	enableFails := errors.New("enable failed")
	for name, tc := range map[string]struct {
		readErr  error
		writeErr map[string]error
		wantErr  []error
		wantROM  []byte
		writes   []string
	}{
		"read":          {wantROM: []byte("rom"), writes: []string{"1\n", "0\n"}},
		"read fails":    {readErr: readFails, wantErr: []error{readFails}, writes: []string{"1\n", "0\n"}},
		"enable fails":  {writeErr: map[string]error{"1\n": enableFails}, wantErr: []error{enableFails}, writes: []string{"1\n"}},
		"disable fails": {writeErr: map[string]error{"0\n": disableFails}, wantErr: []error{disableFails, errROMLeftEnabled}, writes: []string{"1\n", "0\n"}},
		"both fail":     {readErr: readFails, writeErr: map[string]error{"0\n": disableFails}, wantErr: []error{readFails, disableFails}, writes: []string{"1\n", "0\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			attr := &romAttr{writeErr: tc.writeErr}
			read := func(string) ([]byte, error) {
				assert.True(t, attr.enabled, "the ROM is read while enabled")
				if tc.readErr != nil {
					return nil, tc.readErr
				}
				return []byte("rom"), nil
			}

			rom, err := readROMAttr("rom", attr.write, read)

			assert.Equal(t, tc.writes, attr.writes)
			assert.Equal(t, tc.wantROM, rom)
			for _, want := range tc.wantErr {
				assert.ErrorIs(t, err, want)
			}
			if len(tc.wantErr) == 0 {
				require.NoError(t, err)
			}
			if tc.writeErr["0\n"] == nil && tc.writeErr["1\n"] == nil {
				assert.False(t, attr.enabled, "the ROM attribute is left disabled")
			}
		})
	}
}

func TestReadSysfsROM_DisablesAfterRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rom")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))

	_, err := readSysfsROM(path)
	require.NoError(t, err)

	b, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "0\n", string(b), "the last write is the kernel's disable value")
}
