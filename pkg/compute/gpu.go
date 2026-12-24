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
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// GPU report states recorded in a unit's manifest.
const (
	// GPUReportCollected means the device produced an attestation report
	// for the unit's launch and the manifest carries it.
	GPUReportCollected = "collected"

	// GPUReportUnsupported means the device has no report support: the
	// manifest carries the inventory only, and no report.
	GPUReportUnsupported = "unsupported"
)

// pciClassDisplay is the PCI base class of display controllers (VGA,
// 3D and other display controllers), the device class a GPU has.
const pciClassDisplay = "0x03"

// pciDriverVFIO is the host driver a device is bound to before it can be
// passed through to a guest.
const pciDriverVFIO = "vfio-pci"

// gpuNonceSize is the size of the nonce a GPU report is bound to.
const gpuNonceSize = 32

// defaultSysfsRoot is where the PCI device tree is read from.
const defaultSysfsRoot = "/sys"

var (
	// ErrGPUNotFound is returned when an assigned GPU address names no
	// PCI device on the host.
	ErrGPUNotFound = errors.New("GPU not found")

	// ErrGPUAssigned is returned when a GPU is already assigned to another
	// unit: a GPU is visible to one unit only.
	ErrGPUAssigned = errors.New("GPU already assigned to another unit")

	// ErrGPUReportUnsupported is returned by a GPUAttestor for a device
	// that has no report support.
	ErrGPUReportUnsupported = errors.New("GPU attestation report not supported")

	// ErrGPUReportUnavailable is returned by PCIGPUAttestor for a device
	// that supports a report the host cannot collect: the device does not
	// join a trusted unit without it.
	ErrGPUReportUnavailable = errors.New("GPU attestation report not collectable on this host")
)

// GPUInventory is the firmware inventory of a GPU, read from the host's
// PCI device tree when the GPU is assigned to a unit.
type GPUInventory struct {
	// Address is the GPU's PCI address (domain:bus:slot.function).
	Address string `json:"address" yaml:"address"`

	// VendorID, DeviceID, SubsystemVendorID and SubsystemDeviceID are the
	// PCI identifiers, as the host reports them (for example 0x1234).
	VendorID          string `json:"vendor_id" yaml:"vendor_id"`
	DeviceID          string `json:"device_id" yaml:"device_id"`
	SubsystemVendorID string `json:"subsystem_vendor_id,omitempty" yaml:"subsystem_vendor_id,omitempty"`
	SubsystemDeviceID string `json:"subsystem_device_id,omitempty" yaml:"subsystem_device_id,omitempty"`

	// Class is the PCI class code (for example 0x030200).
	Class string `json:"class" yaml:"class"`

	// Revision is the PCI revision id, which identifies the silicon and
	// firmware stepping.
	Revision string `json:"revision,omitempty" yaml:"revision,omitempty"`

	// Driver is the host driver the device is bound to (vfio-pci).
	Driver string `json:"driver" yaml:"driver"`

	// IOMMUGroup is the device's IOMMU group.
	IOMMUGroup string `json:"iommu_group,omitempty" yaml:"iommu_group,omitempty"`

	// ROMSHA256 is the hex SHA-256 of the device's option ROM (its
	// firmware image) when the host exposes one; empty otherwise.
	ROMSHA256 string `json:"rom_sha256,omitempty" yaml:"rom_sha256,omitempty"`
}

// GPUAttestationReport is the attestation evidence a GPU produced for a
// unit's launch, bound to Nonce.
type GPUAttestationReport struct {
	// Format names the evidence format the attestor produced.
	Format string `json:"format" yaml:"format"`

	// Nonce is the anti-replay nonce the report is bound to.
	Nonce []byte `json:"nonce" yaml:"nonce"`

	// Evidence is the device's signed report, as the device returned it.
	Evidence []byte `json:"evidence" yaml:"evidence"`

	// CollectedAt is when the report was collected.
	CollectedAt time.Time `json:"collected_at" yaml:"collected_at"`
}

// AssignedGPU is a GPU's entry in a unit's manifest: its inventory and,
// when the device supports one, its attestation report.
type AssignedGPU struct {
	Inventory GPUInventory `json:"inventory" yaml:"inventory"`

	// ReportStatus is GPUReportCollected or GPUReportUnsupported.
	ReportStatus string `json:"report_status" yaml:"report_status"`

	// Report is the device's attestation report; nil unless ReportStatus
	// is GPUReportCollected.
	Report *GPUAttestationReport `json:"report,omitempty" yaml:"report,omitempty"`
}

// GPUAttestor collects a GPU's attestation report. An attestor returns
// ErrGPUReportUnsupported for a device it cannot attest; the manifest then
// records the report as unsupported. Any other error refuses the
// assignment: a device that claims a report and cannot produce one does
// not join a trusted unit.
type GPUAttestor interface {
	Report(ctx context.Context, inventory GPUInventory, nonce []byte) (*GPUAttestationReport, error)
}

// SetGPUAttestor sets the attestor that collects assigned GPUs' reports,
// in place of the default PCIGPUAttestor (an attestor for a device class
// whose reports the host can collect). Set it once before the
// orchestrator handles requests.
func (o *QEMUOrchestrator) SetGPUAttestor(attestor GPUAttestor) {
	o.gpuAttestor = attestor
}

func (o *QEMUOrchestrator) sysfsRoot() string {
	if o.gpuSysfsRoot != "" {
		return o.gpuSysfsRoot
	}
	return defaultSysfsRoot
}

func (o *QEMUOrchestrator) romReader() func(string) ([]byte, error) {
	if o.readGPUROM != nil {
		return o.readGPUROM
	}
	return readSysfsROM
}

// assignGPUs reads the inventory of each GPU a unit asks for, refuses a
// GPU another unit holds, and collects each GPU's report. The caller holds
// o.mu.
func (o *QEMUOrchestrator) assignGPUs(ctx context.Context, addresses []string) ([]AssignedGPU, error) {
	if len(addresses) == 0 {
		return nil, nil
	}
	held := make(map[string]string)
	for id, qi := range o.instances {
		if qi.instance == nil {
			continue
		}
		for _, g := range qi.instance.GPUs {
			held[g.Inventory.Address] = id
		}
	}
	assigned := make([]AssignedGPU, 0, len(addresses))
	for _, raw := range addresses {
		address, err := qemu.NormalizePCIAddress(raw)
		if err != nil {
			return nil, invalidVMSpec("invalid GPU address " + raw)
		}
		if owner, ok := held[address]; ok {
			return nil, &SentinelCauseError{Sentinel: ErrGPUAssigned, Cause: &MessageError{Msg: address + " is assigned to " + owner}}
		}
		inv, err := readGPUInventory(o.sysfsRoot(), o.romReader(), address)
		if err != nil {
			return nil, err
		}
		entry, err := o.collectGPUReport(ctx, inv)
		if err != nil {
			return nil, err
		}
		assigned = append(assigned, entry)
	}
	return assigned, nil
}

func (o *QEMUOrchestrator) collectGPUReport(ctx context.Context, inv GPUInventory) (AssignedGPU, error) {
	entry := AssignedGPU{Inventory: inv, ReportStatus: GPUReportUnsupported}
	attestor := o.gpuAttestor
	if attestor == nil {
		attestor = &PCIGPUAttestor{SysfsRoot: o.sysfsRoot(), openConfig: o.openGPUConfig}
	}
	nonce := make([]byte, gpuNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return AssignedGPU{}, &WrappedError{Msg: "failed to generate GPU report nonce", Err: err}
	}
	report, err := attestor.Report(ctx, inv, nonce)
	switch {
	case errors.Is(err, ErrGPUReportUnsupported):
		return entry, nil
	case err != nil:
		return AssignedGPU{}, &WrappedError{Msg: "failed to collect the attestation report of GPU " + inv.Address, Err: err}
	case report == nil || len(report.Evidence) == 0:
		return AssignedGPU{}, &MessageError{Msg: "GPU " + inv.Address + " returned an empty attestation report"}
	}
	entry.ReportStatus = GPUReportCollected
	entry.Report = report
	return entry, nil
}

// PCI configuration space layout used to find a device's report support.
const (
	// pciExtCapOffset is where the PCIe extended capability list starts.
	pciExtCapOffset = 0x100

	// pciConfigSpaceSize is the size of a PCIe device's configuration
	// space.
	pciConfigSpaceSize = 0x1000

	// pciExtCapIDDOE is the Data Object Exchange extended capability: the
	// mailbox a device answers SPDM over (PCIe 6.0 sec. 6.30) when its DOE
	// discovery lists the CMA/SPDM protocol.
	pciExtCapIDDOE = 0x002e

	// pciExtCapMax bounds the capability walk (a list is at most this long
	// in a 4 KiB space).
	pciExtCapMax = (pciConfigSpaceSize - pciExtCapOffset) / 4
)

// PCIGPUAttestor is the production GPUAttestor of the local QEMU
// orchestrator. It discovers a GPU's report support through the device's
// own protocols and collects the report where there is one:
//
//   - a device without a Data Object Exchange mailbox, or whose mailboxes
//     offer no CMA/SPDM protocol (DOE discovery), or whose SPDM responder
//     has no signed measurements (CAPABILITIES), has no report support:
//     ErrGPUReportUnsupported, answered only once every mailbox has been
//     asked;
//   - otherwise it collects the device's signed SPDM measurement report
//     (GET_MEASUREMENTS over the DOE mailbox) bound to the nonce, in
//     format gpuReportFormatSPDM, after checking its signature against
//     the device's certificate chain (verifySPDMEvidence);
//   - a device with signed measurements whose report the host cannot
//     collect (no common SPDM version, no certificate) is refused with
//     ErrGPUReportUnavailable, as is any mailbox or protocol failure or
//     a report that does not verify:
//     a device that has a report is never recorded as one without.
type PCIGPUAttestor struct {
	// SysfsRoot is where the PCI device tree is read from; empty means
	// /sys.
	SysfsRoot string

	// openConfig opens a device's configuration space for its DOE
	// mailbox; nil means through sysfs. Overridable seam for tests.
	openConfig func(path string) (pciConfigSpace, error)
}

// Report implements GPUAttestor.
func (a *PCIGPUAttestor) Report(ctx context.Context, inventory GPUInventory, nonce []byte) (*GPUAttestationReport, error) {
	root := a.SysfsRoot
	if root == "" {
		root = defaultSysfsRoot
	}
	path := filepath.Join(root, "bus", "pci", "devices", inventory.Address, "config")
	config, err := os.ReadFile(path)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to read the PCI configuration space of GPU " + inventory.Address, Err: err}
	}
	mailboxes, err := extendedCapabilities(config, pciExtCapIDDOE)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to read the capabilities of GPU " + inventory.Address, Err: err}
	}
	if len(mailboxes) == 0 {
		return nil, ErrGPUReportUnsupported
	}
	open := a.openConfig
	if open == nil {
		open = openSysfsConfig
	}
	space, err := open(path)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrGPUReportUnavailable, Cause: &WrappedError{Msg: "failed to open the DOE mailbox of GPU " + inventory.Address, Err: err}}
	}
	defer space.Close()
	for _, offset := range mailboxes {
		mailbox := &doeMailbox{config: space, offset: int64(offset)}
		spdm, err := mailbox.supportsSPDM(ctx)
		if err != nil {
			return nil, &WrappedError{Msg: "failed to discover the DOE protocols of GPU " + inventory.Address, Err: err}
		}
		if !spdm {
			continue
		}
		requester := &spdmRequester{send: func(ctx context.Context, req []byte) ([]byte, error) {
			return mailbox.exchange(ctx, doeVendorPCISIG, doeTypeCMASPDM, req)
		}}
		evidence, err := requester.collect(ctx, nonce)
		if errors.Is(err, errSPDMNoReport) {
			// Another mailbox's responder may sign measurements.
			continue
		}
		if err != nil {
			return nil, &WrappedError{Msg: "failed to collect the SPDM measurements of GPU " + inventory.Address, Err: err}
		}
		encoded, err := json.Marshal(evidence)
		if err != nil {
			return nil, &WrappedError{Msg: "failed to encode the SPDM measurements of GPU " + inventory.Address, Err: err}
		}
		return &GPUAttestationReport{
			Format:      gpuReportFormatSPDM,
			Nonce:       slices.Clone(nonce),
			Evidence:    encoded,
			CollectedAt: time.Now().UTC(),
		}, nil
	}
	return nil, ErrGPUReportUnsupported
}

// extendedCapabilities walks the PCIe extended capability list of a
// configuration space and returns the offsets of every capability id. A
// configuration space shorter than the extended space (read without the
// privilege to see it) is an error: the absence of a capability cannot be
// told from it.
func extendedCapabilities(config []byte, id uint16) ([]int, error) {
	if len(config) < pciConfigSpaceSize {
		return nil, &MessageError{Msg: "the PCI extended configuration space is not readable (" + strconv.Itoa(len(config)) + " bytes)"}
	}
	var found []int
	offset := pciExtCapOffset
	for range pciExtCapMax {
		header := binary.LittleEndian.Uint32(config[offset : offset+4])
		if header == 0 || header == 0xffffffff {
			return found, nil
		}
		if header&0xffff == uint32(id) {
			found = append(found, offset)
		}
		next := int(header >> 20)
		if next == 0 {
			return found, nil
		}
		if next < pciExtCapOffset || next > pciConfigSpaceSize-4 || next&3 != 0 {
			return nil, &MessageError{Msg: "malformed PCI extended capability list (next " + strconv.Itoa(next) + ")"}
		}
		offset = next
	}
	return nil, &MessageError{Msg: "PCI extended capability list does not end"}
}

// readGPUInventory reads a GPU's inventory from the PCI device tree under
// sysfsRoot. The device must exist, be a display controller and be bound
// to vfio-pci.
func readGPUInventory(sysfsRoot string, readROM func(string) ([]byte, error), address string) (GPUInventory, error) {
	dir := filepath.Join(sysfsRoot, "bus", "pci", "devices", address)
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return GPUInventory{}, &SentinelCauseError{Sentinel: ErrGPUNotFound, Cause: &MessageError{Msg: address}}
		}
		return GPUInventory{}, &WrappedError{Msg: "failed to read GPU " + address, Err: err}
	}
	attr := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	link := func(name string) string {
		target, err := os.Readlink(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		return filepath.Base(target)
	}
	inv := GPUInventory{
		Address:           address,
		VendorID:          attr("vendor"),
		DeviceID:          attr("device"),
		SubsystemVendorID: attr("subsystem_vendor"),
		SubsystemDeviceID: attr("subsystem_device"),
		Class:             attr("class"),
		Revision:          attr("revision"),
		Driver:            link("driver"),
		IOMMUGroup:        link("iommu_group"),
	}
	if !strings.HasPrefix(strings.ToLower(inv.Class), pciClassDisplay) {
		return GPUInventory{}, invalidVMSpec("PCI device " + address + " is not a GPU (class " + inv.Class + ")")
	}
	if inv.Driver != pciDriverVFIO {
		return GPUInventory{}, invalidVMSpec("GPU " + address + " is not bound to " + pciDriverVFIO + " (driver " + inv.Driver + ")")
	}
	rom, err := romDigest(readROM, filepath.Join(dir, "rom"))
	if err != nil {
		return GPUInventory{}, &WrappedError{Msg: "failed to read the option ROM of GPU " + address, Err: err}
	}
	inv.ROMSHA256 = rom
	return inv, nil
}

// readSysfsROM reads a PCI device's option ROM through sysfs, which takes
// enabling the ROM first and disabling it after (readROMAttr).
// It returns nil when the host exposes no ROM for the device.
func readSysfsROM(path string) ([]byte, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return readROMAttr(path, writeSysfsAttr, os.ReadFile)
}

// romEnable and romDisable are the values the kernel's PCI ROM sysfs
// attribute takes: it disables the ROM only on the two-byte write "0\n",
// and enables it on any other write.
var (
	romEnable  = []byte("1\n")
	romDisable = []byte("0\n")
)

// writeSysfsAttr writes a sysfs attribute in one write.
func writeSysfsAttr(path string, value []byte) error {
	return os.WriteFile(path, value, 0)
}

// errROMLeftEnabled marks a failure to disable a PCI device's option ROM
// after reading it: the ROM attribute is left enabled, which refuses the
// assignment instead of passing for a device without a ROM.
var errROMLeftEnabled = errors.New("option ROM left enabled")

// readROMAttr enables a PCI device's ROM attribute, reads it and disables
// it again, whether or not the read succeeded. A failed disable is
// returned, marked errROMLeftEnabled: the ROM is left readable otherwise
// unnoticed.
func readROMAttr(path string, write func(string, []byte) error, read func(string) ([]byte, error)) (rom []byte, err error) {
	if err := write(path, romEnable); err != nil {
		return nil, err
	}
	defer func() {
		if derr := write(path, romDisable); derr != nil {
			rom = nil
			err = errors.Join(err, &SentinelCauseError{Sentinel: errROMLeftEnabled, Cause: &WrappedError{Msg: "failed to disable the option ROM " + path, Err: derr}})
		}
	}()
	return read(path)
}

// romDigest returns the hex SHA-256 of a device's option ROM, or "" when
// the host exposes none or it cannot be read. A ROM whose attribute could
// not be disabled after the read is an error, not an absent ROM.
func romDigest(read func(string) ([]byte, error), path string) (string, error) {
	b, err := read(path)
	if errors.Is(err, errROMLeftEnabled) {
		return "", err
	}
	if err != nil || len(b) == 0 {
		return "", nil
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// vfioDevices returns the qemu passthrough devices of a unit's GPUs.
func vfioDevices(gpus []AssignedGPU) []qemu.VFIODevice {
	if len(gpus) == 0 {
		return nil
	}
	out := make([]qemu.VFIODevice, 0, len(gpus))
	for i, g := range gpus {
		out = append(out, qemu.VFIODevice{Address: g.Inventory.Address, ID: "gpu" + strconv.Itoa(i)})
	}
	return out
}

// cloneGPUs deep-copies a manifest's GPU entries.
func cloneGPUs(in []AssignedGPU) []AssignedGPU {
	if in == nil {
		return nil
	}
	out := slices.Clone(in)
	for i := range out {
		if r := out[i].Report; r != nil {
			c := *r
			c.Nonce = slices.Clone(r.Nonce)
			c.Evidence = slices.Clone(r.Evidence)
			out[i].Report = &c
		}
	}
	return out
}
