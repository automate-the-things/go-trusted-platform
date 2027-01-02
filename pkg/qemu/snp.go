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

package qemu

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"

	"github.com/klauspost/cpuid/v2"
)

// AMD SEV-SNP guest policy bits (SEV-SNP firmware ABI, Table "Guest Policy
// Structure"). The policy is fixed at launch and is part of the report.
const (
	// SNPPolicySMT allows the guest to run on a host with SMT enabled.
	SNPPolicySMT uint64 = 1 << 16
	// SNPPolicyReserved1 is reserved and must be one.
	SNPPolicyReserved1 uint64 = 1 << 17
	// SNPPolicyMigrateMA allows a migration agent.
	SNPPolicyMigrateMA uint64 = 1 << 18
	// SNPPolicyDebug allows the host to debug the guest: it can read and
	// write guest memory, so a guest with it set is not confidential.
	SNPPolicyDebug uint64 = 1 << 19

	// SNPDefaultPolicy is QEMU's default policy: SMT allowed, the
	// must-be-one bit, no debug, no migration agent.
	SNPDefaultPolicy = SNPPolicySMT | SNPPolicyReserved1

	// SNPHostDataSize is the size of the host data field of the report.
	SNPHostDataSize = 32
)

// Host paths the default SNP probe reads.
const (
	// snpParamPath is the kvm_amd module parameter that is Y when the
	// host kernel enabled SEV-SNP.
	snpParamPath = "/sys/module/kvm_amd/parameters/sev_snp"
	// sevDevice is the AMD secure processor device QEMU opens for an SNP
	// launch.
	sevDevice = "/dev/sev"
)

var (
	// ErrSNPUnavailable is returned when a guest asks for SEV-SNP and the
	// host cannot launch one: no KVM, the kvm_amd sev_snp parameter off,
	// /dev/sev unusable, or the CPU without memory encryption. The guest
	// is never started as a plain guest instead.
	ErrSNPUnavailable = errors.New("SEV-SNP is not available on this host")

	// ErrSNPInvalid is returned when the SNP block itself is unusable: a
	// policy with the debug bit or without the must-be-one bit, host data
	// of the wrong size, no SNP firmware, or a setting an SNP guest cannot
	// have (Secure Boot, a foreign architecture, passed-through devices).
	ErrSNPInvalid = errors.New("invalid SEV-SNP configuration")
)

// SNPConfig asks for the guest to be launched as an AMD SEV-SNP guest.
// Untried on an SNP host: the arguments follow QEMU's sev-snp-guest object
// and prove nothing about a guest until its report is appraised.
type SNPConfig struct {
	// Policy is the SNP guest policy. Bit 17 must be set and the debug
	// bit (19) must be clear.
	Policy uint64 `yaml:"policy" json:"policy" mapstructure:"policy"`

	// HostData is optional data, exactly 32 bytes, the host places in the
	// guest's attestation report.
	HostData []byte `yaml:"host_data,omitempty" json:"host_data,omitempty" mapstructure:"host_data"`

	// Firmware is an OVMF build for SNP (OVMF.fd from the AmdSev package),
	// loaded with -bios. An SNP guest has no pflash NVRAM.
	Firmware string `yaml:"firmware" json:"firmware" mapstructure:"firmware"`
}

// SNPHost is what the host tells an SNP launch: where the C-bit sits in a
// guest physical address and how many address bits memory encryption
// takes away.
type SNPHost struct {
	CBitPos         uint32
	ReducedPhysBits uint32
}

// Validate checks the policy and host data. The firmware path is checked
// when the command is built.
func (s *SNPConfig) Validate() error {
	if s.Policy&SNPPolicyReserved1 == 0 {
		return &SentinelCauseError{Sentinel: ErrSNPInvalid, Cause: &MessageError{Msg: fmt.Sprintf("policy %#x lacks the must-be-one bit 17", s.Policy)}}
	}
	if s.Policy&SNPPolicyDebug != 0 {
		return &SentinelCauseError{Sentinel: ErrSNPInvalid, Cause: &MessageError{Msg: fmt.Sprintf("policy %#x allows debugging the guest", s.Policy)}}
	}
	if len(s.HostData) != 0 && len(s.HostData) != SNPHostDataSize {
		return &SentinelCauseError{Sentinel: ErrSNPInvalid, Cause: &MessageError{Msg: fmt.Sprintf("host data is %d bytes, want %d", len(s.HostData), SNPHostDataSize)}}
	}
	return nil
}

// snpUnavailable wraps the reason a host cannot launch an SNP guest.
func snpUnavailable(cause error) error {
	return &SentinelCauseError{Sentinel: ErrSNPUnavailable, Cause: cause}
}

// ProbeSNPHost is the default Config.SNPProbe: the kvm_amd sev_snp
// parameter is on, /dev/sev opens read-write and the CPU reports memory
// encryption.
func ProbeSNPHost() (SNPHost, error) {
	return probeSNPHostAt(snpParamPath, sevDevice, cpuid.CPU.AMDMemEncryption)
}

// probeSNPHostAt reports whether the kvm_amd sev_snp parameter at param is
// on, the device at dev opens read-write and the CPU reports memory
// encryption, and returns the C-bit position and the address reduction.
func probeSNPHostAt(param, dev string, mem cpuid.AMDMemEncryptionSupport) (SNPHost, error) {
	b, err := os.ReadFile(param)
	if err != nil {
		return SNPHost{}, snpUnavailable(err)
	}
	if v := strings.TrimSpace(string(b)); v != "Y" && v != "1" {
		return SNPHost{}, snpUnavailable(&MessageError{Msg: param + " is " + v})
	}
	f, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		return SNPHost{}, snpUnavailable(err)
	}
	if err := f.Close(); err != nil {
		return SNPHost{}, snpUnavailable(err)
	}
	if !mem.Available || mem.CBitPossition == 0 {
		return SNPHost{}, snpUnavailable(&MessageError{Msg: "the CPU reports no AMD memory encryption"})
	}
	return SNPHost{CBitPos: mem.CBitPossition, ReducedPhysBits: mem.PhysAddrReduction}, nil
}

// snpHost probes the host for an SNP launch. kvm and kvmErr are the result
// of Config.kvm: an SNP guest without KVM is refused, never run under TCG.
func (c *Config) snpHost(kvm bool, kvmErr error) (SNPHost, error) {
	if !kvm {
		if kvmErr == nil {
			kvmErr = &MessageError{Msg: "KVM is off or cannot accelerate this guest"}
		}
		return SNPHost{}, snpUnavailable(kvmErr)
	}
	probe := c.SNPProbe
	if probe == nil {
		probe = ProbeSNPHost
	}
	return probe()
}

// validateSNP checks the settings an SNP guest cannot combine with.
func (c *Config) validateSNP() error {
	if c.SNP == nil {
		return nil
	}
	invalid := func(msg string) error {
		return &SentinelCauseError{Sentinel: ErrSNPInvalid, Cause: &MessageError{Msg: msg}}
	}
	switch {
	case c.arch() != ArchX86_64:
		return invalid("an SNP guest is x86_64, got " + string(c.arch()))
	case c.SecureBoot:
		return invalid("Secure Boot needs SMM, which an SNP guest does not have")
	case len(c.VFIODevices) > 0:
		return invalid("an SNP guest takes no passed-through PCI devices")
	}
	return c.SNP.Validate()
}

// snpFirmware returns -bios with the SNP firmware.
func snpFirmware(c *Config) ([]string, error) {
	if c.SNP.Firmware == "" {
		return nil, &SentinelCauseError{Sentinel: ErrFirmwareMissing, Cause: &MessageError{Msg: "SNPConfig.Firmware (an SNP OVMF build) is required"}}
	}
	if _, err := os.Stat(c.SNP.Firmware); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrFirmwareMissing, Cause: &MessageError{Msg: c.SNP.Firmware}}
	}
	return []string{"-bios", c.SNP.Firmware}, nil
}

// snpMachine is the q35 machine of an SNP guest: no SMM, guest memory from
// the shared memfd backend, confidential guest support from snp0.
const snpMachine = "q35,confidential-guest-support=snp0,memory-backend=ram1"

// snpObjectArgs returns the memory backend and sev-snp-guest objects.
func snpObjectArgs(c *Config, h SNPHost) []string {
	guest := fmt.Sprintf("sev-snp-guest,id=snp0,cbitpos=%d,reduced-phys-bits=%d,policy=%#x",
		h.CBitPos, h.ReducedPhysBits, c.SNP.Policy)
	if len(c.SNP.HostData) > 0 {
		guest += ",host-data=" + base64.StdEncoding.EncodeToString(c.SNP.HostData)
	}
	return []string{
		"-object", fmt.Sprintf("memory-backend-memfd,id=ram1,size=%dM,share=true", c.Memory),
		"-object", guest,
	}
}

// snpVirtioArgs turns on the platform IOMMU and drops the legacy interface
// on every virtio-pci device: an SNP guest's virtio buffers live in shared
// memory, which the device reaches only through the DMA API.
func snpVirtioArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 1; i < len(out); i++ {
		if out[i-1] != "-device" {
			continue
		}
		driver, _, _ := strings.Cut(out[i], ",")
		if isVirtioPCI(driver) {
			out[i] += ",iommu_platform=on,disable-legacy=on"
		}
	}
	return out
}

// snpHotplugArgs is snpVirtioArgs for a device_add request: a virtio-pci
// device added to a running SNP guest gets the same two options. It returns
// a copy when it changes args.
func snpHotplugArgs(args map[string]interface{}) map[string]interface{} {
	driver, _ := args["driver"].(string)
	if !isVirtioPCI(driver) {
		return args
	}
	out := maps.Clone(args)
	out["iommu_platform"] = true
	out["disable-legacy"] = "on"
	return out
}

// isVirtioPCI reports whether driver is a virtio device on the PCI bus.
func isVirtioPCI(driver string) bool {
	return strings.HasPrefix(driver, "virtio-") && strings.HasSuffix(driver, "-pci")
}
