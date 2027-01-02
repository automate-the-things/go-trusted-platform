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
	"errors"
	"slices"

	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// ErrSNPGuestUnsupported is returned when an operation cannot be done on an
// AMD SEV-SNP guest: live or cold migration, snapshots, suspend and resume.
// The guest's memory is encrypted with a key only its secure processor
// holds, so the platform refuses these before any QMP command is sent.
var ErrSNPGuestUnsupported = errors.New("operation not supported for an SEV-SNP guest")

// SNPConfig asks for a VM to be launched as an AMD SEV-SNP guest. The
// firmware is the orchestrator's ovmfsnp. Untried on an SNP host: a
// launched SNP guest proves nothing until its report is appraised.
type SNPConfig struct {
	// Policy is the SNP guest policy. Bit 17 must be set and the debug
	// bit (19) clear; qemu.SNPDefaultPolicy is the usual value.
	Policy uint64 `json:"policy" yaml:"policy"`

	// HostData is optional data, exactly 32 bytes, the host places in the
	// guest's attestation report.
	HostData []byte `json:"host_data,omitempty" yaml:"host_data,omitempty"`
}

// clone returns a copy of s that shares no memory with it.
func (s *SNPConfig) clone() *SNPConfig {
	if s == nil {
		return nil
	}
	out := *s
	out.HostData = slices.Clone(s.HostData)
	return &out
}

// qemuSNP is the qemu block for s, booting firmware.
func (s *SNPConfig) qemuSNP(firmware string) *qemu.SNPConfig {
	if s == nil {
		return nil
	}
	return &qemu.SNPConfig{Policy: s.Policy, HostData: slices.Clone(s.HostData), Firmware: firmware}
}

// snpHostProbe returns the orchestrator's SNP host probe.
func (o *QEMUOrchestrator) snpHostProbe() func() (qemu.SNPHost, error) {
	if o.snpProbe != nil {
		return o.snpProbe
	}
	return qemu.ProbeSNPHost
}

// checkSNPSpec refuses an SNP spec the orchestrator cannot honour, before
// anything is provisioned: a non-x86_64 guest, KVM off, no ovmfsnp, a
// vTPM (the host swtpm is outside the guest's trust boundary), Secure
// Boot (it needs SMM), GPUs, or a debug or malformed policy. A host
// without SNP is refused with qemu.ErrSNPUnavailable as the cause.
func (o *QEMUOrchestrator) checkSNPSpec(spec VMSpec) error {
	if spec.SNP == nil {
		return nil
	}
	switch arch := o.config.Arch.OrDefault(); {
	case arch != qemu.ArchX86_64:
		return invalidVMSpec("an SEV-SNP guest is x86_64, and this orchestrator runs " + string(arch))
	case !o.config.EnableKVM:
		return invalidVMSpec("an SEV-SNP guest needs KVM, and enablekvm is off")
	case o.config.OVMFSNP == "":
		return invalidVMSpec("an SEV-SNP guest needs SNP firmware, and ovmfsnp is not configured")
	case !spec.DisableTPM:
		return invalidVMSpec("an SEV-SNP guest takes no host vTPM: set disable_tpm")
	case spec.SecureBoot:
		return invalidVMSpec("Secure Boot needs SMM, which an SEV-SNP guest does not have")
	case len(spec.GPUs) > 0:
		return invalidVMSpec("an SEV-SNP guest takes no GPUs")
	}
	if err := spec.SNP.qemuSNP(o.config.OVMFSNP).Validate(); err != nil {
		return &SentinelCauseError{Sentinel: ErrInvalidVMSpec, Cause: err}
	}
	if _, err := o.snpHostProbe()(); err != nil {
		return &SentinelCauseError{Sentinel: ErrInvalidVMSpec, Cause: err}
	}
	return nil
}

// refuseSNPReceive returns ErrSNPGuestUnsupported when an inbound migration
// carries an SNP guest. The receiver cannot take over its encrypted memory,
// and it never stands in for the guest with a plain one.
func refuseSNPReceive(spec MigrationSpec) error {
	if spec.Config == nil || spec.Config.SNP == nil {
		return nil
	}
	return &SentinelCauseError{Sentinel: ErrSNPGuestUnsupported, Cause: &MessageError{Msg: "cannot receive instance " + spec.VMName}}
}

// refuseSNPGuest returns ErrSNPGuestUnsupported when inst is an SNP guest.
func refuseSNPGuest(inst *qemuInstance, verb string) error {
	if inst == nil || inst.instance == nil || inst.instance.Config == nil || inst.instance.Config.SNP == nil {
		return nil
	}
	return &SentinelCauseError{Sentinel: ErrSNPGuestUnsupported, Cause: &MessageError{Msg: "cannot " + verb + " instance " + inst.instance.ID}}
}
