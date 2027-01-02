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
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// The tests of this file check which orchestrator configurations are refused.

// TestOrchestratorConfig_Validate_PortAuth tests validation with port auth enabled
func TestOrchestratorConfig_Validate_PortAuth(t *testing.T) {
	tests := []struct {
		name    string
		config  *OrchestratorConfig
		wantErr bool
	}{
		{
			name: "PortAuthEnabled without PolicyEngine",
			config: &OrchestratorConfig{
				Type:            ComputeTypeVM,
				WorkDir:         "/tmp/test",
				DefaultMemory:   4096,
				DefaultCPUs:     2,
				DefaultDiskSize: "10G",
				MaxInstances:    10,
				Arch:            qemu.ArchX86_64,
				QEMUBinary:      "qemu-system-x86_64",
				OVMFCode:        "/path/to/ovmf",
				OVMFVars:        "/path/to/vars",
				PortAuthEnabled: true,
				PolicyEngine:    nil,
			},
			wantErr: true,
		},
		{
			name: "PortAuthEnabled with PolicyEngine",
			config: &OrchestratorConfig{
				Type:            ComputeTypeVM,
				WorkDir:         "/tmp/test",
				DefaultMemory:   4096,
				DefaultCPUs:     2,
				DefaultDiskSize: "10G",
				MaxInstances:    10,
				Arch:            qemu.ArchX86_64,
				QEMUBinary:      "qemu-system-x86_64",
				OVMFCode:        "/path/to/ovmf",
				OVMFVars:        "/path/to/vars",
				PortAuthEnabled: true,
				PolicyEngine:    newMockPolicyEngine(),
			},
			wantErr: false,
		},
		{
			name: "PortAuthDisabled without PolicyEngine is OK",
			config: &OrchestratorConfig{
				Type:            ComputeTypeVM,
				WorkDir:         "/tmp/test",
				DefaultMemory:   4096,
				DefaultCPUs:     2,
				DefaultDiskSize: "10G",
				MaxInstances:    10,
				Arch:            qemu.ArchX86_64,
				QEMUBinary:      "qemu-system-x86_64",
				OVMFCode:        "/path/to/ovmf",
				OVMFVars:        "/path/to/vars",
				PortAuthEnabled: false,
				PolicyEngine:    nil,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("OrchestratorConfig.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestOrchestratorConfig_Validate_Comprehensive tests comprehensive validation
func TestOrchestratorConfig_Validate_Comprehensive(t *testing.T) {
	tests := []struct {
		name    string
		config  *OrchestratorConfig
		wantErr bool
	}{
		{
			name: "Negative memory",
			config: &OrchestratorConfig{
				Type:            ComputeTypeVM,
				WorkDir:         "/tmp/test",
				DefaultMemory:   -1,
				DefaultCPUs:     2,
				DefaultDiskSize: "10G",
				MaxInstances:    10,
				Arch:            qemu.ArchX86_64,
				QEMUBinary:      "qemu-system-x86_64",
				OVMFCode:        "/path/to/ovmf",
				OVMFVars:        "/path/to/vars",
			},
			wantErr: true,
		},
		{
			name: "Negative CPUs",
			config: &OrchestratorConfig{
				Type:            ComputeTypeVM,
				WorkDir:         "/tmp/test",
				DefaultMemory:   4096,
				DefaultCPUs:     -1,
				DefaultDiskSize: "10G",
				MaxInstances:    10,
				Arch:            qemu.ArchX86_64,
				QEMUBinary:      "qemu-system-x86_64",
				OVMFCode:        "/path/to/ovmf",
				OVMFVars:        "/path/to/vars",
			},
			wantErr: true,
		},
		{
			name: "Negative max instances",
			config: &OrchestratorConfig{
				Type:            ComputeTypeVM,
				WorkDir:         "/tmp/test",
				DefaultMemory:   4096,
				DefaultCPUs:     2,
				DefaultDiskSize: "10G",
				MaxInstances:    -1,
				Arch:            qemu.ArchX86_64,
				QEMUBinary:      "qemu-system-x86_64",
				OVMFCode:        "/path/to/ovmf",
				OVMFVars:        "/path/to/vars",
			},
			wantErr: true,
		},
		{
			name: "Container type does not require QEMU paths",
			config: &OrchestratorConfig{
				Type:            ComputeTypeContainer,
				WorkDir:         "/tmp/test",
				DefaultMemory:   4096,
				DefaultCPUs:     2,
				DefaultDiskSize: "10G",
				MaxInstances:    10,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("OrchestratorConfig.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
