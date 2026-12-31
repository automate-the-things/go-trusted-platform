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

package installer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestInstaller_InstallOS_Success(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "root123").Return(nil)
	mockOS.On("InstallPackages", ctx, "/mnt").Return(nil)
	mockOS.On("ExecutePostInstall", ctx, "/mnt").Return(nil)

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{
		Device:        "/dev/sda",
		EFIPartition:  "/dev/sda1",
		RootPartition: "/dev/sda2",
	}

	err := inst.installOS(ctx, diskInfo)
	assert.NoError(t, err)
	mockOS.AssertExpectations(t)
}

func TestInstaller_InstallOS_BaseInstallFails(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()

	mockOS.On("InstallBase", ctx, "/mnt").Return(errors.New("download failed"))

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to install base system")
}

func TestInstaller_InstallOS_ConfigureSystemFails(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).
		Return(errors.New("config error"))

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to configure system")
}

func TestInstaller_InstallOS_KernelInstallFails(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(errors.New("kernel not found"))

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to install kernel")
}

func TestInstaller_InstallOS_SetRootPasswordFails(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "root123").Return(errors.New("chpasswd failed"))

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to set root password")
}

func TestInstaller_InstallOS_NoRootPassword(t *testing.T) {
	// When config.OS.RootPassword is empty the installer falls back to the
	// default "password" credential rather than skipping SetRootPassword.
	// This guarantees every install yields a working root login even when
	// the device template forgets to set one. See pkg/installer/installer.go
	// installOS() rootPassword default.
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()
	config.OS.RootPassword = "" // triggers the "password" default

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "password").Return(nil)
	mockOS.On("InstallPackages", ctx, "/mnt").Return(nil)
	mockOS.On("ExecutePostInstall", ctx, "/mnt").Return(nil)

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	assert.NoError(t, err)
	mockOS.AssertCalled(t, "SetRootPassword", ctx, "/mnt", "password")
}

func TestInstaller_InstallOS_PackageInstallFails_NoFatalError(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "root123").Return(nil)
	mockOS.On("InstallPackages", ctx, "/mnt").Return(errors.New("package not found"))
	mockOS.On("ExecutePostInstall", ctx, "/mnt").Return(nil)

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	// Package install failure is NOT fatal
	assert.NoError(t, err)
}

// TestInstaller_InstallOS_PostInstallFatal verifies that post-install script
// failures abort the install. Per pkg/installer/installer.go installOS(),
// post-install scripts configure SSH/operator access and a silent failure
// would leave the operator with an unreachable OS — the installer fails
// loudly instead. Scripts that genuinely want to tolerate non-critical
// errors must trap and exit 0 themselves.
func TestInstaller_InstallOS_PostInstallFatal(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "root123").Return(nil)
	mockOS.On("InstallPackages", ctx, "/mnt").Return(nil)
	mockOS.On("ExecutePostInstall", ctx, "/mnt").Return(errors.New("script error"))

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "post-install scripts failed")
	assert.Contains(t, err.Error(), "script error")
}

func TestInstaller_InstallOS_WithNetwork(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()
	config.Network = &NetworkConfig{
		DNS: &DNSConfig{
			Nameservers: []string{"8.8.8.8"},
		},
	}

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "root123").Return(nil)
	mockOS.On("InstallPackages", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureNetwork", ctx, "/mnt", config.Network, config.Plan).Return(nil)
	mockOS.On("ExecutePostInstall", ctx, "/mnt").Return(nil)

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	assert.NoError(t, err)
	mockOS.AssertCalled(t, "ConfigureNetwork", ctx, "/mnt", config.Network, config.Plan)
}

func TestInstaller_InstallOS_NetworkConfigFails_NoFatalError(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()
	config.Network = &NetworkConfig{
		Interfaces: []InterfaceConfig{
			{Name: "eth0", Type: InterfaceTypeDHCP},
		},
	}

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "root123").Return(nil)
	mockOS.On("InstallPackages", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureNetwork", ctx, "/mnt", config.Network, config.Plan).Return(errors.New("network error"))
	mockOS.On("ExecutePostInstall", ctx, "/mnt").Return(nil)

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	diskInfo := &DiskInfo{Device: "/dev/sda"}
	err := inst.installOS(ctx, diskInfo)
	// Network config failure is NOT fatal
	assert.NoError(t, err)
}

// TestInstaller_InstallOS_PlatformNetworkFails_Fatal verifies a host on a
// platform network (network.role set) fails the install when its network
// cannot be configured: it must not boot with forwarding or its host
// firewall in an unknown state.
func TestInstaller_InstallOS_PlatformNetworkFails_Fatal(t *testing.T) {
	mockOS := new(MockOSInstaller)
	ctx := context.Background()
	config := createTestConfig()
	config.Network = &NetworkConfig{Role: HostRoleCompute}

	mockOS.On("InstallBase", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureSystem", ctx, "/mnt", mock.AnythingOfType("*installer.DiskInfo")).Return(nil)
	mockOS.On("InstallKernel", ctx, "/mnt").Return(nil)
	mockOS.On("SetRootPassword", ctx, "/mnt", "root123").Return(nil)
	mockOS.On("InstallPackages", ctx, "/mnt").Return(nil)
	mockOS.On("ConfigureNetwork", ctx, "/mnt", config.Network, config.Plan).Return(errors.New("sysctl write failed"))

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		osInstaller: mockOS,
	}

	err := inst.installOS(ctx, &DiskInfo{Device: "/dev/sda"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "platform host network")
	mockOS.AssertNotCalled(t, "ExecutePostInstall", ctx, "/mnt")
}

func TestGenerateOSRelease_AllTypes(t *testing.T) {
	tests := []struct {
		name     string
		osType   OperatingSystem
		version  string
		contains []string
	}{
		{
			name:    "alpine",
			osType:  OSAlpine,
			version: "3.22",
			contains: []string{
				`NAME="alpine"`,
				`VERSION="3.22"`,
				`ID=alpine`,
				`VERSION_ID="3.22"`,
				"PRETTY_NAME",
			},
		},
		{
			name:    "debian",
			osType:  OSDebian,
			version: "bookworm",
			contains: []string{
				`NAME="debian"`,
				`VERSION="bookworm"`,
			},
		},
		{
			name:    "fedora",
			osType:  OSFedora,
			version: "40",
			contains: []string{
				`NAME="fedora"`,
				`VERSION="40"`,
			},
		},
		{
			name:    "ubuntu",
			osType:  OSUbuntu,
			version: "24.04",
			contains: []string{
				`NAME="ubuntu"`,
				`VERSION="24.04"`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &OSConfig{
				OS:      tt.osType,
				Version: tt.version,
			}
			result := generateOSRelease(config)
			for _, expected := range tt.contains {
				assert.Contains(t, result, expected)
			}
			// Should end with newline
			assert.True(t, strings.HasSuffix(result, "\n"))
		})
	}
}

func TestNewInstaller_MissingOSConfig(t *testing.T) {
	logger := createTestLogger()
	config := &Config{
		Disk: &DiskConfig{
			Device:         "/dev/sda",
			PartitionTable: PartitionTableGPT,
		},
	}

	_, err := NewInstaller(logger, config)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "OS configuration is required")
}
