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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// A failure in the middle of setupDisk leaves the mappings and mounts made so
// far on the build host. setupDisk must name them, so that the release of a
// failed image build closes them, and leaves the host's own /mnt alone.
func TestSetupDisk_AFailureIsReleased(t *testing.T) {
	const lv = "/dev/mapper/vg0-root"
	unmounts := []string{
		"unmount /mnt/dev:detach",
		"unmount /mnt/sys:detach",
		"unmount /mnt/proc:detach",
		"unmount /mnt/boot/efi:regular",
		"unmount /mnt:regular",
	}
	closeLV := []string{"removeDM vg0-root", "mappingExists vg0-root"}
	closeLUKS := []string{"lockLUKS cryptroot"}

	tests := []struct {
		failAt string
		want   [][]string
	}{
		{failAt: "pv", want: [][]string{closeLUKS}},
		{failAt: "vg", want: [][]string{closeLUKS}},
		{failAt: "lv", want: [][]string{closeLUKS}},
		{failAt: "format", want: [][]string{closeLV, closeLUKS}},
		{failAt: "mount root", want: [][]string{closeLV, closeLUKS}},
		{failAt: "efi node", want: [][]string{unmounts, closeLV, closeLUKS}},
		{failAt: "mount efi", want: [][]string{unmounts, closeLV, closeLUKS}},
	}

	for _, tt := range tests {
		t.Run(tt.failAt, func(t *testing.T) {
			answer := func(step string) error {
				if step == tt.failAt {
					return assert.AnError
				}
				return nil
			}
			disk := new(MockDiskManager)
			disk.On("CreatePartitionTable", mock.Anything, mock.Anything).Return(nil)
			disk.On("CreateEFIPartition", mock.Anything, mock.Anything).Return(nil)
			disk.On("CreateRootPartition", mock.Anything).Return(nil)
			disk.On("SetupLUKS", mock.Anything, mock.Anything, mock.Anything).Return("/dev/mapper/cryptroot", nil)
			disk.On("CreateLVMPhysicalVolume", mock.Anything, mock.Anything).Return(answer("pv"))
			disk.On("CreateLVMVolumeGroup", mock.Anything, mock.Anything, mock.Anything).Return(answer("vg"))
			disk.On("CreateLVMLogicalVolume", mock.Anything, "vg0", "root", mock.Anything).Return(lv, answer("lv"))
			disk.On("FormatFilesystem", mock.Anything, lv, mock.Anything, mock.Anything).Return(answer("format"))
			disk.On("Mount", mock.Anything, lv, "/mnt", mock.Anything, mock.Anything).Return(answer("mount root"))
			disk.On("EnsureDeviceNode", mock.Anything, mock.Anything, mock.AnythingOfType("time.Duration")).Return(answer("efi node"))
			disk.On("Mount", mock.Anything, mock.Anything, "/mnt/boot/efi", mock.Anything, mock.Anything).Return(answer("mount efi"))

			config := createTestConfig()
			config.Target = InstallTargetImage
			rec := &releaseRecorder{}
			inst := &installer{
				config:      config,
				logger:      logging.DefaultLogger(),
				diskManager: disk,
				release:     rec.ops(),
			}

			info, err := inst.setupDisk(context.Background())
			require.ErrorIs(t, err, assert.AnError)
			require.True(t, inst.afterFailedInstall(info, err), "the open mappings were not released")

			var want []string
			for _, calls := range tt.want {
				want = append(want, calls...)
			}
			assert.Equal(t, want, rec.calls)
		})
	}
}

func TestInstaller_SetupDisk_UnsupportedFilesystem(t *testing.T) {
	mockDisk := new(MockDiskManager)
	ctx := context.Background()

	config := &Config{
		Disk: &DiskConfig{
			Device:         "/dev/sda",
			PartitionTable: PartitionTableGPT,
			RootFilesystem: "btrfs", // unsupported
		},
		OS: &OSConfig{OS: OSAlpine},
	}

	mockDisk.On("CreatePartitionTable", ctx, PartitionTableGPT).Return(nil)
	mockDisk.On("CreateEFIPartition", ctx, 0).Return(nil)
	mockDisk.On("CreateRootPartition", ctx).Return(nil)

	inst := &installer{
		config:      config,
		logger:      createTestLogger(),
		diskManager: mockDisk,
	}

	_, err := inst.setupDisk(ctx)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported filesystem type")
}
