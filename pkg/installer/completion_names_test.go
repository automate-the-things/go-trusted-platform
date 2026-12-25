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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The end of an install must act on the device-mapper names the disk setup
// created, not on the default names.

func TestFlushMappedRoot_UsesTheConfiguredMapping(t *testing.T) {
	inst := newReleaseInstaller(InstallTargetDisk, "imageroot")
	var ran []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	}

	info := &DiskInfo{MappedDevice: "/dev/mapper/imageroot"}
	require.NoError(t, inst.flushMappedRoot(context.Background(), info, run))
	assert.Equal(t, []string{"blockdev --flushbufs /dev/mapper/imageroot"}, ran)

	ran = nil
	require.NoError(t, inst.flushMappedRoot(context.Background(), &DiskInfo{}, run))
	assert.Empty(t, ran, "an install without encryption has no mapping to flush")
}

func TestDeactivateInstalledLVM_UsesTheConfiguredVolume(t *testing.T) {
	rec := &releaseRecorder{}
	inst := newReleaseInstaller(InstallTargetDisk, "")
	info := &DiskInfo{
		LVMVolumeGroup:   "sysvg",
		LVMLogicalVolume: "system",
		LVMDevice:        "/dev/mapper/sysvg-system",
	}

	inst.deactivateInstalledLVM(context.Background(), info, rec.ops())

	assert.Equal(t, []string{"removeDM sysvg-system", "mappingExists sysvg-system"}, rec.calls)
}
