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

package initrd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestInstallUnreadableRootPartition runs Install over a root partition whose
// LUKS status cannot be read. PATH holds only stub partitioning tools, so no
// real disk tool can run, and mkfs.ext4 is absent.
func TestInstallUnreadableRootPartition(t *testing.T) {
	bin := t.TempDir()
	for _, tool := range []string{"wipefs", "parted", "partprobe", "mkfs.fat"} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 0\n"), 0o700))
	}
	t.Setenv("PATH", bin)

	p, luksMock := cov964aPlatform(t, &cov964aTPM{}, nil)
	disk := p.Config.RootDevice
	content := []byte("existing data")
	for _, partition := range []string{disk + "1", disk + "2"} {
		require.NoError(t, os.WriteFile(partition, content, 0o600))
	}
	readErr := &cov964aError{op: "read header"}
	luksMock.On("IsLUKS", mock.Anything, disk+"2").Return(false, readErr)
	luksMock.On("Format", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	err := cov964aManager(p).Install(context.Background(), []byte("install-password"))

	cov964aWantErr(t, err, "failed to check LUKS status", readErr)
	luksMock.AssertCalled(t, "IsLUKS", mock.Anything, disk+"2")
	luksMock.AssertNotCalled(t, "Format", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	require.Equal(t, disk, p.Config.RootDevice, "RootDevice was not restored")
	got, err := os.ReadFile(disk + "2")
	require.NoError(t, err)
	require.Equal(t, content, got)
}
