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

//go:build !nbd

package installer

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// TestInstaller_NBDBootModel_RefusedWithoutTag holds an installer built
// without the nbd tag (#2608) to refusing a diskless-nbd node with
// ErrNBDNotBuilt, server or not, before the TPM or the disk is touched; every
// other boot model installs as before.
func TestInstaller_NBDBootModel_RefusedWithoutTag(t *testing.T) {
	for _, cmdline := range []string{
		"alpine_start=autoinstall platform_boot_model=diskless-nbd platform_nbd_server=192.0.2.1:10809",
		"alpine_start=autoinstall platform_boot_model=diskless-nbd",
	} {
		model, err := checkBootModel(cmdline)
		var installErr *InstallerError
		require.ErrorAs(t, err, &installErr, cmdline)
		assert.Equal(t, ErrorTypeBootModel, installErr.Type)
		assert.ErrorIs(t, err, disklessroot.ErrNBDNotBuilt, cmdline)
		assert.Empty(t, model)
	}

	model, err := checkBootModel("alpine_start=autoinstall platform_boot_model=diskless")
	require.NoError(t, err)
	assert.Equal(t, disklessroot.BootModel, model)

	r := newInstallRecorder(t, "console=ttyS0 alpine_start=autoinstall platform_boot_model=diskless-nbd platform_nbd_server=192.0.2.1:10809")
	r.disk.On("CreatePartitionTable", mock.Anything, mock.Anything).Return(errors.New("disk touched")).Maybe()
	err = r.installer.Install(context.Background())
	assert.ErrorIs(t, err, disklessroot.ErrNBDNotBuilt)
	assert.Empty(t, *r.modprobes, "the TPM was not cleared")
	r.disk.AssertNotCalled(t, "CreatePartitionTable", mock.Anything, mock.Anything)
	r.os.AssertNotCalled(t, "InstallBase", mock.Anything, mock.Anything)

	i := &installer{}
	assert.ErrorIs(t, i.enrollNBDIdentity(context.Background()), disklessroot.ErrNBDNotBuilt)
	assert.ErrorIs(t, i.useNBDTarget(), disklessroot.ErrNBDNotBuilt)
}
