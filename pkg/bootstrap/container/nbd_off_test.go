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

package container

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

const disklessNBDManifest = `nodes:
  - mac: "aa:bb:cc:dd:ee:01"
    role: "control-plane"
    hostname: "cp-01"
  - mac: "dc:a6:32:01:36:c2"
    role: "worker"
    hostname: "nbd-01"
    boot_model: "diskless-nbd"
`

// TestServer_DisklessNBDManifest_RefusedWithoutTag holds a boot server built
// without the nbd tag (#2608) to refusing, at start-up, a manifest that names
// a diskless-nbd node, rather than booting it with no export server; a
// manifest without one starts as before.
func TestServer_DisklessNBDManifest_RefusedWithoutTag(t *testing.T) {
	_, err := newTestContainer(t, disklessNBDManifest)
	var startFailed ErrServerStartFailed
	require.ErrorAs(t, err, &startFailed)
	assert.ErrorIs(t, err, disklessroot.ErrNBDNotBuilt)

	server, err := newNBDServer(&ServerConfig{}, &Manifest{Nodes: []ManifestEntry{{MAC: "aa:bb:cc:dd:ee:01", Hostname: "cp-01"}}}, testLogger())
	require.NoError(t, err, "a manifest with no diskless-nbd node needs no export server")
	assert.Nil(t, server)

	// The twins the request paths reach refuse too.
	_, _, err = openExportFile(&ServerConfig{}, "nbd-01", "EFI/BOOT/BOOTX64.EFI")
	assert.ErrorIs(t, err, disklessroot.ErrNBDNotBuilt)
	_, err = nbdServerArg(&ServerConfig{})
	assert.ErrorIs(t, err, disklessroot.ErrNBDNotBuilt)
	assert.False(t, isNotInstalled(disklessroot.ErrNBDNotBuilt))
	_, err = nodeBootArgs(&ManifestEntry{MAC: "dc:a6:32:01:36:c2", Hostname: "nbd-01", BootModel: disklessroot.BootModelNBD}, piSet(), &ServerConfig{})
	assert.ErrorIs(t, err, disklessroot.ErrNBDNotBuilt)
}
