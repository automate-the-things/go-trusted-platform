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

//go:build nbd

package installer

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// TestCheckBootModel_InstallableNBD is TestCheckBootModel_Installable's
// diskless-nbd case: only a binary built with the nbd tag installs one.
func TestCheckBootModel_InstallableNBD(t *testing.T) {
	model, err := checkBootModel("alpine_start=autoinstall platform_boot_model=diskless-nbd platform_nbd_server=192.0.2.1:10809")
	require.NoError(t, err)
	assert.Equal(t, disklessroot.BootModelNBD, model)
}
