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

package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

// TestApp_ProvisioningRequireEK reads the admin setting of #2608 from the
// platform config: `provisioning.require-ek: false` relaxes EK matching, and
// a config without the section leaves it unset (enforced).
func TestApp_ProvisioningRequireEK(t *testing.T) {
	var a App
	require.NoError(t, yaml.Unmarshal([]byte("provisioning:\n  require-ek: false\n"), &a))
	require.NotNil(t, a.Provisioning)
	require.NotNil(t, a.Provisioning.RequireEK)
	assert.False(t, *a.Provisioning.RequireEK)

	var unset App
	require.NoError(t, yaml.Unmarshal([]byte("hardware-model: Raspberry Pi 4 Model B\n"), &unset))
	assert.Nil(t, unset.Provisioning)
}
