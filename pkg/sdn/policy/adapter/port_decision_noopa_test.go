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

//go:build !opa

package adapter

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// TestOnDeviceEnrolled_NoOPABuild_FailsClosed: a build without the opa tag has
// no engine to admit a device onto the zone of its profile, so the enrollment
// is refused and the port is unchanged.
func TestOnDeviceEnrolled_NoOPABuild_FailsClosed(t *testing.T) {
	deps := newTestDeps()
	a := newAdapter(t, deps)

	event := createValidEvent()
	event.Profile.Zone = string(zone.ZoneStorage)
	require.ErrorIs(t, a.OnDeviceEnrolled(context.Background(), event), opa.ErrOPANotBuilt{})
	assert.Empty(t, deps.ovsCtrl.setVLANCalls, "a refused enrollment leaves the port unchanged")
	assert.Empty(t, deps.ovsCtrl.setTrunkCalls)
}
