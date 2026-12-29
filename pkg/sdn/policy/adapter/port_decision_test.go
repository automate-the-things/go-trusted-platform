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

//go:build opa

package adapter

// The tests of this file need an answer from the sdn_port policy, so they build
// with the opa tag. port_decision_noopa_test.go holds the build without it.

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// TestOnDeviceEnrolled_ExplicitZone admits a device whose profile names a
// zone to that zone as an access port.
func TestOnDeviceEnrolled_ExplicitZone(t *testing.T) {
	deps := newTestDeps()
	a := newAdapter(t, deps)

	event := createValidEvent()
	event.Profile.Zone = string(zone.ZoneStorage)
	require.NoError(t, a.OnDeviceEnrolled(context.Background(), event))
	assert.Empty(t, deps.ovsCtrl.setTrunkCalls)
	assert.Contains(t, deps.ovsCtrl.setVLANCalls, int64(407))
}

// TestOnDeviceEnrolled_UnknownProfileZone refuses a zone the zone set does
// not declare, before any port change.
func TestOnDeviceEnrolled_UnknownProfileZone(t *testing.T) {
	deps := newTestDeps()
	a := newAdapter(t, deps)

	event := createValidEvent()
	event.Profile.Zone = "nowhere"
	var target policy.ErrAdmissionZone
	require.ErrorAs(t, a.OnDeviceEnrolled(context.Background(), event), &target)
	assert.Equal(t, zone.Zone("nowhere"), target.Zone)
	assert.Empty(t, deps.ovsCtrl.setVLANCalls, "a refused zone leaves the port unchanged")
}

// TestOnDeviceEnrolled_RefusedAdmissionZones refuses every zone a device
// may not be admitted onto, and admits onto storage.
func TestOnDeviceEnrolled_RefusedAdmissionZones(t *testing.T) {
	for _, z := range []zone.Zone{zone.ZoneManagement, zone.ZoneTransit, zone.ZoneFabric,
		zone.ZoneProvisioning, zone.ZoneQuarantine, zone.ZoneControlPlane} {
		t.Run(string(z), func(t *testing.T) {
			deps := newTestDeps()
			a := newAdapter(t, deps)
			event := createValidEvent()
			event.Profile.Zone = string(z)
			var target policy.ErrAdmissionZone
			require.ErrorAs(t, a.OnDeviceEnrolled(context.Background(), event), &target)
			assert.Empty(t, deps.ovsCtrl.setVLANCalls)
		})
	}

	deps := newTestDeps()
	a := newAdapter(t, deps)
	event := createValidEvent()
	event.Profile.Zone = string(zone.ZoneStorage)
	require.NoError(t, a.OnDeviceEnrolled(context.Background(), event))
	assert.NotEmpty(t, deps.ovsCtrl.setVLANCalls, "storage is an admission zone")
}

// TestOnDeviceEnrolled_AllowedZoneFlowFailure surfaces a flow install
// failure on an admission zone that passed the admission rule.
func TestOnDeviceEnrolled_AllowedZoneFlowFailure(t *testing.T) {
	deps := newTestDeps()
	deps.ovsCtrl.installErr = errors.New("OVS unreachable")
	a := newAdapter(t, deps)

	event := createValidEvent()
	event.Profile.Zone = string(zone.ZoneStorage)
	assert.ErrorIs(t, a.OnDeviceEnrolled(context.Background(), event), ErrFlowInstallFailed)
}
