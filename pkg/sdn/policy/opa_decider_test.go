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

package policy

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newEmbeddedDecider(t *testing.T) *OPAPortDecider {
	t.Helper()
	d, err := NewEmbeddedPortDecider(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestOPAPortDecider_DeclaredZoneAllowed(t *testing.T) {
	d := newEmbeddedDecider(t)
	dec, err := d.DecidePort(context.Background(), PortEvidence{
		Tenant: "tenant-a",
		Zone:   zone.ZoneQuarantine,
		Zones:  zone.Defaults(),
	})
	require.NoError(t, err)
	assert.True(t, dec.Allowed)
	assert.Equal(t, zone.ZoneQuarantine, dec.Zone)
	assert.Empty(t, dec.Violations)
}

func TestOPAPortDecider_UndeclaredZoneQuarantined(t *testing.T) {
	d := newEmbeddedDecider(t)
	dec, err := d.DecidePort(context.Background(), PortEvidence{
		Tenant: "tenant-a",
		Zone:   "no-such-zone",
		Zones:  zone.Defaults(),
	})
	require.NoError(t, err)
	assert.False(t, dec.Allowed)
	want, err := zone.ZoneForRole(zone.Defaults(), zone.LifecycleRoleQuarantine)
	require.NoError(t, err)
	assert.Equal(t, want, dec.Zone)
	v, ok := dec.Violation(PortRuleZoneNotDeclared)
	require.True(t, ok)
	assert.Equal(t, want, v.Zone)
}

func TestOPAPortDecider_NoZoneSetTakesZone(t *testing.T) {
	d := newEmbeddedDecider(t)
	dec, err := d.DecidePort(context.Background(), PortEvidence{Tenant: "tenant-a", Zone: "anything"})
	require.NoError(t, err)
	assert.True(t, dec.Allowed)
	assert.Equal(t, zone.Zone("anything"), dec.Zone)
}

func TestOPAPortDecider_NoTenantDenied(t *testing.T) {
	d := newEmbeddedDecider(t)
	dec, err := d.DecidePort(context.Background(), PortEvidence{})
	require.NoError(t, err)
	assert.False(t, dec.Allowed)
	_, ok := dec.Violation(PortRuleTenantMissing)
	assert.True(t, ok)
}

func TestOPAPortDecider_AdmissionZoneReason(t *testing.T) {
	d := newEmbeddedDecider(t)
	cases := []struct {
		zone   zone.Zone
		reason string
	}{
		{"no-such-zone", admissionUndeclared},
		{zone.ZoneTransit, admissionTransit},
		{zone.ZoneFabric, admissionFabric},
		{zone.ZoneQuarantine, admissionLifecycle},
	}
	for _, tc := range cases {
		t.Run(string(tc.zone), func(t *testing.T) {
			dec, err := d.DecidePort(context.Background(), PortEvidence{
				Tenant:        "tenant-a",
				Zones:         zone.Defaults(),
				AdmissionZone: tc.zone,
			})
			require.NoError(t, err)
			v, ok := dec.Violation(PortRuleAdmissionZone)
			require.True(t, ok)
			assert.Equal(t, tc.reason, v.Message)
			assert.Equal(t, tc.zone, v.Zone)
		})
	}
}

func TestOPAPortDecider_NilEngineRefused(t *testing.T) {
	_, err := NewOPAPortDecider(nil)
	assert.ErrorIs(t, err, ErrPortDeciderRequired)
}

func TestOPAPortDecider_EngineErrorIsAnError(t *testing.T) {
	// An engine that was never initialized cannot evaluate: no decision.
	d, err := NewOPAPortDecider(opa.NewOPAEngine())
	require.NoError(t, err)
	_, err = d.DecidePort(context.Background(), PortEvidence{Tenant: "tenant-a"})
	assert.Error(t, err)
}
