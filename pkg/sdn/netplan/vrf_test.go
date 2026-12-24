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

package netplan_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// vrfPlan builds the default plan of environment e.
func vrfPlan(t *testing.T, e uint16) *netplan.Plan {
	t.Helper()
	p, err := netplan.New(netplan.Environment{ID: e}, zone.Defaults())
	require.NoError(t, err)
	return p
}

// requireVRFNumberErr asserts err is an ErrVRFNumber.
func requireVRFNumberErr(t *testing.T, err error) netplan.ErrVRFNumber {
	t.Helper()
	var target netplan.ErrVRFNumber
	require.True(t, errors.As(err, &target), "want ErrVRFNumber, got %v", err)
	return target
}

func TestPlan_TenantL3VNI_RoundTrip(t *testing.T) {
	for e := netplan.MinEnvironment; e <= netplan.MaxEnvironment; e++ {
		p := vrfPlan(t, e)
		for _, n := range []uint32{1, 2, netplan.MaxTenantVRF} {
			l3vni, err := p.TenantL3VNI(n)
			require.NoError(t, err)
			assert.Equal(t, 10_000_000+uint32(e)*100_000+n, l3vni, "env %d tenant %d", e, n)
			assert.Less(t, l3vni, uint32(1<<24-1), "env %d tenant %d", e, n)
			got, err := p.TenantVRFNumber(l3vni)
			require.NoError(t, err)
			assert.Equal(t, n, got, "env %d tenant %d", e, n)
		}
	}
	last, err := vrfPlan(t, netplan.MaxEnvironment).TenantL3VNI(netplan.MaxTenantVRF)
	require.NoError(t, err)
	assert.Equal(t, uint32(14_099_999), last)
}

func TestPlan_TenantL3VNI_OutOfRange(t *testing.T) {
	p := vrfPlan(t, 4)
	for _, n := range []uint32{0, netplan.MaxTenantVRF + 1, 1 << 31} {
		_, err := p.TenantL3VNI(n)
		got := requireVRFNumberErr(t, err)
		assert.Equal(t, n, got.Number)
		assert.Contains(t, err.Error(), "outside 1-99999")
	}

	other, err := vrfPlan(t, 5).TenantL3VNI(1)
	require.NoError(t, err)
	below, err := vrfPlan(t, 3).TenantL3VNI(netplan.MaxTenantVRF)
	require.NoError(t, err)
	overlay, err := p.VNI(1)
	require.NoError(t, err)
	for _, l3vni := range []uint32{0, other, below, overlay, p.PlatformL3VNI() + netplan.MaxTenantVRF + 1} {
		_, err := p.TenantVRFNumber(l3vni)
		got := requireVRFNumberErr(t, err)
		assert.Equal(t, l3vni, got.L3VNI)
		assert.Equal(t, uint16(4), got.Environment)
		assert.Contains(t, err.Error(), "environment 4")
	}
}

func TestPlan_L3VNIs_DisjointFromOverlayVNIs(t *testing.T) {
	for e := netplan.MinEnvironment; e <= netplan.MaxEnvironment; e++ {
		p := vrfPlan(t, e)
		for _, n := range []uint32{1, netplan.MaxTenantVRF} {
			l3vni, err := p.TenantL3VNI(n)
			require.NoError(t, err)
			_, _, isOverlay := netplan.SplitVNI(l3vni)
			assert.False(t, isOverlay, "L3VNI %d is an overlay VNI", l3vni)
		}
		_, _, isOverlay := netplan.SplitVNI(p.PlatformL3VNI())
		assert.False(t, isOverlay, "platform L3VNI %d is an overlay VNI", p.PlatformL3VNI())
	}
	highest, err := netplan.VNI(netplan.MaxEnvironment, netplan.MaxNetworksPerEnvironment)
	require.NoError(t, err)
	lowest := vrfPlan(t, netplan.MinEnvironment).PlatformL3VNI()
	assert.Less(t, highest, lowest, "every overlay VNI is below every L3VNI")
}

func TestPlan_PlatformL3VNI_NotATenantNumber(t *testing.T) {
	for e := netplan.MinEnvironment; e <= netplan.MaxEnvironment; e++ {
		p := vrfPlan(t, e)
		assert.Equal(t, 10_000_000+uint32(e)*100_000, p.PlatformL3VNI())
		_, err := p.TenantVRFNumber(p.PlatformL3VNI())
		requireVRFNumberErr(t, err)
		first, err := p.TenantL3VNI(1)
		require.NoError(t, err)
		assert.Equal(t, p.PlatformL3VNI()+1, first)
	}
}
