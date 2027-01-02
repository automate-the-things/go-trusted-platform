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

package tunnel

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// syncedUplinks returns uplinks with one tunnel whose set is whole. The caller
// runs in a synctest bubble.
func syncedUplinks(t *testing.T, owner *fakeRouteOwner) *UplinkManager {
	t.Helper()
	uplinks, _ := producedUplinks(t, owner)
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	require.NoError(t, uplinks.BindTunnel(t.Context(), "isp-a", "hq", "198.51.100.4", "203.0.113.9"))
	require.NoError(t, uplinks.EndOfSync(t.Context()))
	return uplinks
}

// nextCheck waits until the follower has compared the kernel once more.
func nextCheck(uplinks *UplinkManager) {
	time.Sleep(uplinks.producer.check + time.Millisecond)
	synctest.Wait()
}

// A route or a rule that something removes from the kernel is an error of the
// uplinks although the session of the route owner goes on, and the error ends
// when the kernel has the route again.
func TestUplink_LossInTheKernelIsReportedUntilItIsBack(t *testing.T) {
	tests := []struct {
		name         string
		remove, back func(*fakeRouteOwner)
		want         string
	}{
		{
			"IPv4 default route",
			func(f *fakeRouteOwner) { delete(f.kernelRoutes, routeKey(attRoutes()[0])) },
			func(f *fakeRouteOwner) { f.kernelRoutes[routeKey(attRoutes()[0])] = attRoutes()[0] },
			"0.0.0.0/0",
		},
		{
			"IPv6 default route",
			func(f *fakeRouteOwner) { delete(f.kernelRoutes, routeKey(attRoutes()[1])) },
			func(f *fakeRouteOwner) { f.kernelRoutes[routeKey(attRoutes()[1])] = attRoutes()[1] },
			"::/0",
		},
		{
			"another gateway",
			func(f *fakeRouteOwner) {
				other := attRoutes()[0]
				other.NextHops = []rib.NextHop{{Gateway: attRules()[0].Src.Addr(), Interface: "eth6"}}
				f.kernelRoutes[routeKey(other)] = other
			},
			func(f *fakeRouteOwner) { f.kernelRoutes[routeKey(attRoutes()[0])] = attRoutes()[0] },
			"0.0.0.0/0",
		},
		{
			"source rule",
			func(f *fakeRouteOwner) { delete(f.kernelRules, attRules()[0]) },
			func(f *fakeRouteOwner) { f.kernelRules[attRules()[0]] = struct{}{} },
			"rule of priority 1000 from 198.51.100.4/32",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				owner := newFakeRouteOwner()
				uplinks := syncedUplinks(t, owner)
				nextCheck(uplinks)
				require.NoError(t, uplinks.RoutesErr())

				owner.set(func() { owner.readOnly = true; tt.remove(owner) })
				for range 3 {
					nextCheck(uplinks)
					require.ErrorContains(t, uplinks.RoutesErr(), tt.want)
				}
				owner.set(func() { tt.back(owner) })
				nextCheck(uplinks)
				require.NoError(t, uplinks.RoutesErr())
			})
		})
	}
}

// What the kernel lost is written again without a new session of the owner.
func TestUplink_LossInTheKernelIsRepaired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := newFakeRouteOwner()
		uplinks := syncedUplinks(t, owner)
		owner.set(func() { clear(owner.kernelRoutes); clear(owner.kernelRules) })
		nextCheck(uplinks)
		require.NoError(t, uplinks.RoutesErr())
		routes, rules := owner.kernelState()
		assert.Equal(t, attRoutes(), routes)
		assert.Equal(t, append([]rib.Rule{bindingRule()}, attRules()...), rules)
	})
}

// A kernel that is whole gets no call, and one that cannot be read changes
// neither the state nor the routes. The reader is closed with the uplinks.
func TestUplink_ComparisonLeavesAWholeKernelAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := newFakeRouteOwner()
		uplinks := syncedUplinks(t, owner)
		_, _, before := owner.state()
		nextCheck(uplinks)
		owner.set(func() { owner.readErr = errors.New("dump interrupted") })
		nextCheck(uplinks)
		require.NoError(t, uplinks.RoutesErr())
		_, _, after := owner.state()
		assert.Equal(t, before, after)

		require.Equal(t, 1, owner.readers)
		require.NoError(t, uplinks.Close(t.Context()))
		assert.Zero(t, owner.readers)
	})
}
