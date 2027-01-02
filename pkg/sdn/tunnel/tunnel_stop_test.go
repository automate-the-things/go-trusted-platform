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
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stopBudget is the one deadline of the stops below. It is shorter than the
// time a single call waits for the route owner.
const stopBudget = routeOwnerPatience / 2

// pinnedTunnels are tunnels pinned to attUplink. The last one is protected by
// ESP.
func pinnedTunnels() []TunnelConfig {
	protected := ipsecConfig()
	protected.Local, protected.Uplink = "198.51.100.4", "isp-a"
	return []TunnelConfig{
		{Name: "gre1", Type: TunnelTypeGRE, Local: "198.51.100.4", Remote: "203.0.113.1", TunnelIP: "192.0.2.1/30", Uplink: "isp-a"},
		{Name: "gre2", Type: TunnelTypeGRE, Local: "198.51.100.4", Remote: "203.0.113.2", TunnelIP: "192.0.2.5/30", Uplink: "isp-a"},
		{Name: "gre3", Type: TunnelTypeGRE, Local: "198.51.100.4", Remote: "203.0.113.3", TunnelIP: "192.0.2.9/30", Uplink: "isp-a"},
		protected,
	}
}

// A stop while the route owner is away ends at its deadline, whatever the
// number of tunnels and whether or not a resend waits for the owner. The
// interfaces and the XFRM state are gone then, every tunnel reports its pin,
// and a second stop withdraws what is left.
func TestManager_StopWithoutARouteOwnerKeepsItsDeadline(t *testing.T) {
	for name, resending := range map[string]bool{"the owner is away": false, "a resend waits for the owner": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				owner := newFakeRouteOwner()
				mock := uplinkMock()
				producer := newRouteProducer(testLogger(), owner)
				producer.openKernel = owner.openKernel
				uplinks := newUplinkManager(testLogger(), mock, producer)
				manager := newManagerWithOps(testLogger(), mock, WithUplinks(uplinks), WithKeyProvider(keysFor(ipsecConfig())))
				require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
				tunnels := pinnedTunnels()
				for _, config := range tunnels {
					require.NoError(t, manager.EnsureTunnel(t.Context(), config))
				}
				require.NoError(t, uplinks.EndOfSync(t.Context()))
				require.NotEmpty(t, mock.xfrmStates)

				if resending {
					owner.set(func() { owner.fail["Register"] = ErrRouteOwnerUnavailable })
					owner.comeBack()
					synctest.Wait()
				} else {
					owner.goAway()
				}
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), stopBudget)
				defer cancel()
				for _, config := range tunnels {
					err := manager.RemoveTunnel(ctx, config.Name)
					require.ErrorIs(t, err, ErrRouteOwnerUnavailable)
					require.ErrorContains(t, err, config.Name)
				}
				closed := manager.Close(ctx)
				require.ErrorIs(t, uplinks.Close(ctx), ErrRouteOwnerUnavailable)
				assert.LessOrEqual(t, time.Since(start), stopBudget)

				for _, config := range tunnels {
					require.ErrorContains(t, closed, config.Name)
					assert.NotContains(t, mock.links, config.Name)
				}
				assert.Empty(t, mock.xfrmStates)
				assert.Empty(t, mock.xfrmPolicies)
				_, rules, _ := owner.state()
				assert.Len(t, rules, len(attRules())+len(tunnels), "the pins are still there")

				owner.set(func() { delete(owner.fail, "Register") })
				owner.comeBack()
				require.NoError(t, manager.Close(t.Context()))
				require.NoError(t, uplinks.Close(t.Context()))
				routes, rules, _ := owner.state()
				assert.Empty(t, routes)
				assert.Empty(t, rules)
			})
		})
	}
}

// A tunnel whose removal did not finish is built again by the next ensure,
// with its pin.
func TestManager_EnsureAfterAnUnfinishedRemovalRebuildsTheTunnel(t *testing.T) {
	owner := newFakeRouteOwner()
	uplinks, mock := producedUplinks(t, owner)
	manager := newManagerWithOps(testLogger(), mock, WithUplinks(uplinks))
	require.NoError(t, uplinks.EnsureUplink(t.Context(), attUplink()))
	config := pinnedTunnels()[0]
	require.NoError(t, manager.EnsureTunnel(t.Context(), config))

	owner.goAway()
	require.ErrorIs(t, manager.RemoveTunnel(t.Context(), config.Name), ErrRouteOwnerUnavailable)
	require.NotContains(t, mock.links, config.Name)
	owner.comeBack()
	require.NoError(t, manager.EnsureTunnel(t.Context(), config))
	assert.Contains(t, mock.links, config.Name)
	_, rules, _ := owner.state()
	assert.Len(t, rules, len(attRules())+1)
}
