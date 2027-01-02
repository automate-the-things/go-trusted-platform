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

package dhcp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ownerTestLease(last byte) *Lease {
	now := time.Now()
	return &Lease{
		IP:        netip.AddrFrom4([4]byte{192, 0, 2, last}),
		MAC:       net.HardwareAddr{2, 0, 0, 0, 0, last},
		State:     LeaseStateActive,
		LeasedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	}
}

// runningServer returns a server in the state Start leaves it in, with one
// plugin per named interface. Port 67 cannot be bound in a unit test.
func runningServer(t *testing.T, interfaces []string, opts ...CoreDHCPServerOption) *CoreDHCPServer {
	t.Helper()
	opts = append(opts, WithCoreDHCPLogger(testLogger()))
	srv, err := NewCoreDHCPServer(testServerConfig(), newMockAllocator(), opts...)
	require.NoError(t, err)
	for _, name := range interfaces {
		plugin, err := NewIPAMPlugin(srv.allocator, "test-pool", srv.config.Interfaces[0].Options,
			WithLogger(srv.logger), WithLeaseStore(srv.leases))
		require.NoError(t, err)
		srv.plugins[name] = plugin
	}
	srv.running.Store(true)
	return srv
}

func TestCoreDHCPServer_StopKeepsLeaseStore(t *testing.T) {
	store := NewLeaseStore()
	require.NoError(t, store.Add(ownerTestLease(1)))
	srv := runningServer(t, []string{"eth0", "eth1"}, WithCoreDHCPLeaseStore(store))

	require.NoError(t, srv.Stop(context.Background()))

	assert.Equal(t, 1, store.Count(), "the store belongs to the one who made it")
	assert.NoError(t, store.Add(ownerTestLease(2)))
	assert.NoError(t, store.Close(), "the owner's close is the first one")
}

func TestCoreDHCPServer_StopClosesItsOwnLeaseStore(t *testing.T) {
	// With no interface there is no plugin that could close the store.
	for _, interfaces := range [][]string{nil, {"eth0", "eth1"}} {
		srv := runningServer(t, interfaces)
		store := srv.leases
		require.NoError(t, store.Add(ownerTestLease(1)))

		require.NoError(t, srv.Stop(context.Background()))

		assert.Zero(t, store.Count())
		assert.ErrorIs(t, store.Close(), ErrPluginClosed, "Stop closed the store")
	}
}

func TestIPAMPlugin_CloseKeepsASharedLeaseStore(t *testing.T) {
	srv := runningServer(t, []string{"eth0", "eth1"})
	require.NoError(t, srv.leases.Add(ownerTestLease(1)))

	require.NoError(t, srv.plugins["eth0"].Close())
	assert.ErrorIs(t, srv.plugins["eth0"].Close(), ErrPluginClosed)

	assert.Equal(t, 1, srv.leases.Count())
	assert.NoError(t, srv.leases.Add(ownerTestLease(2)), "the other interface still hands out leases")
}

func TestIPAMPlugin_CloseClosesItsOwnLeaseStore(t *testing.T) {
	// No store, and nil for a store, both leave the plugin to make its own.
	for _, opts := range [][]IPAMPluginOption{nil, {WithLeaseStore(nil)}} {
		plugin, err := NewIPAMPlugin(newMockAllocator(), "test-pool", testServerConfig().Interfaces[0].Options, opts...)
		require.NoError(t, err)
		require.NotNil(t, plugin.leaseStore)

		require.NoError(t, plugin.Close())
		assert.ErrorIs(t, plugin.leaseStore.Close(), ErrPluginClosed)
	}
}

// A start that fails at an interface leaves nothing open, and a later start
// has a store to write to again.
func TestCoreDHCPServer_StartOpensItsOwnLeaseStoreAgain(t *testing.T) {
	srv := runningServer(t, []string{"eth0"})
	require.NoError(t, srv.leases.Add(ownerTestLease(9)))
	require.NoError(t, srv.Stop(context.Background()))

	srv.config.Interfaces[0].Name = "no-such-if0"
	require.Error(t, srv.Start(context.Background()))
	assert.ErrorIs(t, srv.leases.Close(), ErrPluginClosed, "the failed start closed the store")

	srv.config.Interfaces = nil
	require.NoError(t, srv.Start(context.Background()))
	assert.Zero(t, srv.leases.Count(), "the leases of the run before are gone")
	assert.NoError(t, srv.leases.Add(ownerTestLease(1)))
	require.NoError(t, srv.Stop(context.Background()))
}
