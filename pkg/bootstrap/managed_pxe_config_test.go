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

package bootstrap

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// TestManagedPXEProvision_StagesPerMACConfig: a BMC-managed node booted
// over PXE must find its per-MAC hostname, installer.yaml and trust
// material on the config server exactly as an unmanaged node does — the
// autoinstall reads them before falling back to the ISO-baked defaults,
// so without them the node installs as nobody in particular. Both paths
// are run for otherwise identical workers and must publish the same keys.
func TestManagedPXEProvision_StagesPerMACConfig(t *testing.T) {
	cfg := minimalConfig()
	managed := NodeConfig{Hostname: "w-managed", Role: RoleWorker, MACs: []string{"aa:bb:cc:dd:ee:21"}, BMCAddress: "192.0.2.21", BootMethod: BootMethodPXE}
	unmanaged := NodeConfig{Hostname: "w-unmanaged", Role: RoleWorker, MACs: []string{"aa:bb:cc:dd:ee:22"}}
	cfg.Nodes = append(cfg.Nodes, managed, unmanaged)
	o, rec := newRecordingRunOrchestrator(t, OrchestratorParams{
		Config:        cfg,
		BMCFactory:    &mockBMCFactory{client: bmc.NewMockClient()},
		Logger:        orchTestLogger(),
		HealthChecker: &mockHealthChecker{},
	})

	// Drive the post-install power and health polls instead of waiting
	// for their real intervals.
	o.pollTicker = newFakeHealthTicker(16).New

	require.NoError(t, o.provisionUnmanaged(t.Context(), &DiscoveredNode{NodeConfig: unmanaged, DiscoveredMACs: unmanaged.MACs}))
	require.NoError(t, o.managedPXEProvision(t.Context(), &DiscoveredNode{NodeConfig: managed, DiscoveredMACs: managed.MACs, BMCManaged: true}))

	want := rec.keys(sanitizeMACForPath(unmanaged.MACs[0]))
	require.Contains(t, want, "hostname", "the unmanaged path is the reference and stages at least the hostname")
	assert.Equal(t, want, rec.keys(sanitizeMACForPath(managed.MACs[0])), "the managed PXE node gets the same per-MAC config")
}

// bootDeviceCall is one SetBootDevice call a BMC received.
type bootDeviceCall struct {
	device     bmc.BootDevice
	persistent bool
}

// bootDeviceRecorder is a mock BMC that keeps every SetBootDevice call.
type bootDeviceRecorder struct {
	*bmc.MockClient
	calls []bootDeviceCall
}

func (r *bootDeviceRecorder) SetBootDevice(ctx context.Context, device bmc.BootDevice, persistent bool) error {
	r.calls = append(r.calls, bootDeviceCall{device, persistent})
	return r.MockClient.SetBootDevice(ctx, device, persistent)
}

// TestManagedPXEProvision_LastingBootDevice: every node is installed by one
// network boot. A node with a disk then keeps the disk as its boot device; a
// node without one keeps the network, whatever power state the install left.
func TestManagedPXEProvision_LastingBootDevice(t *testing.T) {
	for model, lasting := range map[string]bmc.BootDevice{
		"":                   bmc.BootDeviceDisk,
		BootModelDiskless:    bmc.BootDevicePXE,
		BootModelDisklessNBD: bmc.BootDevicePXE,
	} {
		for _, power := range []bmc.PowerState{bmc.PowerStateOff, bmc.PowerStateOn} {
			t.Run("boot model "+model+" power "+string(power), func(t *testing.T) {
				cfg := minimalConfig()
				node := NodeConfig{Hostname: "w-managed", Role: RoleWorker, MACs: []string{"aa:bb:cc:dd:ee:21"}, BMCAddress: "192.0.2.21", BootModel: model}
				cfg.Nodes = append(cfg.Nodes, node)
				client := &bootDeviceRecorder{MockClient: bmc.NewMockClient()}
				client.Power = power
				o, _ := newRecordingRunOrchestrator(t, OrchestratorParams{
					Config:        cfg,
					BMCFactory:    &mockBMCFactory{client: client},
					Logger:        orchTestLogger(),
					HealthChecker: &mockHealthChecker{},
				})
				o.pollTicker = newFakeHealthTicker(16).New

				require.NoError(t, o.managedPXEProvision(t.Context(), &DiscoveredNode{NodeConfig: node, DiscoveredMACs: node.MACs, BMCManaged: true}))
				assert.Equal(t, []bootDeviceCall{{bmc.BootDevicePXE, false}, {lasting, true}}, client.calls)
			})
		}
	}
}
