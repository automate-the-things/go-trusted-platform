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

package pxe

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newStoreBackedTestService builds a service on kv through
// NewServiceWithStore and marks it initialized with the no-op VLAN
// integration, as initializeTestService does for the in-memory one.
func newStoreBackedTestService(t *testing.T, kv DeviceKV) Service {
	t.Helper()
	svc, err := NewServiceWithStore(context.Background(), kv, WithLogger(logging.DefaultLogger()))
	require.NoError(t, err)
	impl, ok := svc.(*service)
	require.True(t, ok)
	impl.vlanManager = NewNoopVLANIntegration(testNetPlan)
	impl.config = createTestConfig()
	impl.initialized.Store(true)
	return svc
}

// TestNewServiceWithStore_DevicesSurviveRestart registers and quarantines a
// device through the service, rebuilds the service on the same store (a
// simulated restart) and finds the device by ID and MAC in the same state.
func TestNewServiceWithStore_DevicesSurviveRestart(t *testing.T) {
	ctx := context.Background()
	kv := newMemDeviceKV()

	svc := newStoreBackedTestService(t, kv)
	dev, err := svc.RegisterDevice(ctx, "00:11:22:33:44:a1", "port-a1")
	require.NoError(t, err)
	require.NoError(t, svc.QuarantineDevice(ctx, dev.ID, "bad attestation"))

	restarted := newStoreBackedTestService(t, kv)
	got, err := restarted.GetDevice(ctx, dev.ID)
	require.NoError(t, err)
	assert.Equal(t, StateQuarantined, got.State)
	assert.Equal(t, "port-a1", got.PortID)

	byMAC, err := restarted.GetDeviceByMAC(ctx, "00:11:22:33:44:a1")
	require.NoError(t, err)
	assert.Equal(t, dev.ID, byMAC.ID)

	_, err = restarted.RegisterDevice(ctx, "00:11:22:33:44:a1", "port-a2")
	assert.Error(t, err, "a restarted service must refuse a MAC the store already holds")
}

// TestNewServiceWithStore_NilKV refuses a nil store.
func TestNewServiceWithStore_NilKV(t *testing.T) {
	_, err := NewServiceWithStore(context.Background(), nil)
	assert.Error(t, err)
}

// TestNewServiceWithStore_StoreWinsOverStateManagerOption keeps the durable
// manager when a caller also passes WithStateManager.
func TestNewServiceWithStore_StoreWinsOverStateManagerOption(t *testing.T) {
	mem := NewMemoryStateManager()
	svc, err := NewServiceWithStore(context.Background(), newMemDeviceKV(), WithStateManager(mem))
	require.NoError(t, err)
	impl, ok := svc.(*service)
	require.True(t, ok)
	assert.NotSame(t, mem, impl.stateManager)
	assert.NotNil(t, impl.stateManager.store)
}
