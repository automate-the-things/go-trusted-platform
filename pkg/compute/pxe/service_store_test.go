package pxe

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newStoreBackedService builds and initializes a PXE service whose device
// records live in store, as the daemon backend does at start.
func newStoreBackedService(t *testing.T, store DeviceStore) Service {
	t.Helper()
	svc := NewService(
		WithDeviceStore(store),
		WithIPXEServer(&ipxe.Server{}),
		WithVLANIntegration(NewNoopVLANIntegration(testNetPlan)),
	)
	require.NoError(t, svc.Initialize(context.Background(), createTestConfig()))
	return svc
}

// TestService_RestartOverSameDeviceStore restarts the PXE service over the
// same device store: every device comes back in its state, still bound to
// its identity, and a completion report for a device registered before the
// restart succeeds.
func TestService_RestartOverSameDeviceStore(t *testing.T) {
	ctx := context.Background()
	store := newJSONDeviceStore()

	svc := newStoreBackedService(t, store)

	installing, err := svc.RegisterDevice(ctx, "02:00:00:00:01:0a", "port-a")
	require.NoError(t, err)
	for _, st := range []ProvisioningState{StateBooting, StateInstalling} {
		require.NoError(t, svc.UpdateDeviceState(ctx, installing.ID, st, "step"))
	}

	enrolled, err := svc.RegisterDevice(ctx, "02:00:00:00:01:0b", "port-b")
	require.NoError(t, err)
	for _, st := range []ProvisioningState{StateBooting, StateInstalling, StateInstallComplete, StateEnrolling, StateEnrolled} {
		require.NoError(t, moveTo(ctx, svc, enrolled.ID, st, "step"))
	}

	quarantined, err := svc.RegisterDevice(ctx, "02:00:00:00:01:0c", "port-c")
	require.NoError(t, err)
	require.NoError(t, svc.QuarantineDevice(ctx, quarantined.ID, "attestation failed"))

	before, err := svc.ListDevices(ctx, nil)
	require.NoError(t, err)
	require.Len(t, before, 3)

	// Restart: a fresh service over the same store.
	restarted := newStoreBackedService(t, store)

	for _, want := range before {
		got, err := restarted.GetDevice(ctx, want.ID)
		require.NoError(t, err, "device %s after restart", want.ID)
		assert.Equal(t, want.State, got.State, "state of %s", want.ID)
		assert.Equal(t, want.PortID, got.PortID)
		assert.Equal(t, want.RetryCount, got.RetryCount)
		assert.Equal(t, want.CertificateSerial, got.CertificateSerial)
		events, err := restarted.GetEvents(ctx, want.ID)
		require.NoError(t, err)
		assert.Len(t, events, len(want.Events), "events of %s", want.ID)
	}
	got, err := restarted.GetDevice(ctx, enrolled.ID)
	require.NoError(t, err)
	assert.Equal(t, "serial-123", got.CertificateSerial, "identity binding survives the restart")

	// The completion report for the device registered before the restart.
	require.NoError(t, restarted.UpdateDeviceState(ctx, installing.ID, StateInstallComplete, "install complete"))
	// Retry has its target.
	require.NoError(t, restarted.RetryDevice(ctx, quarantined.ID))

	// The writes after the restart are persisted too.
	third := newStoreBackedService(t, store)
	got, err = third.GetDevice(ctx, installing.ID)
	require.NoError(t, err)
	assert.Equal(t, StateInstallComplete, got.State)
}

type loadFailingStore struct{ *jsonDeviceStore }

func (loadFailingStore) LoadDevices() ([]*DeviceInfo, error) {
	return nil, errors.New("datastore unavailable")
}

// TestService_DeviceStoreLoadFailureRefusesInitialize: a backend whose
// device records cannot be read must not start empty.
func TestService_DeviceStoreLoadFailureRefusesInitialize(t *testing.T) {
	svc := NewService(
		WithDeviceStore(loadFailingStore{newJSONDeviceStore()}),
		WithIPXEServer(&ipxe.Server{}),
		WithVLANIntegration(NewNoopVLANIntegration(testNetPlan)),
	)
	err := svc.Initialize(context.Background(), createTestConfig())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "datastore unavailable")
	assert.False(t, svc.IsRunning())
	_, err = svc.ListDevices(context.Background(), nil)
	assert.Error(t, err, "the service stays uninitialized")
}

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
	mem := NewStateManager()
	svc, err := NewServiceWithStore(context.Background(), newMemDeviceKV(), WithStateManager(mem))
	require.NoError(t, err)
	impl, ok := svc.(*service)
	require.True(t, ok)
	assert.NotSame(t, mem, impl.stateManager)
	assert.NotNil(t, impl.stateManager.kv)
}
