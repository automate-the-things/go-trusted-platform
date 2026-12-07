package pxe

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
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
