package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// TestPXEDeviceStore_RestartOverSamePlatformDatastore: the daemon's PXE
// backend keeps its device records in the platform datastore (#2028), so a
// restart over the same datastore finds every device in its state, with its
// retry count and identity binding, and a completion report still applies.
func TestPXEDeviceStore_RestartOverSamePlatformDatastore(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	t.Cleanup(func() { _ = storage.Stop(context.Background()) })

	store := pxeDeviceStoreOver(storage, logger)
	require.NotNil(t, store, "a platform datastore must back the PXE device store")
	sm, err := pxe.NewStateManagerWithStore(store)
	require.NoError(t, err)

	mac, err := net.ParseMAC("02:00:00:00:20:28")
	require.NoError(t, err)
	require.NoError(t, sm.Register(&pxe.DeviceInfo{ID: "dev-1", MACAddress: mac, State: pxe.StateUnknown}))
	for _, st := range []pxe.ProvisioningState{pxe.StateDiscovered, pxe.StateBooting, pxe.StateInstalling, pxe.StateInstallComplete, pxe.StateEnrolling} {
		require.NoError(t, sm.Transition("dev-1", st, "step"))
	}
	require.NoError(t, sm.UpdateDevice("dev-1", func(d *pxe.DeviceInfo) error {
		d.CertificateSerial = "20:28"
		d.RetryCount = 1
		return nil
	}))

	// Restart: the daemon builds a new store over the same datastore.
	restarted, err := pxe.NewStateManagerWithStore(pxeDeviceStoreOver(storage, logger))
	require.NoError(t, err)
	got, err := restarted.Get("dev-1")
	require.NoError(t, err)
	assert.Equal(t, pxe.StateEnrolling, got.State)
	assert.Equal(t, 1, got.RetryCount)
	assert.Equal(t, "20:28", got.CertificateSerial)
	assert.Equal(t, mac.String(), got.MACAddress.String())
	require.NoError(t, restarted.Transition("dev-1", pxe.StateEnrolled, "completion report"))
}

// TestPXEDeviceStore_NoPlatformDatastore: with no quicbaas DAO factory the
// daemon has no datastore to persist to, and the PXE backend keeps its
// device records in memory (an untyped nil store, not a nil pointer).
func TestPXEDeviceStore_NoPlatformDatastore(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	assert.Nil(t, pxeDeviceStore(nil, logger))
	assert.Nil(t, pxeDeviceStore(&Config{}, logger))
	assert.Nil(t, pxeDeviceStoreOver(nil, logger))
}
