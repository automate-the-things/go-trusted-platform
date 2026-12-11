package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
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

// TestPXEWebhook_CompletesAfterRestartOverPlatformDatastore: a machine that
// enrolled and was installing when the daemon restarted is still bound to
// its IDevID after the restart. Its signed install-complete report,
// authenticated with that IDevID, succeeds; one with another certificate is
// refused (#2028).
func TestPXEWebhook_CompletesAfterRestartOverPlatformDatastore(t *testing.T) {
	ctx := context.Background()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	t.Cleanup(func() { _ = storage.Stop(ctx) })
	backendOver := func() pxe.Service {
		store := pxeDeviceStoreOver(storage, logger)
		require.NotNil(t, store)
		return newWebhookIdentityService(t, pxe.WithDeviceStore(store))
	}
	cert := webhookIdentityCert(t)

	before := backendOver()
	device, err := before.RegisterDevice(ctx, webhookIdentityMAC, "port-1")
	require.NoError(t, err)
	require.NoError(t, before.UpdateDeviceState(ctx, device.ID, pxe.StateBooting, "booting"))
	require.NoError(t, before.UpdateDeviceState(ctx, device.ID, pxe.StateInstalling, "installing"))
	require.NoError(t, before.RecordIDevIDFingerprint(ctx, device.ID, webhookIdentityFingerprint(cert)))
	require.NoError(t, before.Close())

	// Restart: a new backend over the same platform datastore.
	f := webhookIdentityFixtureFor(backendOver(), device.ID)
	got, err := f.svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, pxe.StateInstalling, got.State)
	assert.Equal(t, webhookIdentityFingerprint(cert), got.IDevIDFingerprint, "the IDevID binding survives the restart")

	rec := f.report(webhookIdentityCert(t))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, pxe.StateInstalling, f.state(t))

	rec = f.report(cert)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, pxe.StateInstallComplete, f.state(t))

	// The completion is persisted too.
	after, err := backendOver().GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, pxe.StateInstallComplete, after.State)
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

// TestDaemonPXEBackendOverPlatformDatastore: with a platform datastore the
// daemon's PXE backend keeps its device records there, and a device that was installing before a restart
// still has its completion report accepted after it (#2028).
func TestDaemonPXEBackendOverPlatformDatastore(t *testing.T) {
	ctx := operatorContext()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	t.Cleanup(func() { _ = storage.Stop(context.Background()) })
	section := pxeEnabledSection(t)

	svc, err := pxeGRPCServiceFromConfigWithStore(ctx, logger, pxeSectionApp(), section,
		pxeTestFlowManager(t, &pxeRecordingPort{}), pxeDeviceStoreOver(storage, logger))
	require.NoError(t, err)
	reg, err := svc.RegisterDevice(ctx, &platformv1.RegisterPXEDeviceRequest{MacAddress: "02:00:00:00:20:28", PortId: "port-1"})
	require.NoError(t, err)
	id := reg.GetDevice().GetId()
	for _, st := range []platformv1.ProvisioningState{
		platformv1.ProvisioningState_PROVISIONING_STATE_BOOTING,
		platformv1.ProvisioningState_PROVISIONING_STATE_INSTALLING,
	} {
		_, err = svc.UpdateState(ctx, &platformv1.UpdatePXEStateRequest{DeviceId: id, State: st, Reason: "step"})
		require.NoError(t, err)
	}
	require.NoError(t, svc.Close())

	again, err := pxeGRPCServiceFromConfigWithStore(ctx, logger, pxeSectionApp(), section,
		pxeTestFlowManager(t, &pxeRecordingPort{}), pxeDeviceStoreOver(storage, logger))
	require.NoError(t, err)
	t.Cleanup(func() { _ = again.Close() })
	got, err := again.GetDevice(ctx, &platformv1.GetPXEDeviceRequest{DeviceId: id})
	require.NoError(t, err)
	assert.Equal(t, platformv1.ProvisioningState_PROVISIONING_STATE_INSTALLING, got.GetDevice().GetState())
	done, err := again.UpdateState(ctx, &platformv1.UpdatePXEStateRequest{
		DeviceId: id, State: platformv1.ProvisioningState_PROVISIONING_STATE_INSTALL_COMPLETE, Reason: "completion report",
	})
	require.NoError(t, err)
	assert.Equal(t, platformv1.ProvisioningState_PROVISIONING_STATE_INSTALL_COMPLETE, done.GetDevice().GetState())
}

// TestPXEBackend_RefusesWithoutADatastore pins the owner's change request
// on #2927: device state persists only in the platform datastore, so an
// enabled pxe: section on a daemon without one refuses to start.
func TestPXEBackend_RefusesWithoutADatastore(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc, err := pxeGRPCServiceFromConfigWithStore(operatorContext(), logger, pxeSectionApp(), pxeEnabledSection(t),
		pxeTestFlowManager(t, &pxeRecordingPort{}), nil)
	require.Error(t, err)
	assert.Nil(t, svc)
	assert.ErrorIs(t, err, ErrPXENoDatastore{})
}
