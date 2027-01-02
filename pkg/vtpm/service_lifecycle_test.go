package vtpm

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
	"github.com/stretchr/testify/require"
)

func TestCoverage964_ServiceStop(t *testing.T) {
	ctx := tenantCtx()
	service, _ := newServiceWithInstance(t, "bundle-964")

	_, err := service.Stop(ctx, "bundle-964")

	var stopFailed ErrVTPMStopFailed
	require.True(t, errors.As(err, &stopFailed), "got %v", err)
	require.Equal(t, "bundle-964", stopFailed.BundleID)
	require.ErrorIs(t, err, swtpm.ErrNotRunning)

	writeBundleManifest(t, service.config, "stopped-964")
	_, err = service.Stop(ctx, "stopped-964")
	var notRunning ErrVTPMNotRunning
	require.True(t, errors.As(err, &notRunning), "got %v", err)
}

func TestCoverage964_ServiceClose(t *testing.T) {
	service, _ := newServiceWithInstance(t, "bundle-964")

	err := service.Close()

	require.ErrorIs(t, err, swtpm.ErrNotRunning)
	require.Empty(t, service.instances, "Close must drop every instance")
}

func TestCoverage964_ServiceStartErrors(t *testing.T) {
	// An empty PATH makes the swtpm binary lookup fail the same way on
	// every host, without starting any process.
	t.Setenv("PATH", t.TempDir())
	ctx := tenantCtx()
	cfg := createTestConfig(t)
	service, err := NewService(cfg, logging.DefaultLogger(), nil)
	require.NoError(t, err)
	writeBundleManifest(t, cfg, "start-964")

	_, err = service.Start(ctx, "start-964")
	var startErr ErrVTPMStartFailed
	require.ErrorAs(t, err, &startErr)
	require.Equal(t, "start-964", startErr.BundleID)
	require.ErrorIs(t, err, swtpm.ErrSWTPMNotInstalled)
	require.False(t, service.IsRunning("start-964"))

	_, err = service.Start(ctx, "absent-964")
	require.ErrorAs(t, err, &ErrBundleNotFound{})

	service.mu.Lock()
	service.instances["start-964"] = &runningInstance{swtpm: &swtpm.SWTPM{}}
	service.mu.Unlock()
	_, err = service.Start(ctx, "start-964")
	require.Equal(t, ErrVTPMAlreadyRunning{BundleID: "start-964"}, err)
}

func TestCoverage964_DeleteRunningBundle(t *testing.T) {
	service, _ := newServiceWithInstance(t, "del-964")
	writeBundleManifest(t, service.config, "del-964")

	require.NoError(t, service.DeleteBundle(tenantCtx(), "del-964"))

	require.False(t, service.IsRunning("del-964"))
	require.NoDirExists(t, service.config.BundlePath("del-964"))
}
