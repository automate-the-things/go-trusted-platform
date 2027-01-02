package app

import (
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform"
)

// restoreXKMSService leaves the process-wide XKMS service initialized with
// memory storage, the state the stores harness starts the QuicBaaS KMS on.
func restoreXKMSService(t *testing.T) {
	t.Helper()
	xkmssdk.ServiceReset()
	_, err := (&App{Logger: logging.DefaultLogger(), Environment: EnvTest}).initXKMSService("", nil, nil)
	require.NoError(t, err)
}

func TestCoverage964b_InitXKMSService(t *testing.T) {
	t.Cleanup(func() { restoreXKMSService(t) })

	t.Run("file storage under a regular file", func(t *testing.T) {
		xkmssdk.ServiceReset()
		t.Cleanup(func() { restoreXKMSService(t) })
		blocker := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(blocker, nil, 0o600))
		a := &App{Logger: logging.DefaultLogger(), Environment: EnvDev}
		_, err := a.initXKMSService(filepath.Join(blocker, "ca"), nil, nil)
		require.ErrorAs(t, err, new(*WrappedError))
		require.False(t, xkmssdk.ServiceIsInitialized())
	})
	t.Run("TPM backend is registered", func(t *testing.T) {
		a := newCAHarness(t)
		xkmssdk.ServiceReset()
		ks, err := a.initXKMSService(t.TempDir(), nil, nil)
		require.NoError(t, err)
		require.NotNil(t, ks)
		_, err = xkmssdk.ServiceGetBackend("tpm2")
		require.NoError(t, err)
		again, err := a.initXKMSService(t.TempDir(), nil, nil)
		require.NoError(t, err)
		require.Same(t, ks, again, "an initialized service is reused")
	})
}

func TestCoverage964b_XKMSFromConfig(t *testing.T) {
	a := newCAHarness(t)
	so, user, err := a.ParsePINs([]byte(harnessSOPIN), []byte("123456"))
	require.NoError(t, err)
	cfg := &platform.XKMSConfig{CN: "coverage", DefaultBackend: "software", SoftwareConfig: &xkmssdk.SoftwareBackendConfig{}}

	kc, err := a.XKMSFromConfig(cfg, t.TempDir(), so, user, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, kc.Close()) })
	require.Equal(t, "coverage", kc.Config().CN)

	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	_, err = a.XKMSFromConfig(cfg, filepath.Join(blocker, "keys"), so, user, nil)
	require.Error(t, err)
}

func TestCoverage964c_InitXKMSServiceWithoutSoftwareBackend(t *testing.T) {
	t.Cleanup(func() { restoreXKMSService(t) })
	xkmssdk.ServiceReset()
	backend, err := xkmssdk.NewSoftwareBackend(&xkmssdk.SoftwareBackendConfig{KeyStorage: xkmssdk.NewStorageMemory()})
	require.NoError(t, err)
	other, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{Backend: backend, CertStorage: xkmssdk.NewStorageMemory()})
	require.NoError(t, err)
	require.NoError(t, xkmssdk.ServiceInitialize(&xkmssdk.ServiceConfig{
		Backends:       map[string]xkmssdk.ServiceBackend{"other": other},
		DefaultBackend: "other",
	}))

	a := &App{Logger: logging.DefaultLogger(), Environment: EnvTest}
	ks, err := a.initXKMSService("", nil, nil)
	require.NoError(t, err)
	software, err := xkmssdk.ServiceGetBackend("software")
	require.NoError(t, err)
	assert.Same(t, ks, software, "the service was re-initialized with a software backend")
	_, err = xkmssdk.ServiceGetBackend("other")
	assert.Error(t, err, "the foreign backend did not survive the re-initialization")
}
