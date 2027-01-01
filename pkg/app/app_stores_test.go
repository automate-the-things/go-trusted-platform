package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// newTemplateApp is the integration template with in-memory QuicBaaS and no
// stores started yet.
func newTemplateApp(t *testing.T, env Environment) *App {
	t.Helper()
	a := loadTemplate(t, integrationConfig)
	a.Logger = logging.DefaultLogger()
	a.PlatformDir = t.TempDir()
	a.Environment = env
	a.WebServiceKeyAttributes = map[string]*xkmssdk.KeyAttributes{}
	a.QuicBaaSConfig = quicbaas.MemoryTestConfig(t)
	return a
}

// TestCoverage964b_InitStoresFileBackedXKMS runs initStores outside the test
// environment, where the XKMS service is pre-initialized on file storage
// under the issuing CA's directory before QuicBaaS starts.
func TestCoverage964b_InitStoresFileBackedXKMS(t *testing.T) {
	t.Run("file storage in the CA directory", func(t *testing.T) {
		a := newTemplateApp(t, EnvDev)
		xkmssdk.ServiceReset()
		t.Cleanup(func() { restoreXKMSService(t) })
		require.NoError(t, a.initStores())
		t.Cleanup(func() { require.NoError(t, a.Close(context.Background())) })

		_, err := xkmssdk.ServiceGetBackend("software")
		require.NoError(t, err)
		issuer := a.CAConfig.Identity[1].Subject.CommonName
		require.DirExists(t, filepath.Join(a.PlatformDir, "ca", issuer))
	})
	t.Run("platform directory under a regular file", func(t *testing.T) {
		a := newTemplateApp(t, EnvDev)
		blocker := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(blocker, nil, 0o600))
		a.PlatformDir = blocker
		require.ErrorAs(t, a.initStores(), new(*WrappedError))
	})
}

// TestCoverage964b_ServiceRegistryStartsFactory builds the registry on an app
// with no DAO factory: the registry starts QuicBaaS itself and adopts the
// operating tenant.
func TestCoverage964b_ServiceRegistryStartsFactory(t *testing.T) {
	a := newTemplateApp(t, EnvTest)
	reg, err := a.ServiceRegistry()
	t.Cleanup(func() { require.NoError(t, a.Close(context.Background())) })
	require.NoError(t, err)
	require.NotNil(t, reg)
	require.NotNil(t, a.QuicBaaSSDKClient(), "the registry started the QuicBaaS factory")
	require.NotNil(t, a.KMS())
}

func TestCoverage964c_InitStores(t *testing.T) {
	t.Run("an unknown QuicBaaS transport is refused", func(t *testing.T) {
		a := newTemplateApp(t, EnvTest)
		a.QuicBaaSConfig.TransportStr = "carrier-pigeon"

		err := a.initStores()
		require.ErrorAs(t, err, new(*WrappedError))
		var invalid quicbaas.ErrInvalidTransport
		require.ErrorAs(t, err, &invalid)
		assert.Equal(t, "carrier-pigeon", invalid.Value)
		assert.Nil(t, a.ObjectStore, "no store is built without a factory")
	})
}

// foreignFactory is a datastore factory that is not the QuicBaaS one.
type foreignFactory struct{ datastore.Factory }

// TestPlatformStorage checks that an app without a QuicBaaS client gives an
// untyped nil, which a caller can compare with nil.
func TestPlatformStorage(t *testing.T) {
	var none *quicbaas.Factory
	for name, factory := range map[string]datastore.Factory{
		"no factory":           nil,
		"a foreign factory":    foreignFactory{},
		"a nil factory":        none,
		"a factory not opened": &quicbaas.Factory{},
	} {
		a := &App{Logger: logging.DefaultLogger(), daoFactory: factory}
		assert.True(t, a.PlatformStorage() == nil, name)
	}

	factory, err := quicbaas.NewFactory(quicbaas.TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	a := &App{Logger: logging.DefaultLogger(), daoFactory: factory}
	assert.Same(t, factory.Client(), a.PlatformStorage())
}

func TestCoverage964d_FactoryAccessors(t *testing.T) {
	t.Run("no factory", func(t *testing.T) {
		a := &App{Logger: logging.DefaultLogger()}
		assert.Nil(t, a.KMS())
		assert.Nil(t, a.CryptoService())
		assert.NoError(t, a.SetQuicBaaSCA(&faultingCA{}))
	})
	t.Run("a foreign factory", func(t *testing.T) {
		a := &App{Logger: logging.DefaultLogger(), daoFactory: foreignFactory{}}
		assert.Nil(t, a.KMS())
		assert.Nil(t, a.CryptoService())
		assert.NoError(t, a.SetQuicBaaSCA(&faultingCA{}))
	})
	t.Run("a nil CA is ignored", func(t *testing.T) {
		a := &App{Logger: logging.DefaultLogger(), daoFactory: foreignFactory{}}
		assert.NoError(t, a.SetQuicBaaSCA(nil))
	})
	t.Run("the started QuicBaaS factory", func(t *testing.T) {
		a := newStoresHarness(t)
		svc := a.QuicBaaSService()
		require.NotNil(t, svc)
		assert.Equal(t, svc.KMS(), a.KMS())
		assert.Equal(t, svc.Crypto(), a.CryptoService())
	})
}
