package app

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	xkmsbackend "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
)

// InitCA and LoadCA both build the SDK CA through caParams, so these tests
// pin the contract for both. The operator's require-key-password setting is
// not forwarded: the pinned go-xkms drops the CA key password when NewCA
// rebuilds the identity, so a forwarded true failed a fresh InitCA with
// ErrKeyPasswordRequired (go-xkms #1768, #833). This test flips when the
// forwarding returns after go-xkms #1768 is tagged.
func TestCAParams_DoesNotForwardRequireKeyPassword(t *testing.T) {
	for _, required := range []bool{true, false} {
		app := &App{CAConfig: &trustedca.CAConfig{RequireKeyPassword: required}}

		params := app.caParams(NewCAStoreFactory(app, t.TempDir(), nil, nil, nil))

		assert.False(t, params.RequireKeyPassword, "config RequireKeyPassword=%v", required)
	}
}

func TestCAParams_CarriesIdentityAndStoreFactories(t *testing.T) {
	app := &App{CAConfig: defaultCAConfig()}
	require.NotEmpty(t, app.CAConfig.Identity)

	params := app.caParams(NewCAStoreFactory(app, t.TempDir(), nil, nil, nil))

	assert.Equal(t, app.CAConfig.Identity, params.Identity)
	assert.NotNil(t, params.KeyStoreFactory)
	assert.NotNil(t, params.CertStoreFactory)
	assert.NotNil(t, params.ObjectStoreFactory)
	// go-xkms v0.16.2-era NewCA refuses a nil BackendForStore ("ca:
	// BackendForStore is required").
	assert.NotNil(t, params.BackendForStore)
}

// The CA signing keys reach the same keystore as the CA's key store, whatever
// their store type, and the keystore is built once per CA CN.
func TestCAParams_BackendForStoreSharesTheCNKeyStore(t *testing.T) {
	builds := map[string]int{}
	keyStores := sharedKeyStorePerCN(func(cn string) (xkmsbackend.Backend, error) {
		builds[cn]++
		if cn == "broken" {
			return nil, errors.New("no keystore")
		}
		return &countingBackend{cn: cn}, nil
	})
	forStore := backendForStoreAdapter(keyStores)

	ks, err := keyStores("root")
	require.NoError(t, err)
	for _, st := range []xkmssdk.StoreType{"pkcs8", "tpm2"} {
		b, err := forStore("root", st)
		require.NoError(t, err)
		assert.Same(t, ks, b, "store type %s", st)
	}
	assert.Equal(t, 1, builds["root"])

	other, err := forStore("intermediate", "pkcs8")
	require.NoError(t, err)
	assert.NotSame(t, ks, other)

	_, err = forStore("broken", "pkcs8")
	require.Error(t, err)
	_, err = forStore("broken", "pkcs8")
	require.Error(t, err)
	assert.Equal(t, 2, builds["broken"], "a failed build is not cached")
}

// countingBackend is an xkms backend identified by its CN; the tests only
// compare instances.
type countingBackend struct {
	xkmsbackend.Backend
	cn string
}
