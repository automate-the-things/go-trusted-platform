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

//go:build codec_msgpack && codec_json

package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	baasservice "github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ntp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// TestPlatformSecrets_ReadUnderTheSystemTenant reads the platform's own secrets
// with a context that carries another tenant. They are stored under the system
// tenant; a store with no tenant on the context is refused.
func TestPlatformSecrets_ReadUnderTheSystemTenant(t *testing.T) {
	a := &app.App{
		Logger:         logging.DefaultLogger(),
		Hostname:       "harness",
		Domain:         "example.internal",
		PlatformDir:    t.TempDir(),
		QuicBaaSConfig: quicbaas.MemoryTestConfig(t),
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, a.Close(ctx))
	})
	// Starts the embedded service.
	_, err := a.ServiceRegistry()
	require.NoError(t, err)
	service := a.Secrets()
	require.NotNil(t, service)
	otherTenant := bindTenant(context.Background(), "tenant-b")

	_, err = service.StoreSecret(context.Background(), &baasservice.StoreSecretRequest{
		SecretID: "platform/nts-key", Name: "platform/nts-key", Data: []byte("no tenant")})
	require.ErrorContains(t, err, "no tenant is bound to the request")

	stores := map[string]context.Context{
		"system tenant": bindTenant(context.Background(), "system"),
	}
	for name, ctx := range stores {
		t.Run("configuration, stored with "+name, func(t *testing.T) {
			_, err := service.StoreSecret(ctx, &baasservice.StoreSecretRequest{
				SecretID: "platform/nts-key", Name: "platform/nts-key", Data: []byte(name)})
			require.NoError(t, err)

			nts := &ntp.NTSConfig{KeyURI: "kms://platform/nts-key"}
			a.NTPConfig = &ntp.Config{Serve: &ntp.ServeConfig{NTS: nts}}
			_, err = a.ProcessSecrets(otherTenant, &app.SecretsConfig{Enabled: true, LocalKMS: true})
			require.NoError(t, err)
			assert.Equal(t, name, nts.KeyURI)
		})
		t.Run("BMC account, stored with "+name, func(t *testing.T) {
			const controller = "192.0.2.10:8443"
			record, err := bmc.MarshalCredentials(bmc.NewCredentialsFromStrings(name, "password"))
			require.NoError(t, err)
			path := bmc.CredentialPath(controller)
			_, err = service.StoreSecret(ctx, &baasservice.StoreSecretRequest{SecretID: path, Name: path, Data: record})
			require.NoError(t, err)

			creds, err := a.BMCCredentialStore().Get(otherTenant, controller)
			require.NoError(t, err)
			defer creds.Destroy()
			assert.Equal(t, name, creds.Username)
		})
	}

	list, err := service.ListSecrets(otherTenant, &baasservice.ListSecretsRequest{})
	require.NoError(t, err)
	assert.Empty(t, list.Secrets, "the other tenant's namespace")
}
