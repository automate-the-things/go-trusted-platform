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

package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
)

// tenantRecorder keeps the tenants of the last call it was given.
type tenantRecorder struct {
	baasservice.SecretsService
	embedded, remote string
}

func (r *tenantRecorder) record(ctx context.Context) {
	r.embedded, _ = tenantctx.Lookup(ctx)
	r.remote = sdktransport.TenantFromContext(ctx)
}

func (r *tenantRecorder) StoreSecret(ctx context.Context, _ *baasservice.StoreSecretRequest) (*baasservice.StoreSecretResponse, error) {
	r.record(ctx)
	return nil, nil
}

func (r *tenantRecorder) GetSecret(ctx context.Context, _ *baasservice.GetSecretRequest) (*baasservice.GetSecretResponse, error) {
	r.record(ctx)
	return nil, nil
}

func (r *tenantRecorder) DeleteSecret(ctx context.Context, _ *baasservice.DeleteSecretRequest) (*baasservice.DeleteSecretResponse, error) {
	r.record(ctx)
	return nil, nil
}

func (r *tenantRecorder) ListSecrets(ctx context.Context, _ *baasservice.ListSecretsRequest) (*baasservice.ListSecretsResponse, error) {
	r.record(ctx)
	return nil, nil
}

func (r *tenantRecorder) RotateSecret(ctx context.Context, _ *baasservice.RotateSecretRequest) (*baasservice.RotateSecretResponse, error) {
	r.record(ctx)
	return nil, nil
}

func (r *tenantRecorder) ListSecretVersions(ctx context.Context, _ *baasservice.ListSecretVersionsRequest) (*baasservice.ListSecretVersionsResponse, error) {
	r.record(ctx)
	return nil, nil
}

// TestPlatformSecrets_EveryCallIsTheSystemTenants gives each call a context of
// another tenant and checks the tenant the service is called with.
func TestPlatformSecrets_EveryCallIsTheSystemTenants(t *testing.T) {
	recorder := &tenantRecorder{}
	store := &platformSecrets{service: recorder}
	calls := map[string]func(ctx context.Context) error{
		"store":    func(ctx context.Context) error { _, err := store.StoreSecret(ctx, nil); return err },
		"get":      func(ctx context.Context) error { _, err := store.GetSecret(ctx, nil); return err },
		"delete":   func(ctx context.Context) error { _, err := store.DeleteSecret(ctx, nil); return err },
		"list":     func(ctx context.Context) error { _, err := store.ListSecrets(ctx, nil); return err },
		"rotate":   func(ctx context.Context) error { _, err := store.RotateSecret(ctx, nil); return err },
		"versions": func(ctx context.Context) error { _, err := store.ListSecretVersions(ctx, nil); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			*recorder = tenantRecorder{}
			ctx := sdktransport.ContextWithTenant(tenantbind.Tenant(context.Background(), "tenant-b"), "tenant-b")
			require.NoError(t, call(ctx))
			assert.Equal(t, SystemTenantID, recorder.embedded, "the tenant the embedded service reads")
			assert.Equal(t, SystemTenantID, recorder.remote, "the tenant the remote transports read")
		})
	}
}
