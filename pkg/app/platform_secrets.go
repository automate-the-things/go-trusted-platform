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

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
)

// systemTenantContext binds ctx to the system tenant, which owns the
// platform's own secrets, whatever tenant ctx carries. It sets the tenant
// where the embedded service reads it and where the SDK's remote transports
// read it.
func systemTenantContext(ctx context.Context) context.Context {
	return sdktransport.ContextWithTenant(qbiam.ContextWithTenant(ctx, SystemTenantID), SystemTenantID)
}

// platformSecrets is the secret store of the platform itself. Every call it
// serves acts in the system tenant. It names each call instead of embedding
// the service, so a call that is not bound here does not compile.
type platformSecrets struct {
	service baasservice.SecretsService
}

// platformSecrets returns the platform's own secret store, or nil when the
// SecretsService is not available.
func (app *App) platformSecrets() *platformSecrets {
	service := app.Secrets()
	if service == nil {
		return nil
	}
	return &platformSecrets{service: service}
}

// StoreSecret stores a secret of the platform.
func (p *platformSecrets) StoreSecret(ctx context.Context, req *baasservice.StoreSecretRequest) (*baasservice.StoreSecretResponse, error) {
	return p.service.StoreSecret(systemTenantContext(ctx), req)
}

// GetSecret reads a secret of the platform.
func (p *platformSecrets) GetSecret(ctx context.Context, req *baasservice.GetSecretRequest) (*baasservice.GetSecretResponse, error) {
	return p.service.GetSecret(systemTenantContext(ctx), req)
}

// DeleteSecret removes a secret of the platform.
func (p *platformSecrets) DeleteSecret(ctx context.Context, req *baasservice.DeleteSecretRequest) (*baasservice.DeleteSecretResponse, error) {
	return p.service.DeleteSecret(systemTenantContext(ctx), req)
}

// ListSecrets lists the secrets of the platform.
func (p *platformSecrets) ListSecrets(ctx context.Context, req *baasservice.ListSecretsRequest) (*baasservice.ListSecretsResponse, error) {
	return p.service.ListSecrets(systemTenantContext(ctx), req)
}

// RotateSecret adds a version to a secret of the platform.
func (p *platformSecrets) RotateSecret(ctx context.Context, req *baasservice.RotateSecretRequest) (*baasservice.RotateSecretResponse, error) {
	return p.service.RotateSecret(systemTenantContext(ctx), req)
}

// ListSecretVersions lists the versions of a secret of the platform.
func (p *platformSecrets) ListSecretVersions(ctx context.Context, req *baasservice.ListSecretVersionsRequest) (*baasservice.ListSecretVersionsResponse, error) {
	return p.service.ListSecretVersions(systemTenantContext(ctx), req)
}
