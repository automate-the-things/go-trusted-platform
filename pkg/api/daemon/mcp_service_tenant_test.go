// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package daemon

import (
	"context"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
)

// tenantBoundKMS answers GenerateKey only for a tenant-bound context, as the
// go-quicbaas v0.16.2 services do, and records the tenant.
type tenantBoundKMS struct {
	baasservice.KMSService
	tenant string
}

func (k *tenantBoundKMS) GenerateKey(ctx context.Context, _ *baasservice.GenerateKeyRequest) (*baasservice.GenerateKeyResponse, error) {
	tenant, err := tenantctx.FromContext(ctx, "service.tenant")
	if err != nil {
		return nil, err
	}
	k.tenant = tenant
	return &baasservice.GenerateKeyResponse{Key: &baasservice.KeyHandle{KeyID: "k1"}}, nil
}

// tenantBoundSecrets answers StoreSecret only for a tenant-bound context.
type tenantBoundSecrets struct {
	baasservice.SecretsService
	tenant string
}

func (s *tenantBoundSecrets) StoreSecret(ctx context.Context, req *baasservice.StoreSecretRequest) (*baasservice.StoreSecretResponse, error) {
	tenant, err := tenantctx.FromContext(ctx, "service.tenant")
	if err != nil {
		return nil, err
	}
	s.tenant = tenant
	return &baasservice.StoreSecretResponse{SecretID: req.SecretID, Version: 1}, nil
}

func newTenantBoundProvider() (*MCPServiceProvider, *tenantBoundKMS, *tenantBoundSecrets) {
	kms := &tenantBoundKMS{}
	secrets := &tenantBoundSecrets{}
	return &MCPServiceProvider{kmsService: kms, secretsService: secrets, logger: slog.Default()}, kms, secrets
}

func TestMCPProviderBindsTenantForDirectServiceCalls(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		ctx  context.Context
		want string
	}{
		"bare context acts for the platform": {
			ctx:  context.Background(),
			want: tenantctx.SystemTenantID,
		},
		"authenticated MCP caller acts for its tenant": {
			ctx:  mcp.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: "tenant-a"}),
			want: "tenant-a",
		},
		"SDK tenant metadata is kept": {
			ctx:  sdktransport.ContextWithTenant(context.Background(), "tenant-b"),
			want: "tenant-b",
		},
		"an existing binding is kept": {
			ctx:  tenantctx.WithTenant(context.Background(), "tenant-c"),
			want: "tenant-c",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, kms, secrets := newTenantBoundProvider()

			_, err := p.KMSCreateKey(tc.ctx, &mcp.KMSCreateKeyRequest{Name: "k1", Algorithm: "ECDSA-P256", KeyUsage: []string{"sign"}})
			require.NoError(t, err)
			assert.Equal(t, tc.want, kms.tenant)

			_, err = p.SecretStore(tc.ctx, &mcp.SecretStoreRequest{SecretID: "s1", Data: []byte("v1")})
			require.NoError(t, err)
			assert.Equal(t, tc.want, secrets.tenant)
		})
	}
}
