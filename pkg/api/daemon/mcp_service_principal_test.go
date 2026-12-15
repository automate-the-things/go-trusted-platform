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

	quicbaasauth "github.com/jeremyhahn/go-quicbaas/pkg/auth"
	"github.com/jeremyhahn/go-quicbaas/pkg/interfaces"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
)

// principalBoundCrypto answers Encrypt, Decrypt, Sign and Verify only for a
// context carrying an authenticated subject, as go-quicbaas's checkKeyAuthz
// does, and records the subject of each call.
type principalBoundCrypto struct {
	baasservice.CryptoService
	subjects []interfaces.Subject
}

func (c *principalBoundCrypto) principal(ctx context.Context) error {
	subject, ok := quicbaasauth.SubjectFromContext(ctx)
	if !ok || !subject.Authenticated {
		return errKMSLifecycleMock{method: "checkKeyAuthz"}
	}
	c.subjects = append(c.subjects, subject)
	return nil
}

func (c *principalBoundCrypto) Encrypt(ctx context.Context, _ *baasservice.EncryptRequest) (*baasservice.EncryptResponse, error) {
	if err := c.principal(ctx); err != nil {
		return nil, err
	}
	return &baasservice.EncryptResponse{}, nil
}

func (c *principalBoundCrypto) Decrypt(ctx context.Context, _ *baasservice.DecryptRequest) (*baasservice.DecryptResponse, error) {
	if err := c.principal(ctx); err != nil {
		return nil, err
	}
	return &baasservice.DecryptResponse{}, nil
}

func (c *principalBoundCrypto) Sign(ctx context.Context, _ *baasservice.SignRequest) (*baasservice.SignResponse, error) {
	if err := c.principal(ctx); err != nil {
		return nil, err
	}
	return &baasservice.SignResponse{}, nil
}

func (c *principalBoundCrypto) Verify(ctx context.Context, _ *baasservice.VerifyRequest) (*baasservice.VerifyResponse, error) {
	if err := c.principal(ctx); err != nil {
		return nil, err
	}
	return &baasservice.VerifyResponse{}, nil
}

// runMCPCrypto calls the four MCP crypto verbs on a provider over crypto.
func runMCPCrypto(t *testing.T, ctx context.Context, crypto *principalBoundCrypto) {
	t.Helper()
	p := &MCPServiceProvider{cryptoService: crypto, logger: slog.Default()}

	_, err := p.KMSEncrypt(ctx, &mcp.KMSEncryptRequest{KeyID: "k1", Plaintext: []byte("pt")})
	require.NoError(t, err)
	_, err = p.KMSDecrypt(ctx, &mcp.KMSDecryptRequest{KeyID: "k1", Ciphertext: []byte("ct")})
	require.NoError(t, err)
	_, err = p.KMSSign(ctx, &mcp.KMSSignRequest{KeyID: "k1", Message: []byte("m")})
	require.NoError(t, err)
	_, err = p.KMSVerify(ctx, &mcp.KMSVerifyRequest{KeyID: "k1", Message: []byte("m"), Signature: []byte("s")})
	require.NoError(t, err)
	require.Len(t, crypto.subjects, 4)
}

func TestMCPProviderBindsCallerPrincipalForCryptoCalls(t *testing.T) {
	t.Parallel()

	t.Run("authenticated MCP caller is the principal in its tenant", func(t *testing.T) {
		t.Parallel()
		ctx := mcp.ContextWithAuthorizedContext(context.Background(),
			&platformtoken.AuthorizedContext{Subject: "alice", TenantID: "tenant-a"})
		crypto := &principalBoundCrypto{}
		runMCPCrypto(t, ctx, crypto)
		for _, subject := range crypto.subjects {
			assert.Equal(t, "alice", subject.ID)
			assert.Equal(t, "alice", subject.Username)
			assert.Equal(t, "tenant-a", subject.TenantID)
			assert.True(t, subject.Authenticated)
		}
	})

	t.Run("a subject already bound stays", func(t *testing.T) {
		t.Parallel()
		bound := interfaces.Subject{ID: "bob", Authenticated: true}
		ctx := quicbaasauth.SubjectIntoContext(context.Background(), bound)
		crypto := &principalBoundCrypto{}
		runMCPCrypto(t, ctx, crypto)
		for _, subject := range crypto.subjects {
			assert.Equal(t, bound, subject)
		}
	})

	t.Run("a caller without a principal acts as the in-process principal", func(t *testing.T) {
		t.Parallel()
		crypto := &principalBoundCrypto{}
		runMCPCrypto(t, context.Background(), crypto)
		for _, subject := range crypto.subjects {
			assert.Equal(t, mcpInProcessPrincipalID, subject.ID)
			assert.True(t, subject.Authenticated)
		}
	})
}

func TestKeyServiceContextBindsTenant(t *testing.T) {
	t.Parallel()
	ctx := keyServiceContext(mcp.ContextWithAuthorizedContext(context.Background(),
		&platformtoken.AuthorizedContext{Subject: "alice", TenantID: "tenant-a"}))
	tenant, err := tenantctx.FromContext(ctx, "test")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", tenant)
}
