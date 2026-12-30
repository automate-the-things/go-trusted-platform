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

//go:build codec_msgpack

package daemon

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"
	baasservice "github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// secretsTransport calls the secret verbs the way one transport serves them,
// and answers each refusal as a gRPC code.
type secretsTransport struct {
	name  string
	store func(ctx context.Context, id string, data []byte) codes.Code
}

// secretsFixture is a started embedded QuicBaaS with the daemon's secret
// services over it.
type secretsFixture struct {
	service    baasservice.SecretsService
	transports []secretsTransport
}

func newSecretsFixture(t *testing.T) *secretsFixture {
	t.Helper()
	factory, err := quicbaas.NewFactory(quicbaas.TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, factory.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(ctx))
	})
	service := factory.Client().Service().Secrets()
	require.NotNil(t, service)

	adapter := NewSecretsServerAdapter(factory.SDK().Security().Secrets(), slog.Default())
	adapter.SetSystemTenant(callSystemTenant)
	handler := newTestQUICServiceHandler(logging.DefaultLogger())
	handler.SetSecretsService(adapter)
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		SecretsService:   service,
		PlatformTenantID: callSystemTenant,
	})
	provider.SetSecretsServer(adapter)
	provider.SetSecretsPrefixService(adapter)

	return &secretsFixture{service: service, transports: []secretsTransport{
		grpcSecretsTransport(adapter),
		quicSecretsTransport(t, handler),
		mcpSecretsTransport(provider),
	}}
}

func grpcSecretsTransport(adapter *SecretsServerAdapter) secretsTransport {
	return secretsTransport{
		name: "gRPC",
		store: func(ctx context.Context, id string, data []byte) codes.Code {
			_, err := adapter.StoreSecret(ctx, &pb.StoreSecretRequest{SecretId: id, Data: data})
			return status.Code(err)
		},
	}
}

// quicCodes names the gRPC code of the QUIC statuses the tests expect.
var quicCodes = map[byte]codes.Code{
	quicwire.StatusOK:               codes.OK,
	quicwire.StatusNotFound:         codes.NotFound,
	quicwire.StatusPermissionDenied: codes.PermissionDenied,
	quicwire.StatusInternalError:    codes.Internal,
	quicwire.StatusNotImplemented:   codes.Unimplemented,
}

func quicSecretsTransport(t *testing.T, handler *QUICServiceHandler) secretsTransport {
	call := func(ctx context.Context, sub byte, req any) (*quicwire.Response, codes.Code) {
		resp := handler.handleSecretsCategory(ctx, kmsExtendedRequest(t, quicwire.OpSecretsCategory, sub, req))
		code, known := quicCodes[resp.Status]
		require.True(t, known, "QUIC status %d", resp.Status)
		return resp, code
	}
	return secretsTransport{
		name: "QUIC",
		store: func(ctx context.Context, id string, data []byte) codes.Code {
			_, code := call(ctx, quicwire.SecretsSubStore, &SecretsStoreRequest{SecretID: id, Data: data})
			return code
		},
	}
}

// mcpCode is the class of a tool's error.
func mcpCode(err error) codes.Code {
	return callErrorCode(err, status.Code(err))
}

func mcpSecretsTransport(provider *MCPServiceProvider) secretsTransport {
	return secretsTransport{
		name: "MCP",
		store: func(ctx context.Context, id string, data []byte) codes.Code {
			_, err := provider.SecretStore(ctx, &mcp.SecretStoreRequest{SecretID: id, Data: data})
			return mcpCode(err)
		},
	}
}

// caller returns a verified caller of the tenant on the transport.
func (tr secretsTransport) caller(tenantID string) context.Context {
	return callerOf(tenantID)[tr.name]
}

// stored returns the secret's bytes as QuicBaaS holds them for the tenant.
func (f *secretsFixture) stored(tenantID, id string) ([]byte, error) {
	resp, err := f.service.GetSecret(bindTenant(context.Background(), tenantID), &baasservice.GetSecretRequest{SecretID: id})
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func TestSecrets_StoreHoldsTheCallersTenant(t *testing.T) {
	f := newSecretsFixture(t)
	for _, tr := range f.transports {
		t.Run(tr.name, func(t *testing.T) {
			id := "store/" + tr.name
			require.Equal(t, codes.OK, tr.store(tr.caller("tenant-a"), id, []byte("a")))

			_, err := f.stored("tenant-a", id)
			require.NoError(t, err)
			_, err = f.stored("tenant-b", id)
			assert.Error(t, err, "another tenant's namespace")
			_, err = f.stored("system", id)
			assert.Error(t, err, "the system tenant's namespace")

			assert.Equal(t, codes.PermissionDenied, tr.store(context.Background(), id, []byte("x")))
			assert.Equal(t, codes.NotFound, tr.store(tr.caller(callSystemTenant), "tenant/tenant-a/"+id, []byte("x")))
		})
	}
}
