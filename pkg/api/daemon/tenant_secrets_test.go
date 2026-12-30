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
	sdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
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
	read  func(ctx context.Context, id string) ([]byte, codes.Code)
	named []secretVerb
}

// secretVerb is a call that gives the name of one stored secret.
type secretVerb struct {
	name string
	call func(ctx context.Context, id string) codes.Code
}

// serviceSecretsClient answers the calls the embedded SDK transport does not
// serve with the secrets service itself, under the tenant the call is bound to.
type serviceSecretsClient struct {
	sdk.SecretsClient
	service baasservice.SecretsService
}

func (c *serviceSecretsClient) GetVersion(ctx context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	resp, err := c.service.GetSecretVersion(ctx, &baasservice.GetSecretVersionRequest{SecretID: req.SecretID, Version: uint64(req.Version)})
	if err != nil {
		return nil, err
	}
	return &secretsclient.SecretVersionInfo{SecretID: req.SecretID, Version: int(resp.Version.Version), Data: resp.Version.Data}, nil
}

func (c *serviceSecretsClient) ListVersions(ctx context.Context, secretID string) (*secretsclient.ListSecretVersionsResponse, error) {
	resp, err := c.service.ListSecretVersions(ctx, &baasservice.ListSecretVersionsRequest{SecretID: secretID})
	if err != nil {
		return nil, err
	}
	out := &secretsclient.ListSecretVersionsResponse{}
	for _, v := range resp.Versions {
		out.Versions = append(out.Versions, secretsclient.SecretVersionInfo{SecretID: secretID, Version: int(v.Version)})
	}
	return out, nil
}

func (c *serviceSecretsClient) GetRotationPolicy(ctx context.Context, secretID string) (*secretsclient.RotationPolicy, error) {
	resp, err := c.service.GetRotationPolicy(ctx, &baasservice.GetRotationPolicyRequest{SecretID: secretID})
	if err != nil {
		return nil, err
	}
	return &secretsclient.RotationPolicy{Enabled: resp.Policy.Enabled, Interval: resp.Policy.Interval}, nil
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

	adapter := NewSecretsServerAdapter(&serviceSecretsClient{
		SecretsClient: factory.SDK().Security().Secrets(),
		service:       service,
	}, slog.Default())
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
		read: func(ctx context.Context, id string) ([]byte, codes.Code) {
			resp, err := adapter.GetSecret(ctx, &pb.GetSecretRequest{SecretId: id})
			return resp.GetData(), status.Code(err)
		},
		named: []secretVerb{
			{"get version", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: id, Version: 1})
				return status.Code(err)
			}},
			{"list versions", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.ListSecretVersions(ctx, &pb.ListSecretVersionsRequest{SecretId: id})
				return status.Code(err)
			}},
			{"get rotation policy", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.GetRotationPolicy(ctx, &pb.GetRotationPolicyRequest{SecretId: id})
				return status.Code(err)
			}},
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
		read: func(ctx context.Context, id string) ([]byte, codes.Code) {
			resp, code := call(ctx, quicwire.SecretsSubGet, &SecretsGetRequest{SecretID: id})
			if code != codes.OK {
				return nil, code
			}
			var got SecretsGetResponse
			require.NoError(t, quicwire.DecodePayload(resp.Payload, &got))
			return got.Data, code
		},
		named: []secretVerb{
			{"get version", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubGetVersion, &pb.GetSecretVersionRequest{SecretId: id, Version: 1})
				return code
			}},
			{"list versions", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubListVersions, &pb.ListSecretVersionsRequest{SecretId: id})
				return code
			}},
			{"get rotation policy", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubGetRotationPolicy, &SecretsGetRotationPolicyRequest{SecretID: id})
				return code
			}},
		},
	}
}

func mcpSecretsTransport(provider *MCPServiceProvider) secretsTransport {
	return secretsTransport{
		name: "MCP",
		store: func(ctx context.Context, id string, data []byte) codes.Code {
			_, err := provider.SecretStore(ctx, &mcp.SecretStoreRequest{SecretID: id, Data: data})
			return errclass.Code(err)
		},
		read: func(ctx context.Context, id string) ([]byte, codes.Code) {
			resp, err := provider.SecretGet(ctx, id, 0)
			if err != nil {
				return nil, errclass.Code(err)
			}
			return resp.(*baasservice.GetSecretResponse).Data, codes.OK
		},
		named: []secretVerb{
			{"get version", func(ctx context.Context, id string) codes.Code {
				_, err := provider.SecretGetVersion(ctx, id, 1)
				return errclass.Code(err)
			}},
			{"list versions", func(ctx context.Context, id string) codes.Code {
				_, err := provider.SecretListVersions(ctx, id, 0)
				return errclass.Code(err)
			}},
			{"get rotation policy", func(ctx context.Context, id string) codes.Code {
				_, err := provider.SecretGetRotationPolicy(ctx, id)
				return errclass.Code(err)
			}},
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

// put stores a secret with a rotation policy in the tenant's namespace.
func (f *secretsFixture) put(t *testing.T, tenantID, id, data string) {
	t.Helper()
	ctx := bindTenant(context.Background(), tenantID)
	_, err := f.service.StoreSecret(ctx, &baasservice.StoreSecretRequest{SecretID: id, Name: id, Data: []byte(data)})
	require.NoError(t, err)
	_, err = f.service.SetRotationPolicy(ctx, &baasservice.SetRotationPolicyRequest{
		SecretID: id,
		Policy:   &baasservice.SecretRotationPolicy{Enabled: true, Interval: time.Hour},
	})
	require.NoError(t, err)
}

// requireNotFound calls every verb that gives a name and checks that the
// secret answers as one that does not exist.
func (tr secretsTransport) requireNotFound(t *testing.T, ctx context.Context, id string) {
	t.Helper()
	_, code := tr.read(ctx, id)
	assert.Equal(t, codes.NotFound, code, "get")
	for _, verb := range tr.named {
		assert.Equal(t, codes.NotFound, verb.call(ctx, id), verb.name)
	}
}

func TestSecrets_OtherTenantsNameNotFound(t *testing.T) {
	f := newSecretsFixture(t)
	for _, tr := range f.transports {
		t.Run(tr.name, func(t *testing.T) {
			id := "shared/" + tr.name
			f.put(t, "tenant-a", id, "of-a")

			tr.requireNotFound(t, tr.caller("tenant-b"), id)
			tr.requireNotFound(t, tr.caller("tenant-b"), "tenant/tenant-a/"+id)
			tr.requireNotFound(t, tr.caller("tenant-b"), "../tenant-a/"+id)
			tr.requireNotFound(t, tr.caller("tenant-b"), "missing/"+tr.name)

			got, code := tr.read(tr.caller("tenant-a"), id)
			require.Equal(t, codes.OK, code)
			assert.Equal(t, "of-a", string(got))
			for _, verb := range tr.named {
				assert.Equal(t, codes.OK, verb.call(tr.caller("tenant-a"), id), verb.name)
				assert.Equal(t, codes.PermissionDenied, verb.call(context.Background(), id), "%s without a tenant", verb.name)
			}
		})
	}
}

func TestSecrets_SystemAdministratorNotFound(t *testing.T) {
	f := newSecretsFixture(t)
	for _, tr := range f.transports {
		t.Run(tr.name, func(t *testing.T) {
			id := "admin/" + tr.name
			f.put(t, "tenant-a", id, "of-a")

			for name, ctx := range map[string]context.Context{"administrator": tr.caller(callSystemTenant), "operator": operatorContext()} {
				t.Run(name, func(t *testing.T) {
					tr.requireNotFound(t, ctx, id)
					tr.requireNotFound(t, ctx, "tenant/tenant-a/"+id)
					tr.requireNotFound(t, ctx, "/tenant/tenant-a/"+id)
				})
			}
			got, err := f.stored("tenant-a", id)
			require.NoError(t, err)
			assert.Equal(t, "of-a", string(got))
		})
	}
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
