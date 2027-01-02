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
	"fmt"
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
	list  func(ctx context.Context, limit int) ([]string, codes.Code)
	named []secretVerb
	// prefix lists the names under a prefix; QUIC has no such call.
	prefix func(ctx context.Context, prefix string) ([]string, codes.Code)
	// version reads one version's value; only REST sets it.
	version func(ctx context.Context, id string, version int) ([]byte, codes.Code)
	// record returns the bytes the transport stores for data; nil stores data
	// as it is.
	record func(data string) string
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

func (c *serviceSecretsClient) Rotate(ctx context.Context, req *secretsclient.RotateSecretRequest) (*secretsclient.RotateSecretResponse, error) {
	resp, err := c.service.RotateSecret(ctx, &baasservice.RotateSecretRequest{SecretID: req.SecretID, NewData: req.NewData, Metadata: req.Metadata})
	if err != nil {
		return nil, err
	}
	return &secretsclient.RotateSecretResponse{SecretID: req.SecretID, OldVersion: int(resp.OldVersion), NewVersion: int(resp.NewVersion)}, nil
}

func (c *serviceSecretsClient) Rollback(ctx context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	resp, err := c.service.RollbackSecret(ctx, &baasservice.RollbackSecretRequest{SecretID: req.SecretID, TargetVersion: uint64(req.TargetVersion)})
	if err != nil {
		return nil, err
	}
	return &secretsclient.RollbackSecretResponse{SecretID: req.SecretID, NewVersion: int(resp.NewVersion)}, nil
}

func (c *serviceSecretsClient) UpdateStatus(ctx context.Context, req *secretsclient.UpdateSecretStatusRequest) error {
	_, err := c.service.UpdateSecretStatus(ctx, &baasservice.UpdateSecretStatusRequest{SecretID: req.SecretID, Status: baasservice.SecretStatus(req.Status)})
	return err
}

func (c *serviceSecretsClient) SetRotationPolicy(ctx context.Context, req *secretsclient.SetRotationPolicyRequest) error {
	_, err := c.service.SetRotationPolicy(ctx, &baasservice.SetRotationPolicyRequest{
		SecretID: req.SecretID,
		Policy:   &baasservice.SecretRotationPolicy{Enabled: req.Policy.Enabled, Interval: req.Policy.Interval},
	})
	return err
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

// lentSecrets is a secrets client that lends one payload and keeps the context
// of the last read.
type lentSecrets struct {
	sdk.SecretsClient
	ctx context.Context
}

func (c *lentSecrets) GetWithBytes(ctx context.Context, _, _ string, fn func([]byte) error, _ ...sdk.SecretOption) error {
	c.ctx = ctx
	return fn([]byte("payload"))
}

// TestTenantSecretsClient_GetWithBytesIsTheCallersTenants reads a secret as a
// tenant's caller under the caller's tenant, and refuses a name of another
// tenant and a caller without one before the client is reached.
func TestTenantSecretsClient_GetWithBytesIsTheCallersTenants(t *testing.T) {
	read := func(ctx context.Context, path string) (string, *lentSecrets, error) {
		client := &lentSecrets{}
		var got string
		err := NewTenantSecretsClient(client, callSystemTenant).GetWithBytes(ctx, path, "", func(b []byte) error {
			got = string(b)
			return nil
		})
		return got, client, err
	}

	got, client, err := read(callerOf("tenant-a")["gRPC"], "db/password")
	require.NoError(t, err)
	assert.Equal(t, "payload", got)
	assertBoundTenant(t, client.ctx, "tenant-a")

	for name, tc := range map[string]struct {
		ctx  context.Context
		path string
		want codes.Code
	}{
		"another tenant's name":     {callerOf(callSystemTenant)["gRPC"], "tenant/tenant-b/db", codes.NotFound},
		"a relative segment":        {callerOf("tenant-a")["gRPC"], "../tenant-b/db", codes.NotFound},
		"a caller without a tenant": {context.Background(), "db/password", codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			got, client, err := read(tc.ctx, tc.path)
			assert.Equal(t, tc.want, status.Code(err), "err = %v", err)
			assert.Empty(t, got)
			assert.Nil(t, client.ctx, "the client was reached")
		})
	}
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

	client := &serviceSecretsClient{
		SecretsClient: factory.SDK().Security().Secrets(),
		service:       service,
	}
	adapter := NewSecretsServerAdapter(client, slog.Default())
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
		restSecretsTransport(t, NewTenantSecretsClient(client, callSystemTenant)),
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
		list: func(ctx context.Context, limit int) ([]string, codes.Code) {
			resp, err := adapter.ListSecrets(ctx, &pb.ListSecretsRequest{Limit: int32(limit)})
			ids := []string{}
			for _, secret := range resp.GetSecrets() {
				ids = append(ids, secret.GetSecretId())
			}
			return ids, status.Code(err)
		},
		prefix: func(ctx context.Context, prefix string) ([]string, codes.Code) {
			resp, err := adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: prefix, IncludeData: true})
			return prefixIDs(resp), status.Code(err)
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
			{"set rotation policy", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.SetRotationPolicy(ctx, &pb.SetRotationPolicyRequest{
					SecretId: id, Policy: &pb.SecretRotationPolicy{Enabled: true, IntervalSeconds: 7200}})
				return status.Code(err)
			}},
			{"rotate", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.RotateSecret(ctx, &pb.RotateSecretRequest{SecretId: id, NewData: []byte("rotated")})
				return status.Code(err)
			}},
			{"rollback", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.RollbackSecret(ctx, &pb.RollbackSecretRequest{SecretId: id, TargetVersion: 1})
				return status.Code(err)
			}},
			{"update status", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.UpdateSecretStatus(ctx, &pb.UpdateSecretStatusRequest{SecretId: id, Status: pb.SecretStatus_SECRET_STATUS_ENABLED})
				return status.Code(err)
			}},
			{"delete", func(ctx context.Context, id string) codes.Code {
				_, err := adapter.DeleteSecret(ctx, &pb.DeleteSecretRequest{SecretId: id})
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
		list: func(ctx context.Context, limit int) ([]string, codes.Code) {
			resp, code := call(ctx, quicwire.SecretsSubList, &SecretsListRequest{Limit: int32(limit)})
			if code != codes.OK {
				return nil, code
			}
			var got SecretsListResponse
			require.NoError(t, quicwire.DecodePayload(resp.Payload, &got))
			return got.SecretIDs, code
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
			{"set rotation policy", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubSetRotationPolicy, &SecretsSetRotationPolicyRequest{
					SecretID: id, Policy: &SecretsRotationPolicyPayload{Enabled: true, IntervalSeconds: 7200}})
				return code
			}},
			{"rotate", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubRotate, &pb.RotateSecretRequest{SecretId: id, NewData: []byte("rotated")})
				return code
			}},
			{"rollback", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubRollback, &pb.RollbackSecretRequest{SecretId: id, TargetVersion: 1})
				return code
			}},
			{"update status", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubUpdateStatus, &pb.UpdateSecretStatusRequest{SecretId: id, Status: pb.SecretStatus_SECRET_STATUS_ENABLED})
				return code
			}},
			{"delete", func(ctx context.Context, id string) codes.Code {
				_, code := call(ctx, quicwire.SecretsSubDelete, &SecretsDeleteRequest{SecretID: id})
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
		list: func(ctx context.Context, limit int) ([]string, codes.Code) {
			resp, err := provider.SecretList(ctx, limit)
			if err != nil {
				return nil, errclass.Code(err)
			}
			ids := []string{}
			for _, secret := range resp.(*baasservice.ListSecretsResponse).Secrets {
				ids = append(ids, secret.SecretID)
			}
			return ids, codes.OK
		},
		prefix: func(ctx context.Context, prefix string) ([]string, codes.Code) {
			resp, err := provider.SecretGetByPrefix(ctx, prefix, true, 0, "")
			if err != nil {
				return nil, errclass.Code(err)
			}
			return prefixIDs(resp.(*pb.GetSecretsByPrefixResponse)), codes.OK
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
			{"set rotation policy", func(ctx context.Context, id string) codes.Code {
				_, err := provider.SecretSetRotationPolicy(ctx, &mcp.SecretSetRotationPolicyRequest{SecretID: id, Enabled: true, IntervalSeconds: 7200})
				return errclass.Code(err)
			}},
			{"rotate", func(ctx context.Context, id string) codes.Code {
				_, err := provider.SecretRotate(ctx, &mcp.SecretRotateRequest{SecretID: id, NewData: []byte("rotated")})
				return errclass.Code(err)
			}},
			{"rollback", func(ctx context.Context, id string) codes.Code {
				_, err := provider.SecretRollback(ctx, id, 1)
				return errclass.Code(err)
			}},
			{"update status", func(ctx context.Context, id string) codes.Code {
				_, err := provider.SecretUpdateStatus(ctx, id, "enabled")
				return errclass.Code(err)
			}},
			{"delete", func(ctx context.Context, id string) codes.Code {
				return errclass.Code(provider.SecretDelete(ctx, id))
			}},
		},
	}
}

// prefixIDs returns the names a prefix call answered.
func prefixIDs(resp *pb.GetSecretsByPrefixResponse) []string {
	ids := []string{}
	for id := range resp.GetSecrets() {
		ids = append(ids, id)
	}
	return ids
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

// put stores a secret with a rotation policy in the tenant's namespace. The
// metadata records the spec an enabled policy needs to make a new value.
func (f *secretsFixture) put(t *testing.T, tenantID, id, data string) {
	t.Helper()
	ctx := bindTenant(context.Background(), tenantID)
	_, err := f.service.StoreSecret(ctx, &baasservice.StoreSecretRequest{SecretID: id, Name: id, Data: []byte(data),
		Metadata: map[string]string{"auto_generated": "true", "spec_length": "32", "spec_encoding": "base64"}})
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
			record := "of-a"
			if tr.record != nil {
				record = tr.record(record)
			}
			f.put(t, "tenant-a", id, record)

			tr.requireNotFound(t, tr.caller("tenant-b"), id)
			tr.requireNotFound(t, tr.caller("tenant-b"), "tenant/tenant-a/"+id)
			tr.requireNotFound(t, tr.caller("tenant-b"), "../tenant-a/"+id)
			tr.requireNotFound(t, tr.caller("tenant-b"), "missing/"+tr.name)

			got, code := tr.read(tr.caller("tenant-a"), id)
			require.Equal(t, codes.OK, code)
			assert.Equal(t, "of-a", string(got), "another tenant's calls change nothing")
			for _, verb := range tr.named {
				assert.Equal(t, codes.OK, verb.call(tr.caller("tenant-a"), id), verb.name)
				assert.Equal(t, codes.PermissionDenied, verb.call(context.Background(), id), "%s without a tenant", verb.name)
			}
		})
	}
}

func TestSecrets_ListHoldsTheCallersOnly(t *testing.T) {
	f := newSecretsFixture(t)
	for i := range 120 {
		f.put(t, "tenant-d", fmt.Sprintf("aaa/%03d", i), "d")
	}
	f.put(t, "tenant-a", "app/a1", "a1")
	f.put(t, "tenant-a", "app/a2", "a2")
	f.put(t, "tenant-b", "app/b1", "b1")
	f.put(t, "system", "app/s1", "s1")
	f.put(t, "system", "zone/s2", "s2")

	for _, tr := range f.transports {
		t.Run(tr.name, func(t *testing.T) {
			callers := map[string]struct {
				ctx    context.Context
				all    []string
				prefix []string
			}{
				"tenant-a":      {tr.caller("tenant-a"), []string{"app/a1", "app/a2"}, []string{"app/a1", "app/a2"}},
				"tenant-b":      {tr.caller("tenant-b"), []string{"app/b1"}, []string{"app/b1"}},
				"tenant-c":      {tr.caller("tenant-c"), []string{}, []string{}},
				"administrator": {tr.caller(callSystemTenant), []string{"app/s1", "zone/s2"}, []string{"app/s1"}},
				"operator":      {operatorContext(), []string{"app/s1", "zone/s2"}, []string{"app/s1"}},
			}
			for name, want := range callers {
				t.Run(name, func(t *testing.T) {
					ids, code := tr.list(want.ctx, 50)
					require.Equal(t, codes.OK, code)
					assert.ElementsMatch(t, want.all, ids)

					ids, code = tr.list(want.ctx, 1)
					require.Equal(t, codes.OK, code)
					assert.Len(t, ids, min(1, len(want.all)))
					assert.Subset(t, want.all, ids)

					if tr.prefix == nil {
						return
					}
					ids, code = tr.prefix(want.ctx, "app/")
					require.Equal(t, codes.OK, code)
					assert.ElementsMatch(t, want.prefix, ids)
					for _, other := range []string{"tenant/", "tenant/tenant-b/", "../tenant-b/"} {
						ids, code = tr.prefix(want.ctx, other)
						require.Equal(t, codes.OK, code)
						assert.Empty(t, ids, other)
					}
				})
			}

			_, code := tr.list(context.Background(), 50)
			assert.Equal(t, codes.PermissionDenied, code, "list without a tenant")
			if tr.prefix != nil {
				_, code = tr.prefix(context.Background(), "app/")
				assert.Equal(t, codes.PermissionDenied, code, "prefix without a tenant")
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
