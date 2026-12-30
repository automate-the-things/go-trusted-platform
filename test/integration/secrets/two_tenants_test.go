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

//go:build integration

package secrets

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// tenantListLimit asks for a page large enough to hold every secret the suite
// keeps at once.
const tenantListLimit int32 = 1000

// tenantPair is one transport reached by two callers: system holds the
// harness admin credential and foreign the credential bound to
// helpers.ForeignTenantID.
type tenantPair struct {
	system  SecretsCommands
	foreign SecretsCommands
}

// tenantGRPCAdapter is a GRPCAdapter that dials with the
// helpers.ForeignTenantID credential.
type tenantGRPCAdapter struct {
	*GRPCAdapter
}

func (g tenantGRPCAdapter) Setup(context.Context) error {
	endpoint := platformdGRPCEndpoint()
	conn, err := grpc.NewClient(endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(helpers.TenantTLSConfig())))
	if err != nil {
		return ErrGRPCConnectionFailed{Endpoint: endpoint, Err: err}
	}
	g.conn = conn
	g.secrets = pb.NewSecretsManagementClient(conn)
	return nil
}

// TestSecretsTwoTenants_MultiProtocol asserts that a secret name belongs to
// the tenant of the caller that stored it: on gRPC, QUIC and MCP two tenants
// keep different values under one name, neither lists nor reads the other's,
// and a delete removes the caller's own. The REST secret routes admit the
// system tenant only and refuse the other caller.
func TestSecretsTwoTenants_MultiProtocol(t *testing.T) {
	foreignQUIC := NewQUICAdapter()
	foreignQUIC.tlsConfig = helpers.TenantQUICTLSConfig()
	foreignMCP := NewMCPAdapter()
	foreignMCP.httpClient = helpers.NewTenantHTTPClient(DefaultMCPTimeout)

	pairs := []tenantPair{
		{system: NewGRPCAdapter(), foreign: tenantGRPCAdapter{NewGRPCAdapter()}},
		{system: NewQUICAdapter(), foreign: foreignQUIC},
		{system: NewMCPAdapter(), foreign: foreignMCP},
	}
	for _, pair := range pairs {
		t.Run(pair.system.Name(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), adapterBudget)
			defer cancel()

			setUpAdapter(t, ctx, pair.system)
			setUpAdapter(t, ctx, pair.foreign)
			testTwoTenants(t, ctx, pair)
		})
	}

	t.Run("REST", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), adapterBudget)
		defer cancel()

		system := NewRESTAdapter()
		setUpAdapter(t, ctx, system)
		foreign := NewRESTAdapterWithConfig(system.baseURL, helpers.NewTenantHTTPClient(30*time.Second))
		t.Cleanup(func() { assert.NoError(t, foreign.Teardown(), "REST teardown") })
		testForeignTenantRefusedOnREST(t, ctx, system, foreign)
	})
}

// setUpAdapter connects cmd and closes it when the test ends.
func setUpAdapter(t *testing.T, ctx context.Context, cmd SecretsCommands) {
	t.Helper()
	require.NoError(t, cmd.Setup(ctx), "%s setup", cmd.Name())
	t.Cleanup(func() { assert.NoError(t, cmd.Teardown(), "%s teardown", cmd.Name()) })
}

// storeForTest stores name as cmd's caller and deletes it when the test ends.
func storeForTest(t *testing.T, ctx context.Context, cmd SecretsCommands, name string, data []byte) {
	t.Helper()
	_, err := cmd.Store(ctx, StoreOptions{Name: name, Data: data})
	require.NoError(t, err, "store %q", name)
	// Registered after setUpAdapter's teardown, so it runs before it.
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		CleanupSecret(cmd, cleanupCtx, name)
	})
}

func testTwoTenants(t *testing.T, ctx context.Context, pair tenantPair) {
	shared := GenerateUniqueSecretName("two-tenants-shared")
	systemOnly := GenerateUniqueSecretName("two-tenants-system")
	foreignOnly := GenerateUniqueSecretName("two-tenants-foreign")
	systemData := []byte("the system tenant's value")
	foreignData := []byte("the other tenant's value")

	storeForTest(t, ctx, pair.system, shared, systemData)
	storeForTest(t, ctx, pair.foreign, shared, foreignData)
	storeForTest(t, ctx, pair.system, systemOnly, systemData)
	storeForTest(t, ctx, pair.foreign, foreignOnly, foreignData)

	AssertSecretDataMatches(t, pair.system, ctx, shared, systemData)
	AssertSecretDataMatches(t, pair.foreign, ctx, shared, foreignData)

	callers := []struct {
		name   string
		cmd    SecretsCommands
		own    string
		others string
	}{
		{"system tenant", pair.system, systemOnly, foreignOnly},
		{"other tenant", pair.foreign, foreignOnly, systemOnly},
	}
	for _, caller := range callers {
		_, err := caller.cmd.Get(ctx, caller.others)
		requireSecretCode(t, codes.NotFound, err, "get as the %s", caller.name)

		_, err = caller.cmd.Delete(ctx, caller.others, true)
		requireSecretCode(t, codes.NotFound, err, "delete as the %s", caller.name)

		names := listedSecretNames(t, ctx, caller.cmd)
		require.Contains(t, names, caller.own, "list as the %s", caller.name)
		require.NotContains(t, names, caller.others, "list as the %s", caller.name)
	}

	// The refused deletes left both secrets in place.
	AssertSecretDataMatches(t, pair.system, ctx, systemOnly, systemData)
	AssertSecretDataMatches(t, pair.foreign, ctx, foreignOnly, foreignData)

	// The name both tenants hold goes for the caller that deletes it only.
	_, err := pair.foreign.Delete(ctx, shared, true)
	require.NoError(t, err, "delete %q as the other tenant", shared)
	_, err = pair.foreign.Get(ctx, shared)
	requireSecretCode(t, codes.NotFound, err, "get a deleted secret as the other tenant")
	AssertSecretDataMatches(t, pair.system, ctx, shared, systemData)
}

func testForeignTenantRefusedOnREST(t *testing.T, ctx context.Context, system, foreign SecretsCommands) {
	name := GenerateUniqueSecretName("two-tenants-rest")
	data := []byte("the system tenant's value")
	storeForTest(t, ctx, system, name, data)

	_, err := foreign.Get(ctx, name)
	requireSecretCode(t, codes.PermissionDenied, err, "get")
	_, err = foreign.List(ctx, ListOptions{Limit: tenantListLimit})
	requireSecretCode(t, codes.PermissionDenied, err, "list")
	_, err = foreign.Store(ctx, StoreOptions{Name: name, Data: []byte("the other tenant's value")})
	requireSecretCode(t, codes.PermissionDenied, err, "store")
	_, err = foreign.Rotate(ctx, name, []byte("the other tenant's value"))
	requireSecretCode(t, codes.PermissionDenied, err, "rotate")
	_, err = foreign.Delete(ctx, name, true)
	requireSecretCode(t, codes.PermissionDenied, err, "delete")

	AssertSecretDataMatches(t, system, ctx, name, data)
}

// listedSecretNames returns the name of every secret cmd's caller lists.
func listedSecretNames(t *testing.T, ctx context.Context, cmd SecretsCommands) []string {
	t.Helper()
	var names []string
	opts := ListOptions{Limit: tenantListLimit}
	for {
		page, err := cmd.List(ctx, opts)
		require.NoError(t, err, "%s list", cmd.Name())
		for _, secret := range page.Secrets {
			name := secret.Name
			if name == "" {
				name = secret.SecretID
			}
			names = append(names, name)
		}
		if !page.HasMore || page.NextCursor == "" || page.NextCursor == opts.Cursor {
			return names
		}
		opts.Cursor = page.NextCursor
	}
}

// requireSecretCode requires err to be a refusal of class want in its
// transport's own terms.
func requireSecretCode(t *testing.T, want codes.Code, err error, msg string, args ...any) {
	t.Helper()
	require.Error(t, err, append([]any{msg}, args...)...)
	require.Equal(t, want, secretErrorCode(err), append([]any{msg + ": %v"}, append(args, err)...)...)
}

// secretErrorCode names the class of an adapter's error, or Unknown for a
// REST, QUIC or MCP error that is neither NotFound nor PermissionDenied.
func secretErrorCode(err error) codes.Code {
	var (
		rest ErrRESTAPIError
		quic ErrQUICRequestFailed
		mcp  ErrMCPToolCallFailed
	)
	var notFound, denied bool
	switch {
	case errors.As(err, &rest):
		notFound = rest.StatusCode == http.StatusNotFound
		denied = rest.StatusCode == http.StatusForbidden
	case errors.As(err, &quic):
		notFound = quic.Status == quicwire.StatusNotFound
		denied = quic.Status == quicwire.StatusPermissionDenied
	case errors.As(err, &mcp):
		notFound = mcp.Code == mcpwire.NotFound
		denied = mcp.Code == mcpwire.PermissionDenied
	default:
		return status.Code(err)
	}
	switch {
	case notFound:
		return codes.NotFound
	case denied:
		return codes.PermissionDenied
	}
	return codes.Unknown
}
