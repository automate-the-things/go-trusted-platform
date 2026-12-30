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
	"os"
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
// and a delete removes the caller's own. platformd serves no REST secret
// route, so REST gives neither tenant's secrets.
//
// Whoever adds those routes (#997) runs testTwoTenants over REST here.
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

		store := NewGRPCAdapter()
		setUpAdapter(t, ctx, store)
		testNoSecretsOnREST(t, ctx, store)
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

// restBaseURL is the REST listener RESTAdapter.Setup dials. The subtest does
// not call Setup: it probes a route that platformd does not serve.
func restBaseURL() string {
	if override := os.Getenv("PLATFORM_API_URL"); override != "" {
		return helpers.RESTBaseURL(override)
	}
	return helpers.RESTBaseURL(GetServiceEndpoints().PlatformAPI)
}

// testNoSecretsOnREST stores a secret through store, the system tenant's gRPC
// adapter, and requires that no REST secret call of either tenant finds a route.
func testNoSecretsOnREST(t *testing.T, ctx context.Context, store SecretsCommands) {
	name := GenerateUniqueSecretName("two-tenants-rest")
	data := []byte("the system tenant's value")
	storeForTest(t, ctx, store, name, data)

	callers := []struct {
		name   string
		client *http.Client
	}{
		{"system tenant", helpers.NewHTTPClient(30 * time.Second)},
		{"other tenant", helpers.NewTenantHTTPClient(30 * time.Second)},
	}
	for _, caller := range callers {
		rest := NewRESTAdapterWithConfig(restBaseURL(), caller.client)
		t.Cleanup(func() { assert.NoError(t, rest.Teardown(), "REST teardown") })

		// The listener takes the credential and serves the KMS key routes, so
		// a 404 below is a missing route. No tenant guard covers this one.
		body, code, err := rest.doRequest(ctx, http.MethodGet, "/api/v1/kms/status", nil)
		require.NoError(t, err, "KMS status as the %s", caller.name)
		require.Equal(t, http.StatusOK, code, "KMS status as the %s: %s", caller.name, body)

		value := []byte("a value sent over REST")
		verbs := []struct {
			name string
			call func() error
		}{
			{"store", func() error { _, err := rest.Store(ctx, StoreOptions{Name: name, Data: value}); return err }},
			{"get", func() error { _, err := rest.Get(ctx, name); return err }},
			{"list", func() error { _, err := rest.List(ctx, ListOptions{Limit: tenantListLimit}); return err }},
			{"list by prefix", func() error { _, err := rest.Prefix(ctx, name, false); return err }},
			{"rotate", func() error { _, err := rest.Rotate(ctx, name, value); return err }},
			{"versions", func() error { _, err := rest.Versions(ctx, name); return err }},
			{"version", func() error { _, err := rest.Version(ctx, name, 1); return err }},
			{"rollback", func() error { _, err := rest.Rollback(ctx, name, 1); return err }},
			{"status", func() error { _, err := rest.Status(ctx, name, false); return err }},
			{"get policy", func() error { _, err := rest.Policy(ctx, name); return err }},
			{"set policy", func() error { _, err := rest.PolicySet(ctx, name, PolicySetOptions{Enabled: true}); return err }},
			{"delete", func() error { _, err := rest.Delete(ctx, name, true); return err }},
		}
		for _, verb := range verbs {
			var refusal ErrRESTAPIError
			require.ErrorAs(t, verb.call(), &refusal, "%s as the %s", verb.name, caller.name)
			require.Equal(t, http.StatusNotFound, refusal.StatusCode, "%s as the %s: %v", verb.name, caller.name, refusal)
		}
	}

	AssertSecretDataMatches(t, store, ctx, name, data)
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
