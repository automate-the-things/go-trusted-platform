//go:build raft

package iam

import (
	"context"
	"runtime/debug"
	"testing"
	"time"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// appLifecyclePinnedSDK is the go-quicbaas SDK release whose embedded
// application service drops the client secret and the resource prefix at
// register and dispatches no App Update or RotateSecret (SPEC row
// iam-app-lifecycle).
const appLifecyclePinnedSDK = "v0.12.0-alpha"

// quicbaasSDKVersion answers the go-quicbaas SDK version this test binary
// is built with.
func quicbaasSDKVersion(t *testing.T) string {
	t.Helper()
	info, ok := debug.ReadBuildInfo()
	require.True(t, ok, "the test binary carries no build info")
	for _, dep := range info.Deps {
		if dep.Path == "github.com/jeremyhahn/go-quicbaas/sdk/go" {
			if dep.Replace != nil {
				return dep.Replace.Version
			}
			return dep.Version
		}
	}
	t.Fatal("github.com/jeremyhahn/go-quicbaas/sdk/go is not a dependency of the test binary")
	return ""
}


// embeddedAppAuth answers the embedded QuicBaaS's own OAuth2 application
// manager and store: the server side that authenticates a client by its
// credentials (ValidateClientCredentials) and keeps the hash of its secret.
// The SDK exposes neither, so the test reaches them through the same
// structural assertion the SDK's embedded transport makes.
func embeddedAppAuth(t *testing.T, f *quicbaas.Factory) (*qbiam.AppManager, qbiam.AppStorage) {
	t.Helper()
	srv := f.EmbeddedServer()
	require.NotNil(t, srv, "the factory runs an embedded QuicBaaS")
	provider, ok := srv.Service().(interface {
		GetAppManager(ctx context.Context) (*qbiam.AppManager, error)
		GetAppStorage(ctx context.Context) (qbiam.AppStorage, error)
	})
	require.True(t, ok, "the embedded QuicBaaS serves the OAuth2 application manager")
	ctx := context.Background()
	mgr, err := provider.GetAppManager(ctx)
	require.NoError(t, err, "GetAppManager")
	require.NotNil(t, mgr, "the embedded QuicBaaS has an application manager")
	store, err := provider.GetAppStorage(ctx)
	require.NoError(t, err, "GetAppStorage")
	require.NotNil(t, store, "the embedded QuicBaaS has an application store")
	return mgr, store
}

// TestAppLifecycleOverSDKRESTOnEmbedded is the acceptance of SPEC row
// iam-app-lifecycle (#3336): over the SDK REST transport, the real IAM
// router and the production adapter on a real embedded QuicBaaS, with no
// fake application client, an application is registered, read back,
// updated, has its secret rotated and is deleted, and another tenant's
// application is refused on every verb.
//
// On the pinned SDK (appLifecyclePinnedSDK) the embedded service drops the
// secret and the prefix at register and lacks Update and RotateSecret: the
// test then proves the platform refuses update and rotate as unimplemented
// and leaves the application as it was (never emulated). Once the SDK is
// adopted, the same test demands the full acceptance.
func TestAppLifecycleOverSDKRESTOnEmbedded(t *testing.T) {
	ctx := context.Background()
	const tenant, other = "tenant-a", "tenant-b"
	pinned := quicbaasSDKVersion(t) == appLifecyclePinnedSDK

	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, f.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	adapter := NewQuicBaaSIAMAdapter(f.SDK().Identity().IAM())
	for _, id := range []string{tenant, other} {
		_, err := adapter.CreateTenant(ctx, &CreateTenantRequest{ID: id, Name: id})
		require.NoError(t, err, "CreateTenant %s", id)
	}
	// The admin session of adminSessionIAMServer is bound to tenant-a.
	client := platformv1.NewPlatformIAMServiceClient(
		sdkRESTConnection(t, adminSessionIAMServer(t, adapter, &mockPEPClient{})))

	registered, err := client.RegisterApp(ctx, &platformv1.RegisterIAMAppRequest{
		TenantId:       tenant,
		Name:           "docs",
		ResourcePrefix: "docs/",
		RedirectUris:   []string{"https://docs.example.com/callback"},
		GrantTypes:     []string{"authorization_code"},
		ResponseTypes:  []string{"code"},
	})
	require.NoError(t, err, "register")
	app := registered.GetApp()
	clientID := app.GetClientId()
	require.NotEmpty(t, clientID)
	assert.Equal(t, tenant, app.GetTenantId())
	assert.Equal(t, "docs", app.GetName())
	if pinned {
		// The pinned SDK drops both; the platform copies nothing back.
		assert.Empty(t, app.GetClientSecret(), "the pinned SDK answers no secret at register")
		assert.Empty(t, app.GetResourcePrefix(), "the pinned SDK drops the prefix at register")
	} else {
		assert.NotEmpty(t, app.GetClientSecret(), "register answers the one-time client secret")
		assert.Equal(t, "docs/", app.GetResourcePrefix(), "register keeps the requested prefix")
	}

	got, err := client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.NoError(t, err, "get")
	assert.Equal(t, "docs", got.GetApp().GetName())
	assert.Empty(t, got.GetApp().GetClientSecret(), "a read never answers the secret")
	// The prefix the store holds, read back: the register reply alone does
	// not prove it was stored.
	registeredPrefix := got.GetApp().GetResourcePrefix()
	if !pinned {
		assert.Equal(t, "docs/", registeredPrefix, "register stores the requested prefix")
	}

	updated, err := client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{
		TenantId: tenant, ClientId: clientID, Name: "docs-v2", ResourcePrefix: "docs-v2/",
	})
	if pinned {
		require.Error(t, err, "update")
		assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)
	} else {
		require.NoError(t, err, "update")
		assert.Equal(t, "docs-v2", updated.GetApp().GetName())
		assert.Equal(t, "docs-v2/", updated.GetApp().GetResourcePrefix())
	}
	got, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.NoError(t, err, "get after update")
	if pinned {
		assert.Equal(t, "docs", got.GetApp().GetName(), "a refused update changes nothing")
		assert.Equal(t, registeredPrefix, got.GetApp().GetResourcePrefix(), "a refused update leaves the stored prefix")
	} else {
		assert.Equal(t, "docs-v2", got.GetApp().GetName(), "the update is stored")
		assert.Equal(t, "docs-v2/", got.GetApp().GetResourcePrefix(), "the updated prefix is stored")
	}

	// Rotation is proven on the credential the backend authenticates the
	// client with, not on the reply alone: a fresh string in the reply
	// while the original secret still authenticates is no rotation.
	appAuth, appStore := embeddedAppAuth(t, f)
	storedSecret := func() string {
		t.Helper()
		stored, err := appStore.GetApp(ctx, clientID)
		require.NoError(t, err, "the store reads the application")
		return stored.ClientSecret
	}
	authenticates := func(secret string) bool {
		t.Helper()
		ok, err := appAuth.ValidateClientCredentials(ctx, clientID, secret)
		return err == nil && ok
	}
	secretBefore := storedSecret()
	if !pinned {
		require.NotEmpty(t, secretBefore, "register stores the hash of the client secret")
		require.True(t, authenticates(app.GetClientSecret()), "the registration secret authenticates the client")
	}
	rotated, err := client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: clientID})
	if pinned {
		require.Error(t, err, "rotate")
		assert.Equal(t, codes.Unimplemented, status.Code(err), "rotate: %v", err)
		// The registration secret never reaches the caller on the pinned
		// SDK, so the stored credential itself is compared: a refused
		// rotation leaves it as it was.
		assert.Equal(t, secretBefore, storedSecret(), "a refused rotation leaves the stored credential")
	} else {
		require.NoError(t, err, "rotate")
		assert.Equal(t, clientID, rotated.GetClientId())
		assert.NotEmpty(t, rotated.GetClientSecret())
		assert.NotEqual(t, app.GetClientSecret(), rotated.GetClientSecret(), "rotation answers a new secret")
		assert.NotEqual(t, secretBefore, storedSecret(), "rotation replaces the stored credential")
		assert.True(t, authenticates(rotated.GetClientSecret()), "the replacement secret authenticates the client")
		assert.False(t, authenticates(app.GetClientSecret()), "the original secret is refused after rotation")
	}

	// Another tenant's application: tenant-a's session is refused on every
	// verb and the application is left as it was.
	theirs, err := adapter.RegisterApp(ctx, other, &iamsdk.RegisterAppRequest{
		Name:         "theirs",
		RedirectURIs: []string{"https://theirs.example.com/callback"},
		GrantTypes:   []iamsdk.GrantType{iamsdk.GrantTypeAuthorizationCode},
	})
	require.NoError(t, err, "register in %s", other)
	_, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: theirs.ClientID})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign get: %v", err)
	_, err = client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{TenantId: tenant, ClientId: theirs.ClientID, Name: "mine"})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign update: %v", err)
	_, err = client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: theirs.ClientID})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign rotate: %v", err)
	_, err = client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: theirs.ClientID})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign delete: %v", err)
	// A path naming the other tenant is refused by the tenant guard.
	_, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: other, ClientId: theirs.ClientID})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "cross-tenant path: %v", err)
	still, err := adapter.GetApp(ctx, other, theirs.ClientID)
	require.NoError(t, err, "the foreign application survives the refusals")
	assert.Equal(t, "theirs", still.Name)

	before, err := adapter.ListApps(ctx, tenant, 0, 0)
	require.NoError(t, err, "list before delete")
	listedIDs := make([]string, 0, len(before.Apps))
	for _, a := range before.Apps {
		listedIDs = append(listedIDs, a.ClientID)
	}
	require.Contains(t, listedIDs, clientID, "the application is listed before the delete")

	_, err = client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.NoError(t, err, "delete")
	// The delete removed the application: neither the REST transport nor the
	// adapter reads it back, and the tenant's list no longer holds it.
	// The pinned SDK answers a deleted application's read with an
	// unclassified "iam.kv.get: not_found" that the REST layer maps to
	// Internal, not NotFound: the read is only required to fail here.
	gone, err := client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.Error(t, err, "get after delete")
	assert.Nil(t, gone.GetApp(), "get after delete answers no application")
	assert.NotEqual(t, codes.OK, status.Code(err), "get after delete: %v", err)
	deleted, err := adapter.GetApp(ctx, tenant, clientID)
	require.Error(t, err, "the adapter reads the deleted application")
	assert.Nil(t, deleted)
	assert.Regexp(t, `not[ _]found`, err.Error(), "the adapter answers the deleted application as absent: %v", err)
	listed, err := adapter.ListApps(ctx, tenant, 0, 0)
	require.NoError(t, err, "list after delete")
	for _, a := range listed.Apps {
		assert.NotEqual(t, clientID, a.ClientID, "the deleted application is still listed")
	}
}
