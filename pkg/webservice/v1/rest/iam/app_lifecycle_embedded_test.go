//go:build raft

package iam

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"testing"
	"time"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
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

// withoutSecret answers a copy of app with the client secret and the update
// time cleared: every field the reply carries but the secret and the stamp a
// granted rotation may move (its own assertion orders it).
func withoutSecret(app *platformv1.IAMApp) *platformv1.IAMApp {
	out, _ := proto.Clone(app).(*platformv1.IAMApp)
	if out != nil {
		out.ClientSecret = ""
		out.UpdatedAt = nil
	}
	return out
}

// storeMissIsDeletion reports whether err is the embedded store's answer for
// a deleted record: its *DatabaseError with code ErrNotFound and no cause
// beneath it. The store answers a missing shard with the same code over the
// shard's error, which confirmStoreMiss reads as indeterminate: that is a
// storage fault, never proof of a deletion.
func storeMissIsDeletion(err error) bool {
	var dbErr *quicbaassdk.DatabaseError
	return errors.As(err, &dbErr) && dbErr != nil && dbErr.Code == quicbaassdk.ErrNotFound && dbErr.Err == nil
}

// TestStoreMissIsDeletion_RefusesStorageFaults: the deletion proof accepts
// the store's bare record miss and refuses a missing shard, with a typed or
// a plain cause, and every other store failure.
func TestStoreMissIsDeletion_RefusesStorageFaults(t *testing.T) {
	t.Parallel()
	assert.True(t, storeMissIsDeletion(storeRecordMiss()), "the bare record miss")
	assert.True(t, storeMissIsDeletion(fmt.Errorf("get app: %w", storeRecordMiss())), "the wrapped record miss")
	for name, fault := range map[string]error{
		"shard miss":               storeShardMiss(&testShardNotFound{ShardID: 7}),
		"shard miss in mode":       storeShardMiss(&testShardNotFoundInMode{ShardID: 7, Mode: "standalone"}),
		"shard miss, plain cause":  storeShardMiss(errors.New("shard 7 not found")),
		"wrapped shard miss":       fmt.Errorf("replica sync: %w", storeShardMiss(&testShardNotFound{ShardID: 7})),
		"store unavailable":        &quicbaassdk.DatabaseError{Code: quicbaassdk.ErrUnavailable, Op: "iam.kv.get"},
		"untyped record-miss text": errors.New(storeMissText),
	} {
		assert.False(t, storeMissIsDeletion(fault), name)
	}
	assert.False(t, storeMissIsDeletion(nil), "no error")
}

// embeddedAppServer starts a real embedded QuicBaaS, creates the tenants
// and answers its factory, the production adapter on it and a REST client of
// the real IAM router whose admin session is bound to the first tenant.
// embeddedAppRESTTimeout bounds one SDK REST call to the embedded app server.
const embeddedAppRESTTimeout = 30 * time.Second

func embeddedAppServer(t *testing.T, tenants ...string) (*quicbaas.Factory, *QuicBaaSIAMAdapter, platformv1.PlatformIAMServiceClient) {
	t.Helper()
	ctx := context.Background()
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
	for _, id := range tenants {
		_, err := adapter.CreateTenant(ctx, &CreateTenantRequest{ID: id, Name: id})
		require.NoError(t, err, "CreateTenant %s", id)
	}
	// The admin session of adminSessionIAMServer is bound to tenant-a. The
	// embedded server answers slower than the SDK's default timeout under
	// -race, so the client waits embeddedAppRESTTimeout.
	client := platformv1.NewPlatformIAMServiceClient(
		sdkRESTConnection(t, adminSessionIAMServer(t, adapter, &mockPEPClient{}),
			platform.WithTimeout(embeddedAppRESTTimeout)))
	return f, adapter, client
}

// embeddedAppAuth answers the embedded QuicBaaS's own OAuth2 application
// manager and store: the server side that authenticates a client by its
// credentials (ValidateClientCredentials) and keeps the hash of its secret.
// Neither the SDK nor the factory serves a client-credentials token request,
// so the test reaches them through the same structural assertion the SDK's
// embedded transport makes. The pinned SDK (appLifecyclePinnedSDK) has no
// public call that authenticates a client: its AppClient registers, reads,
// updates, deletes, lists and rotates, and platformtoken's introspection
// checker needs an HTTP endpoint the embedded factory does not serve. Until
// the SDK adds one, the proof that the new secret authenticates and the old
// one does not stays on these concrete types and the manager's defined
// refusal text (#3406).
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

// embeddedAppCredentials answers two checks on the embedded QuicBaaS's own
// application store: storedSecretOf answers the stored credential (the hash
// of the client secret) of a client, and authenticatesAs whether a secret
// authenticates a client. A refusal counts only when it is the backend's
// defined one: the manager's "invalid client credentials", and, because the
// manager folds a store failure into that same refusal, the store's own
// secret check answering no match without an error. Any operational error
// fails the test instead of passing as a refused secret.
func embeddedAppCredentials(t *testing.T, f *quicbaas.Factory) (storedSecretOf func(id string) string, authenticatesAs func(id, secret string) bool) {
	t.Helper()
	ctx := context.Background()
	// The manager and store are resolved on the first credential check, not
	// here: a missing structural accessor fails that proof alone, never a
	// verb.
	var (
		appAuth  *qbiam.AppManager
		appStore qbiam.AppStorage
	)
	resolve := func() {
		t.Helper()
		if appAuth == nil {
			appAuth, appStore = embeddedAppAuth(t, f)
		}
	}
	storedSecretOf = func(id string) string {
		t.Helper()
		resolve()
		stored, err := appStore.GetApp(ctx, id)
		require.NoError(t, err, "the store reads the application %s", id)
		return stored.ClientSecret
	}
	authenticatesAs = func(id, secret string) bool {
		t.Helper()
		resolve()
		ok, err := appAuth.ValidateClientCredentials(ctx, id, secret)
		if err == nil {
			require.True(t, ok, "a credential check without error accepts the secret")
			return true
		}
		var refused *qbiam.IAMMessageError
		require.ErrorAs(t, err, &refused, "the credential check fails only with the defined refusal: %v", err)
		require.Equal(t, "invalid client credentials", refused.Message, "the credential check refusal")
		match, err := appStore.ValidateClientSecret(ctx, id, secret)
		require.NoError(t, err, "the store checks the secret of %s without an operational error", id)
		require.False(t, match, "the store refuses the secret the manager refused")
		return false
	}
	return storedSecretOf, authenticatesAs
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
	// The REST lifecycle has no access to the server's store: every
	// stored-credential and authentication assertion is
	// TestAppStoredCredentialOnEmbedded's.
	f, adapter, client := embeddedAppServer(t, tenant, other)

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
	// The whole stored application before the update, read back.
	beforeUpdate := got.GetApp()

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
		// The secret is answered once, at register: an update never
		// answers it again.
		assert.Empty(t, updated.GetApp().GetClientSecret(), "an update never answers the client secret")
	}
	got, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.NoError(t, err, "get after update")
	if pinned {
		assert.Equal(t, "docs", got.GetApp().GetName(), "a refused update changes nothing")
		assert.Equal(t, registeredPrefix, got.GetApp().GetResourcePrefix(), "a refused update leaves the stored prefix")
		// Every stored field, not only the name and prefix, is as it was.
		assert.True(t, proto.Equal(beforeUpdate, got.GetApp()),
			"a refused update changes nothing stored: before %v, after %v", beforeUpdate, got.GetApp())
	} else {
		assert.Equal(t, "docs-v2", got.GetApp().GetName(), "the update is stored")
		assert.Equal(t, "docs-v2/", got.GetApp().GetResourcePrefix(), "the updated prefix is stored")
	}
	beforeRotate := got.GetApp()

	// The SDK is this row's upstream boundary (docs/SPEC.md), and the pinned
	// SDK exposes no client-credentials authentication: the stored hash and
	// which secret authenticates are QuicBaaS's own tests. Here rotation is
	// proven at the public boundary: the reply carries a fresh secret.
	rotated, err := client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: clientID})
	if pinned {
		require.Error(t, err, "rotate")
		assert.Equal(t, codes.Unimplemented, status.Code(err), "rotate: %v", err)
	} else {
		require.NoError(t, err, "rotate")
		assert.Equal(t, clientID, rotated.GetClientId())
		assert.NotEmpty(t, rotated.GetClientSecret())
		assert.NotEqual(t, app.GetClientSecret(), rotated.GetClientSecret(), "rotation answers a new secret")
	}
	got, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.NoError(t, err, "get after rotate")
	assert.Equal(t, clientID, got.GetApp().GetClientId(), "rotation keeps the client ID")
	assert.Empty(t, got.GetApp().GetClientSecret(), "a read after rotation never answers the secret")
	// Rotation replaces the secret alone: the registration is kept.
	assert.Equal(t, beforeRotate.GetName(), got.GetApp().GetName(), "rotation keeps the name")
	// The resource prefix the update stored survives the rotation, granted
	// or refused: a rotation that clears it fails here (#3406).
	assert.Equal(t, beforeRotate.GetResourcePrefix(), got.GetApp().GetResourcePrefix(), "rotation keeps the stored resource prefix")
	if !pinned {
		assert.Equal(t, "docs-v2/", got.GetApp().GetResourcePrefix(), "rotation keeps the updated resource prefix")
	}
	assert.Equal(t, []string{"https://docs.example.com/callback"}, got.GetApp().GetRedirectUris(), "rotation keeps the registered redirect URIs")
	if pinned {
		// The pinned SDK drops the grant types at register, as it drops the
		// prefix: the ones the store held before rotation are kept.
		assert.Equal(t, beforeRotate.GetGrantTypes(), got.GetApp().GetGrantTypes(), "rotation keeps the stored grant types")
	} else {
		assert.Equal(t, []string{"authorization_code"}, got.GetApp().GetGrantTypes(), "rotation keeps the registered grant types")
	}
	// Every field the reply carries but the secret is the same before and
	// after the rotation (refused, on the pinned SDK).
	assert.True(t, proto.Equal(withoutSecret(beforeRotate), withoutSecret(got.GetApp())),
		"rotation keeps every public field: before %v, after %v", beforeRotate, got.GetApp())
	if pinned {
		// A refused rotation changes nothing: the whole read after it,
		// UpdatedAt included, equals the read before it.
		assert.True(t, proto.Equal(beforeRotate, got.GetApp()),
			"a refused rotation keeps the whole application: before %v, after %v", beforeRotate, got.GetApp())
	}
	// Only a granted rotation may stamp the update time, never move it back.
	assert.False(t, got.GetApp().GetUpdatedAt().AsTime().Before(beforeRotate.GetUpdatedAt().AsTime()),
		"rotation never moves the update time back: before %v, after %v",
		beforeRotate.GetUpdatedAt().AsTime(), got.GetApp().GetUpdatedAt().AsTime())

	// Another tenant's application: tenant-a's session is refused on every
	// verb and the application is left as it was.
	theirs, err := adapter.RegisterApp(ctx, other, &iamsdk.RegisterAppRequest{
		Name:           "theirs",
		ResourcePrefix: "theirs/",
		RedirectURIs:   []string{"https://theirs.example.com/callback"},
		GrantTypes:     []iamsdk.GrantType{iamsdk.GrantTypeAuthorizationCode},
	})
	require.NoError(t, err, "register in %s", other)
	_, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: theirs.ClientID})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign get: %v", err)
	foreignGet := status.Convert(err)
	_, err = client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{TenantId: tenant, ClientId: theirs.ClientID, Name: "mine"})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign update: %v", err)
	theirsBeforeRotate, err := adapter.GetApp(ctx, other, theirs.ClientID)
	require.NoError(t, err, "the owner reads its application before the refused rotation")
	_, err = client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: theirs.ClientID})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign rotate: %v", err)
	theirsAfterRotate, err := adapter.GetApp(ctx, other, theirs.ClientID)
	require.NoError(t, err, "the owner reads its application after the refused rotation")
	assert.Equal(t, theirsBeforeRotate.ResourcePrefix, theirsAfterRotate.ResourcePrefix,
		"a refused foreign rotation keeps the owner's resource prefix")
	// Every field the reply carries but the secret is the same before and
	// after the refused rotation.
	assert.Equal(t, appToSecretlessResponse(theirsBeforeRotate), appToSecretlessResponse(theirsAfterRotate),
		"a refused foreign rotation keeps every public field")
	_, err = client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: theirs.ClientID})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign delete: %v", err)
	// A path naming the other tenant is refused by the tenant guard.
	_, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: other, ClientId: theirs.ClientID})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "cross-tenant path: %v", err)
	still, err := adapter.GetApp(ctx, other, theirs.ClientID)
	require.NoError(t, err, "the foreign application survives the refusals")
	assert.Equal(t, "theirs", still.Name)

	// Both applications exist: tenant-a's list, read through the REST
	// client, holds its own application and never the other tenant's.
	before, err := client.ListApps(ctx, &platformv1.ListIAMAppsRequest{TenantId: tenant})
	require.NoError(t, err, "list before delete")
	listedIDs := make([]string, 0, len(before.GetApps()))
	for _, a := range before.GetApps() {
		listedIDs = append(listedIDs, a.GetClientId())
		// A list is a read: it never answers a client secret.
		assert.Empty(t, a.GetClientSecret(), "the list answers the client secret of %s", a.GetClientId())
	}
	require.Contains(t, listedIDs, clientID, "the application is listed before the delete")
	assert.NotContains(t, listedIDs, theirs.ClientID, "the tenant's list exposes another tenant's application")

	_, err = client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.NoError(t, err, "delete")
	// The delete removed the application: the owner's REST client reads it
	// back as NotFound, the adapter reads it as absent, and the tenant's
	// list no longer holds it.
	gone, err := client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: clientID})
	require.Error(t, err, "get after delete")
	assert.Nil(t, gone.GetApp(), "get after delete answers no application")
	assert.Equal(t, codes.NotFound, status.Code(err), "get after delete: %v", err)
	deleted, err := adapter.GetApp(ctx, tenant, clientID)
	require.Error(t, err, "the adapter reads the deleted application")
	assert.Nil(t, deleted)
	assert.Regexp(t, `not[ _]found`, err.Error(), "the adapter answers the deleted application as absent: %v", err)
	// The embedded store's miss is read from its type, never its text: the
	// deleted application answers the same ErrAppNotFound as a foreign one.
	var deletedMiss ErrAppNotFound
	require.ErrorAs(t, err, &deletedMiss, "the deleted application is an application miss")
	assert.Equal(t, ErrAppNotFound{TenantID: tenant, AppID: clientID}, deletedMiss)
	// The store itself no longer holds the application: the SDK's own Get,
	// not only the tenant's index, answers it as absent.
	stored, err := f.SDK().Identity().IAM().App().Get(iamTenantContext(ctx, tenant), tenant, clientID)
	require.Error(t, err, "the SDK reads the deleted application")
	assert.Nil(t, stored)
	// A store miss is no proof by its code alone: the store answers a
	// missing shard with the same ErrNotFound, which confirmStoreMiss
	// reads as indeterminate. Only the record miss with no cause beneath it
	// (storeMissIsDeletion) is accepted, so a missing shard fails here.
	notFound, explicit := explicitNotFound(err)
	assert.True(t, (explicit && notFound) || (!explicit && isStoreRecordMiss(err) && storeMissIsDeletion(err)),
		"the SDK answers the deleted application as a deleted record, not a storage fault: %v", err)
	// The store's own lookup, read healthy, decides the deletion: the same
	// store reads the other tenant's live application, so it serves reads,
	// and answers the deleted ID with the record miss, not a storage fault.
	_, appStore := embeddedAppAuth(t, f)
	live, err := appStore.GetApp(ctx, theirs.ClientID)
	require.NoError(t, err, "the store reads a live application: it is healthy")
	require.NotNil(t, live, "the store reads a live application")
	assert.Equal(t, theirs.ClientID, live.ClientID, "the store reads the live application")
	storedAfter, err := appStore.GetApp(ctx, clientID)
	require.Error(t, err, "the store reads the deleted application")
	assert.Nil(t, storedAfter, "the store answers no deleted application")
	assert.True(t, storeMissIsDeletion(err), "the store answers the deleted application as a deleted record, not a storage fault: %v", err)
	listed, err := adapter.ListApps(ctx, tenant, 0, 0)
	require.NoError(t, err, "list after delete")
	for _, a := range listed.Apps {
		assert.NotEqual(t, clientID, a.ClientID, "the deleted application is still listed")
	}

	// A foreign application and an absent one answer the same public error:
	// once its owner deletes it, the same client ID reads exactly as it did
	// while it belonged to the other tenant (#3404).
	require.NoError(t, adapter.DeleteApp(ctx, other, theirs.ClientID), "the owner deletes the foreign application")
	_, err = client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: theirs.ClientID})
	absentGet := status.Convert(err)
	assert.Equal(t, foreignGet.Code(), absentGet.Code(), "absent get: %v", err)
	assert.Equal(t, foreignGet.Message(), absentGet.Message(), "a foreign and an absent application answer the same text")
}

// TestAppStoredCredentialOnEmbedded holds every stored-credential and
// authentication assertion of SPEC row iam-app-lifecycle, read from the
// embedded QuicBaaS's own store: an update, granted or refused, leaves the
// stored credential, and secret rotation acts on the credential the
// embedded QuicBaaS authenticates a client with, not on the reply alone: a fresh string in the reply while the original secret
// still authenticates is no rotation. A refused rotation, of the caller's own
// application on the pinned SDK or of another tenant's application, leaves
// the stored credential and the owner's secret as they were.
func TestAppStoredCredentialOnEmbedded(t *testing.T) {
	ctx := context.Background()
	const tenant, other = "tenant-a", "tenant-b"
	pinned := quicbaasSDKVersion(t) == appLifecyclePinnedSDK
	f, adapter, client := embeddedAppServer(t, tenant, other)
	storedSecretOf, authenticatesAs := embeddedAppCredentials(t, f)

	registered, err := client.RegisterApp(ctx, &platformv1.RegisterIAMAppRequest{
		TenantId:     tenant,
		Name:         "docs",
		RedirectUris: []string{"https://docs.example.com/callback"},
		GrantTypes:   []string{"authorization_code"},
	})
	require.NoError(t, err, "register")
	app := registered.GetApp()
	clientID := app.GetClientId()
	require.NotEmpty(t, clientID)

	// An update, granted or refused, never touches the credential.
	// The stored credential before the update, and, where register answers
	// it, the secret that authenticates the client.
	secretBeforeUpdate := storedSecretOf(clientID)
	if !pinned {
		require.True(t, authenticatesAs(clientID, app.GetClientSecret()), "the registration secret authenticates the client before the update")
	}
	_, err = client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{
		TenantId: tenant, ClientId: clientID, Name: "docs-v2", ResourcePrefix: "docs-v2/",
	})
	if pinned {
		assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)
	} else {
		require.NoError(t, err, "update")
	}
	// An update, granted or refused, never touches the credential: the
	// stored secret is unchanged and the registration secret still
	// authenticates the client through the embedded QuicBaaS.
	assert.Equal(t, secretBeforeUpdate, storedSecretOf(clientID), "an update leaves the stored credential")
	if !pinned {
		assert.True(t, authenticatesAs(clientID, app.GetClientSecret()), "the registration secret still authenticates the client after the update")
	}

	secretBefore := storedSecretOf(clientID)
	if !pinned {
		require.NotEmpty(t, secretBefore, "register stores the hash of the client secret")
		require.True(t, authenticatesAs(clientID, app.GetClientSecret()), "the registration secret authenticates the client")
	}
	rotated, err := client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: clientID})
	if pinned {
		require.Error(t, err, "rotate")
		assert.Equal(t, codes.Unimplemented, status.Code(err), "rotate: %v", err)
		// The registration secret never reaches the caller on the pinned
		// SDK, so the stored credential itself is compared: a refused
		// rotation leaves it as it was.
		assert.Equal(t, secretBefore, storedSecretOf(clientID), "a refused rotation leaves the stored credential")
	} else {
		require.NoError(t, err, "rotate")
		require.NotEmpty(t, rotated.GetClientSecret())
		assert.NotEqual(t, secretBefore, storedSecretOf(clientID), "rotation replaces the stored credential")
		assert.True(t, authenticatesAs(clientID, rotated.GetClientSecret()), "the replacement secret authenticates the client")
		assert.False(t, authenticatesAs(clientID, app.GetClientSecret()), "the original secret is refused after rotation")
	}

	// Another tenant's application: the refused rotation must not replace
	// the owner's credential before answering NotFound.
	theirs, err := adapter.RegisterApp(ctx, other, &iamsdk.RegisterAppRequest{
		Name:         "theirs",
		RedirectURIs: []string{"https://theirs.example.com/callback"},
		GrantTypes:   []iamsdk.GrantType{iamsdk.GrantTypeAuthorizationCode},
	})
	require.NoError(t, err, "register in %s", other)
	theirSecretBefore := storedSecretOf(theirs.ClientID)
	require.NotEmpty(t, theirSecretBefore, "register stores the foreign application's credential")
	if theirs.ClientSecret != "" {
		require.True(t, authenticatesAs(theirs.ClientID, theirs.ClientSecret), "the owner's secret authenticates before the refused rotation")
	}
	_, err = client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: theirs.ClientID})
	assert.Equal(t, codes.NotFound, status.Code(err), "foreign rotate: %v", err)
	assert.Equal(t, theirSecretBefore, storedSecretOf(theirs.ClientID), "the refused foreign rotation leaves the owner's stored credential")
	if theirs.ClientSecret != "" {
		assert.True(t, authenticatesAs(theirs.ClientID, theirs.ClientSecret), "the owner's secret still authenticates after the refused rotation")
	}
}
