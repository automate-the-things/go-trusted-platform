package iam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestAppMethodsOverSDKREST_RoundTrip drives the six IAM app methods through
// the SDK's REST transport against the real router: each reaches its
// tenant-scoped app route with the tenant and client id in the path, and
// each reply decodes into its proto response (#1957).
func TestAppMethodsOverSDKREST_RoundTrip(t *testing.T) {
	t.Parallel()
	// The admin session of adminSessionIAMServer holds tenant-a.
	const tenant = "tenant-a"
	type call struct{ op, tenant, client, name string }
	var calls []call
	var listLimit, listOffset int32
	iamClient := &mockIAMClient{
		registerAppFn: func(_ context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
			calls = append(calls, call{"register", tenantID, "", req.Name})
			return &iamsdk.Application{ClientID: "c1", TenantID: tenantID, Name: req.Name}, nil
		},
		listAppsFn: func(_ context.Context, tenantID string, limit, offset int32) (*ListAppsResponse, error) {
			calls = append(calls, call{"list", tenantID, "", ""})
			listLimit, listOffset = limit, offset
			return &ListAppsResponse{
				PaginatedResponse: PaginatedResponse{Total: 1},
				Apps:              []AppResponse{{ClientID: "c1", TenantID: tenantID, Name: "app"}},
			}, nil
		},
		getAppFn: func(_ context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
			calls = append(calls, call{"get", tenantID, clientID, ""})
			return &iamsdk.Application{ClientID: clientID, TenantID: tenantID, Name: "app"}, nil
		},
		updateAppFn: func(_ context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
			calls = append(calls, call{"update", tenantID, clientID, req.Name})
			return &iamsdk.Application{ClientID: clientID, TenantID: tenantID, Name: req.Name}, nil
		},
		deleteAppFn: func(_ context.Context, tenantID, clientID string) error {
			calls = append(calls, call{"delete", tenantID, clientID, ""})
			return nil
		},
		rotateAppSecretFn: func(_ context.Context, tenantID, clientID string) (*RotateSecretResponse, error) {
			calls = append(calls, call{"rotate", tenantID, clientID, ""})
			return &RotateSecretResponse{ClientID: clientID, Name: "app", ClientSecret: "s3"}, nil
		},
	}
	conn := sdkRESTConnection(t, adminSessionIAMServer(t, iamClient, &mockPEPClient{}))
	client := platformv1.NewPlatformIAMServiceClient(conn)
	ctx := context.Background()

	registered, err := client.RegisterApp(ctx, &platformv1.RegisterIAMAppRequest{TenantId: tenant, Name: "app"})
	require.NoError(t, err)
	assert.Equal(t, "c1", registered.GetApp().GetClientId())
	assert.Equal(t, "app", registered.GetApp().GetName())

	listed, err := client.ListApps(ctx, &platformv1.ListIAMAppsRequest{TenantId: tenant})
	require.NoError(t, err)
	require.Len(t, listed.GetApps(), 1)
	assert.Equal(t, "c1", listed.GetApps()[0].GetClientId())
	assert.Equal(t, int64(1), listed.GetTotal())

	// A non-default page reaches the backend as limit and offset.
	_, err = client.ListApps(ctx, &platformv1.ListIAMAppsRequest{
		TenantId:   tenant,
		Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 7},
	})
	require.NoError(t, err)
	assert.Equal(t, int32(7), listLimit)
	assert.Equal(t, int32(7), listOffset)

	got, err := client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: "c1"})
	require.NoError(t, err)
	assert.Equal(t, "c1", got.GetApp().GetClientId())
	assert.Equal(t, tenant, got.GetApp().GetTenantId())

	updated, err := client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{TenantId: tenant, ClientId: "c1", Name: "renamed"})
	require.NoError(t, err)
	assert.Equal(t, "c1", updated.GetApp().GetClientId())
	assert.Equal(t, "renamed", updated.GetApp().GetName())

	deleted, err := client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: "c1"})
	require.NoError(t, err)
	assert.True(t, deleted.GetStatus().GetSuccess())

	rotated, err := client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: "c1"})
	require.NoError(t, err)
	assert.Equal(t, "c1", rotated.GetClientId())
	assert.Equal(t, "app", rotated.GetName())

	assert.Equal(t, []call{
		{"register", tenant, "", "app"},
		{"list", tenant, "", ""},
		{"list", tenant, "", ""},
		{"get", tenant, "c1", ""},
		{"update", tenant, "c1", "renamed"},
		{"delete", tenant, "c1", ""},
		{"rotate", tenant, "c1", ""},
	}, calls)
}

// orderedApps is an upstream app client that keeps its apps in order, so
// the production adapter's paging and conversions can be checked.
type orderedApps struct {
	iamsdk.AppClient
	apps       []iamsdk.Application
	registered *iamsdk.RegisterAppRequest
	updated    *iamsdk.UpdateAppRequest
	updates    int
	deleted    []string
	rotated    []string
}

func (o *orderedApps) List(_ context.Context, _ string) (*iamsdk.ListAppsResponse, error) {
	return &iamsdk.ListAppsResponse{Applications: o.apps, TotalCount: len(o.apps)}, nil
}

func (o *orderedApps) Register(_ context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
	o.registered = req
	return &iamsdk.Application{
		ClientID: "c-new", TenantID: tenantID, Name: req.Name, ClientSecret: "s3cret-new",
		ResourcePrefix: req.ResourcePrefix, ResponseTypes: req.ResponseTypes,
	}, nil
}

func (o *orderedApps) Update(_ context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	o.updated = req
	o.updates++
	return &iamsdk.Application{
		ClientID: clientID, TenantID: tenantID, Name: req.Name,
		ResourcePrefix: req.ResourcePrefix, ResponseTypes: req.ResponseTypes,
	}, nil
}

func (o *orderedApps) Get(_ context.Context, _, clientID string) (*iamsdk.Application, error) {
	for i := range o.apps {
		if o.apps[i].ClientID == clientID {
			return &o.apps[i], nil
		}
	}
	return nil, cov964NotFound{Kind: "app", ID: clientID}
}

func (o *orderedApps) RotateSecret(_ context.Context, _, clientID string) (*iamsdk.RotateSecretResponse, error) {
	o.rotated = append(o.rotated, clientID)
	return &iamsdk.RotateSecretResponse{ClientID: clientID, ClientSecret: "s3"}, nil
}

func (o *orderedApps) Delete(_ context.Context, _, clientID string) error {
	o.deleted = append(o.deleted, clientID)
	return nil
}

// orderedAppsClient is the cov964 upstream client with orderedApps as its
// app client.
type orderedAppsClient struct {
	*cov964Client
	apps *orderedApps
}

func (c *orderedAppsClient) App() iamsdk.AppClient { return c.apps }

func TestAppMethodsOverSDKREST_ProductionAdapter(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	apps := &orderedApps{apps: []iamsdk.Application{
		{ClientID: "c1", TenantID: tenant, Name: "one", ResourcePrefix: "one/", ResponseTypes: []string{"code"}},
		{ClientID: "c2", TenantID: tenant, Name: "two", ResourcePrefix: "two/", ResponseTypes: []string{"code"}},
		{ClientID: "c3", TenantID: tenant, Name: "three", ResourcePrefix: "three/", ResponseTypes: []string{"token"}},
	}}
	adapter := NewQuicBaaSIAMAdapter(&orderedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	conn := sdkRESTConnection(t, adminSessionIAMServer(t, adapter, &mockPEPClient{}))
	client := platformv1.NewPlatformIAMServiceClient(conn)
	ctx := context.Background()

	registered, err := client.RegisterApp(ctx, &platformv1.RegisterIAMAppRequest{
		TenantId: tenant, Name: "docs", ResourcePrefix: "docs/", ResponseTypes: []string{"code"},
	})
	require.NoError(t, err)
	require.NotNil(t, apps.registered)
	assert.Equal(t, "docs/", apps.registered.ResourcePrefix)
	assert.Equal(t, []string{"code"}, apps.registered.ResponseTypes)
	assert.Equal(t, "docs/", registered.GetApp().GetResourcePrefix())
	assert.Equal(t, []string{"code"}, registered.GetApp().GetResponseTypes())

	updated, err := client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{
		TenantId: tenant, ClientId: "c1", Name: "docs", ResourcePrefix: "docs/", ResponseTypes: []string{"code"},
	})
	require.NoError(t, err)
	require.NotNil(t, apps.updated)
	assert.Equal(t, "docs/", apps.updated.ResourcePrefix)
	assert.Equal(t, []string{"code"}, apps.updated.ResponseTypes)
	assert.Equal(t, "docs/", updated.GetApp().GetResourcePrefix())
	assert.Equal(t, []string{"code"}, updated.GetApp().GetResponseTypes())

	listed, err := client.ListApps(ctx, &platformv1.ListIAMAppsRequest{
		TenantId:   tenant,
		Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 2},
	})
	require.NoError(t, err)
	require.Len(t, listed.GetApps(), 1)
	assert.Equal(t, "c3", listed.GetApps()[0].GetClientId())
	assert.Equal(t, "three/", listed.GetApps()[0].GetResourcePrefix())
	assert.Equal(t, []string{"token"}, listed.GetApps()[0].GetResponseTypes())
	assert.Equal(t, int64(3), listed.GetTotal())

	rotated, err := client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: "c1"})
	require.NoError(t, err)
	assert.Equal(t, "c1", rotated.GetClientId())
	assert.Equal(t, "one", rotated.GetName())
	assert.Equal(t, "s3", rotated.GetClientSecret())

	_, err = client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: "c1"})
	require.NoError(t, err)
	assert.Equal(t, []string{"c1"}, apps.deleted)
}

// TestAppMethodsOverSDKREST_ProductionAdapterForeignApp proves the production
// adapter refuses another tenant's app: upstream looks apps up by client ID
// alone, so the adapter checks the fetched app's tenant before it returns,
// updates, deletes or rotates anything (#1957).
func TestAppMethodsOverSDKREST_ProductionAdapterForeignApp(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	apps := &orderedApps{apps: []iamsdk.Application{
		{ClientID: "x9", TenantID: "tenant-b", Name: "theirs"},
	}}
	adapter := NewQuicBaaSIAMAdapter(&orderedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	conn := sdkRESTConnection(t, adminSessionIAMServer(t, adapter, &mockPEPClient{}))
	client := platformv1.NewPlatformIAMServiceClient(conn)
	ctx := context.Background()

	_, err := client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: "x9"})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "get: %v", err)

	_, err = client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{TenantId: tenant, ClientId: "x9", Name: "mine"})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "update: %v", err)

	_, err = client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: "x9"})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "delete: %v", err)

	_, err = client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: "x9"})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "rotate: %v", err)

	assert.Empty(t, apps.deleted)
	assert.Empty(t, apps.rotated)
	assert.Zero(t, apps.updates)
}

// storeMissApps answers an absent client ID with miss, or, when miss is
// nil, with the embedded IAM store's own missing-record error, as the
// pinned embedded QuicBaaS does.
type storeMissApps struct {
	*orderedApps
	miss error
}

func (s storeMissApps) Get(ctx context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
	app, err := s.orderedApps.Get(ctx, tenantID, clientID)
	if err != nil {
		if s.miss != nil {
			return nil, s.miss
		}
		return nil, storeRecordMiss()
	}
	return app, nil
}

// TestAppMethodsOverSDKREST_AbsentAndForeignAppAlike proves a caller cannot
// tell another tenant's application from an absent one: the same client ID
// answers the same public error on every verb before and after its owner
// deletes it, whatever the upstream answers for the miss: the embedded
// store's own diagnostic, the SDK's own NotFound or a gRPC NotFound, each
// with its own text (#3404, #3406).
func TestAppMethodsOverSDKREST_AbsentAndForeignAppAlike(t *testing.T) {
	t.Parallel()
	for name, miss := range map[string]error{
		"store text":     nil,
		"sdk not found":  sdkerrors.NewNotFound("iam.app.get", "no such app"),
		"grpc not found": status.Error(codes.NotFound, "no such app"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			absentAndForeignAppAlike(t, miss)
		})
	}
}

// absentAndForeignAppAlike runs TestAppMethodsOverSDKREST_AbsentAndForeignAppAlike
// with an upstream that answers miss for an absent client ID.
func absentAndForeignAppAlike(t *testing.T, miss error) {
	const tenant = "tenant-a"
	apps := &orderedApps{apps: []iamsdk.Application{
		{ClientID: "x9", TenantID: "tenant-b", Name: "theirs"},
	}}
	adapter := NewQuicBaaSIAMAdapter(&storeMissAppsClient{cov964Client: cov964NewClient(), apps: storeMissApps{orderedApps: apps, miss: miss}})
	conn := sdkRESTConnection(t, adminSessionIAMServer(t, adapter, &mockPEPClient{}))
	client := platformv1.NewPlatformIAMServiceClient(conn)
	ctx := context.Background()

	refusals := func() []*status.Status {
		t.Helper()
		var out []*status.Status
		_, err := client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: "x9"})
		out = append(out, status.Convert(err))
		_, err = client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{TenantId: tenant, ClientId: "x9", Name: "mine"})
		out = append(out, status.Convert(err))
		_, err = client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: "x9"})
		out = append(out, status.Convert(err))
		_, err = client.DeleteApp(ctx, &platformv1.DeleteIAMAppRequest{TenantId: tenant, ClientId: "x9"})
		out = append(out, status.Convert(err))
		return out
	}
	foreign := refusals()
	// The owner deletes the application: the client ID is now absent.
	apps.apps = nil
	absent := refusals()
	for i := range foreign {
		assert.Equal(t, codes.NotFound, foreign[i].Code(), "foreign %d: %v", i, foreign[i].Message())
		assert.Equal(t, foreign[i].Code(), absent[i].Code(), "verb %d", i)
		assert.Equal(t, foreign[i].Message(), absent[i].Message(), "verb %d answers the same text for a foreign and an absent app", i)
		assert.NotContains(t, absent[i].Message(), "iam.kv.get", "verb %d leaks the store diagnostic", i)
		assert.NotContains(t, absent[i].Message(), "no such app", "verb %d leaks the upstream's miss text", i)
	}
	assert.Empty(t, apps.rotated)
	assert.Empty(t, apps.deleted)
}

// storeMissAppsClient is the cov964 upstream client with storeMissApps as
// its app client.
type storeMissAppsClient struct {
	*cov964Client
	apps storeMissApps
}

func (c *storeMissAppsClient) App() iamsdk.AppClient { return c.apps }

// TestQuicBaaSIAMAdapter_GetAppMissIsAppNotFound proves only a confirmed
// explicit NotFound is folded into ErrAppNotFound: the store's uncoded miss
// is the fixed 503 lookup, and any other upstream failure keeps its own
// error (#3404).
func TestQuicBaaSIAMAdapter_GetAppMissIsAppNotFound(t *testing.T) {
	t.Parallel()
	// The store's uncoded missing-record error cannot tell a deleted
	// record from a missing shard: a second list that omits the ID leaves
	// it indeterminate, never a miss (row 8, #3433).
	for _, storeMiss := range []error{storeRecordMiss(), fmt.Errorf("get app: %w", storeRecordMiss())} {
		assert.False(t, confirmedAppMiss(storeMiss), "%v", storeMiss)
		assert.Equal(t, errAppLookupIncomplete{}, appMissErrorOf(storeMiss), "%v", storeMiss)
	}
	for _, miss := range []error{
		status.Error(codes.NotFound, "no such app"),
		sdkerrors.NewNotFound("iam.app.get", "no such app"),
		fmt.Errorf("get app: %w", sdkerrors.NewNotFound("iam.app.get", "no such app")),
	} {
		assert.True(t, confirmedAppMiss(miss), "%v", miss)
	}
	// An explicit failure code decides before any text (#3406).
	for _, other := range []error{
		// No error text decides: the store's text on an untyped error is
		// no miss (#3336).
		errors.New("iam.kv.get: not_found"),
		fmt.Errorf("get app: %w", errors.New("iam.kv.get: not_found")),
		errors.New("iam.kv.get: unavailable"),
		errors.New("rule field not_found"),
		status.Error(codes.Unavailable, "down"),
		status.Error(codes.Unavailable, "lookup failed: iam.kv.get: not_found"),
		status.Error(codes.Unavailable, "iam.kv.get: not_found"),
		sdkerrors.NewUnavailable("iam.app.get", "iam.kv.get: not_found"),
		sdkerrors.Wrap(errors.New("iam.kv.get: not_found"), sdkerrors.CodeUnavailable, "iam.app.get", "lookup failed"),
	} {
		assert.False(t, confirmedAppMiss(other), "%v", other)
	}
}

// TestAppMethodsOverSDKREST_SecretOnlyAtRegister proves the client secret
// is answered once, at register: a backend that returns it again on read or
// update never gets it to the caller (#3404).
func TestAppMethodsOverSDKREST_SecretOnlyAtRegister(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	withSecret := func(tenantID, clientID, name string) *iamsdk.Application {
		return &iamsdk.Application{ClientID: clientID, TenantID: tenantID, Name: name, ClientSecret: "s3cret"}
	}
	iamClient := &mockIAMClient{
		registerAppFn: func(_ context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
			return withSecret(tenantID, "c1", req.Name), nil
		},
		getAppFn: func(_ context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
			return withSecret(tenantID, clientID, "app"), nil
		},
		updateAppFn: func(_ context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
			return withSecret(tenantID, clientID, req.Name), nil
		},
		// A backend that hands back the secrets on a list: the platform
		// still never answers them.
		listAppsFn: func(_ context.Context, tenantID string, _, _ int32) (*ListAppsResponse, error) {
			return &ListAppsResponse{
				PaginatedResponse: PaginatedResponse{Total: 2},
				Apps: []AppResponse{
					{ClientID: "c1", TenantID: tenantID, Name: "app", ClientSecret: "s3cret"},
					{ClientID: "c2", TenantID: tenantID, Name: "other", ClientSecret: "s3cret-2"},
				},
			}, nil
		},
	}
	client := platformv1.NewPlatformIAMServiceClient(sdkRESTConnection(t, adminSessionIAMServer(t, iamClient, &mockPEPClient{})))
	ctx := context.Background()

	registered, err := client.RegisterApp(ctx, &platformv1.RegisterIAMAppRequest{TenantId: tenant, Name: "app"})
	require.NoError(t, err)
	assert.Equal(t, "s3cret", registered.GetApp().GetClientSecret(), "register answers the one-time secret")

	got, err := client.GetApp(ctx, &platformv1.GetIAMAppRequest{TenantId: tenant, ClientId: "c1"})
	require.NoError(t, err)
	assert.Empty(t, got.GetApp().GetClientSecret(), "a read never answers the secret")

	updated, err := client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{TenantId: tenant, ClientId: "c1", Name: "renamed"})
	require.NoError(t, err)
	assert.Equal(t, "renamed", updated.GetApp().GetName())
	assert.Empty(t, updated.GetApp().GetClientSecret(), "an update never answers the secret")

	listed, err := client.ListApps(ctx, &platformv1.ListIAMAppsRequest{TenantId: tenant})
	require.NoError(t, err)
	require.Len(t, listed.GetApps(), 2, "the list answers every application")
	for _, a := range listed.GetApps() {
		assert.NotEmpty(t, a.GetClientId())
		assert.Empty(t, a.GetClientSecret(), "a list never answers the secret of %s", a.GetClientId())
	}
}

// unimplementedApps is the pinned go-quicbaas embedded transport as seen
// through the SDK: it dispatches App Register/Get/List/Delete but answers
// an unknown-method error for Update and RotateSecret.
type unimplementedApps struct {
	*orderedApps
}

func (u *unimplementedApps) Register(_ context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
	u.registered = req
	return &iamsdk.Application{
		ClientID: "c-new", TenantID: tenantID, Name: req.Name,
		ClientSecret: "s3cret", ResourcePrefix: "tenant-a/apps/", ResponseTypes: req.ResponseTypes,
	}, nil
}

func (u *unimplementedApps) Update(context.Context, string, string, *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	return nil, embedded.NewUnknownMethodError("quicbaas.IAM.App", "Update")
}

func (u *unimplementedApps) RotateSecret(context.Context, string, string) (*iamsdk.RotateSecretResponse, error) {
	return nil, embedded.NewUnknownMethodError("quicbaas.IAM.App", "RotateSecret")
}

type unimplementedAppsClient struct {
	*cov964Client
	apps *unimplementedApps
}

func (c *unimplementedAppsClient) App() iamsdk.AppClient { return c.apps }

func TestAppMethodsOverSDKREST_UnimplementedVerbs(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	apps := &unimplementedApps{orderedApps: &orderedApps{apps: []iamsdk.Application{
		{ClientID: "c1", TenantID: tenant, Name: "one", ResourcePrefix: "one/", ResponseTypes: []string{"code"}},
	}}}
	adapter := NewQuicBaaSIAMAdapter(&unimplementedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	server := adminSessionIAMServer(t, adapter, &mockPEPClient{})
	client := platformv1.NewPlatformIAMServiceClient(sdkRESTConnection(t, server))
	ctx := context.Background()

	t.Run("UpdateApp", func(t *testing.T) {
		_, err := client.UpdateApp(ctx, &platformv1.UpdateIAMAppRequest{TenantId: tenant, ClientId: "c1", Name: "docs"})
		require.Error(t, err)
		assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)
	})

	t.Run("RotateAppSecret", func(t *testing.T) {
		_, err := client.RotateAppSecret(ctx, &platformv1.RotateIAMAppSecretRequest{TenantId: tenant, ClientId: "c1"})
		require.Error(t, err)
		assert.Equal(t, codes.Unimplemented, status.Code(err), "rotate: %v", err)
	})

	t.Run("RotateOverHTTPIs501", func(t *testing.T) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			server.URL+"/api/v1/iam/tenants/"+tenant+"/apps/c1/rotate", nil)
		require.NoError(t, err)
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotImplemented, resp.StatusCode)
	})

	t.Run("RegisterKeepsSecretAndPrefix", func(t *testing.T) {
		registered, err := client.RegisterApp(ctx, &platformv1.RegisterIAMAppRequest{
			TenantId: tenant, Name: "docs", ResourcePrefix: "tenant-a/apps/", ResponseTypes: []string{"code"},
		})
		require.NoError(t, err)
		assert.Equal(t, "s3cret", registered.GetApp().GetClientSecret())
		assert.Equal(t, "tenant-a/apps/", registered.GetApp().GetResourcePrefix())
	})
}

// lossyApps mimics the pinned embedded converter (sdkAppFromInternal): the
// app is created upstream, but the result loses the client secret and/or
// the resource prefix. The adapter keeps the created app (Delete, recorded
// by the embedded orderedApps, is never called); the loss is UPSTREAM in
// go-quicbaas sdkAppFromInternal.
type lossyApps struct {
	*orderedApps
	dropSecret bool
	dropPrefix bool
}

func (l *lossyApps) Register(_ context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
	l.registered = req
	app := &iamsdk.Application{
		ClientID: "c-new", TenantID: tenantID, Name: req.Name,
		ClientSecret: "s3cret", ResourcePrefix: req.ResourcePrefix, ResponseTypes: req.ResponseTypes,
	}
	if l.dropSecret {
		app.ClientSecret = ""
	}
	if l.dropPrefix {
		app.ResourcePrefix = ""
	}
	return app, nil
}

type lossyAppsClient struct {
	*cov964Client
	apps *lossyApps
}

func (c *lossyAppsClient) App() iamsdk.AppClient { return c.apps }

func TestRegisterAppOverSDKREST_KeepsTheCreatedApp(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	cases := []struct {
		name       string
		dropSecret bool
		dropPrefix bool
	}{
		{name: "secret dropped", dropSecret: true},
		{name: "prefix dropped", dropPrefix: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			apps := &lossyApps{orderedApps: &orderedApps{}, dropSecret: tc.dropSecret, dropPrefix: tc.dropPrefix}
			adapter := NewQuicBaaSIAMAdapter(&lossyAppsClient{cov964Client: cov964NewClient(), apps: apps})
			server := adminSessionIAMServer(t, adapter, &mockPEPClient{})
			client := platformv1.NewPlatformIAMServiceClient(sdkRESTConnection(t, server))

			registered, err := client.RegisterApp(context.Background(), &platformv1.RegisterIAMAppRequest{
				TenantId: tenant, Name: "docs", ResourcePrefix: "tenant-a/apps/", ResponseTypes: []string{"code"},
			})
			require.NoError(t, err)
			assert.Equal(t, "c-new", registered.GetApp().GetClientId())
			assert.Empty(t, apps.deleted, "a created app must never be rolled back")
		})
	}
}

// TestListAppsOverSDKREST_StablePagesWhateverTheUpstreamOrder proves offset
// pages are cut from a ClientID-sorted copy: the pinned upstream returns apps
// in map order, so unsorted pages could repeat or skip apps (#1963).
func TestListAppsOverSDKREST_StablePagesWhateverTheUpstreamOrder(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	app := func(id string) iamsdk.Application {
		return iamsdk.Application{ClientID: id, TenantID: tenant, Name: id, ResourcePrefix: id + "/", ResponseTypes: []string{"code"}}
	}
	shuffled := []iamsdk.Application{app("c3"), app("c1"), app("c5"), app("c2"), app("c4")}
	reversed := []iamsdk.Application{app("c5"), app("c4"), app("c3"), app("c2"), app("c1")}
	apps := &orderedApps{}
	adapter := NewQuicBaaSIAMAdapter(&orderedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	client := platformv1.NewPlatformIAMServiceClient(sdkRESTConnection(t, adminSessionIAMServer(t, adapter, &mockPEPClient{})))
	ctx := context.Background()

	want := [][]string{{"c1", "c2"}, {"c3", "c4"}, {"c5"}}
	for name, upstream := range map[string][]iamsdk.Application{"shuffled": shuffled, "reversed": reversed} {
		apps.apps = upstream
		for i, page := range want {
			listed, err := client.ListApps(ctx, &platformv1.ListIAMAppsRequest{
				TenantId:   tenant,
				Pagination: &platformv1.PaginationRequest{Page: uint32(i + 1), PageSize: 2},
			})
			require.NoError(t, err, "%s page %d", name, i+1)
			got := make([]string, 0, len(listed.GetApps()))
			for _, a := range listed.GetApps() {
				got = append(got, a.GetClientId())
			}
			assert.Equal(t, page, got, "%s page %d", name, i+1)
			assert.Equal(t, int64(5), listed.GetTotal(), "%s page %d", name, i+1)
		}
	}
}

// TestErrAppOperationUnsupported_UpdateAndRotate proves the verbs the pinned
// embedded transport does not dispatch answer a typed error, never a success.
func TestErrAppOperationUnsupported_UpdateAndRotate(t *testing.T) {
	t.Parallel()
	apps := &unimplementedApps{orderedApps: &orderedApps{apps: []iamsdk.Application{
		{ClientID: "c1", TenantID: "tenant-a", Name: "one", ResourcePrefix: "one/", ResponseTypes: []string{"code"}},
	}}}
	adapter := NewQuicBaaSIAMAdapter(&unimplementedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	ctx := context.Background()

	_, err := adapter.UpdateApp(ctx, "tenant-a", "c1", &iamsdk.UpdateAppRequest{Name: "x"})
	var unsupported ErrAppOperationUnsupported
	require.True(t, errors.As(err, &unsupported), "update: %v", err)
	assert.Equal(t, "app update", unsupported.Op)
	assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)

	_, err = adapter.RotateAppSecret(ctx, "tenant-a", "c1")
	unsupported = ErrAppOperationUnsupported{}
	require.True(t, errors.As(err, &unsupported), "rotate: %v", err)
	assert.Equal(t, "app secret rotation", unsupported.Op)
	assert.Equal(t, codes.Unimplemented, status.Code(err), "rotate: %v", err)

	assert.Zero(t, apps.updates)
}
