package iam

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// The tests in this file assert docs/plans/3336.md's outcome table, one case
// per row and route, each on the whole status and body the real response
// writer answers.

// outcomePage is one answer of the fake's App().List.
type outcomePage struct {
	apps  []iamsdk.Application
	total int
	err   error
	isNil bool
}

// outcomeApps is an application client whose List answers pages in turn
// (the last one repeats) and whose Get and mutations answer as set. It
// counts the Get and mutation calls, so a test proves which ran.
type outcomeApps struct {
	iamsdk.AppClient
	pages  []outcomePage
	lists  int
	app    *iamsdk.Application
	getErr error
	mutErr error
	gets   int
	muts   int
}

func (o *outcomeApps) List(context.Context, string) (*iamsdk.ListAppsResponse, error) {
	page := o.pages[min(o.lists, len(o.pages)-1)]
	o.lists++
	if page.err != nil {
		return nil, page.err
	}
	if page.isNil {
		return nil, nil
	}
	return &iamsdk.ListAppsResponse{Applications: page.apps, TotalCount: page.total}, nil
}

func (o *outcomeApps) Get(_ context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
	o.gets++
	if o.getErr != nil {
		return nil, o.getErr
	}
	if o.app != nil {
		return o.app, nil
	}
	return &iamsdk.Application{ClientID: clientID, TenantID: tenantID, Name: "docs"}, nil
}

func (o *outcomeApps) Update(_ context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	o.muts++
	if o.mutErr != nil {
		return nil, o.mutErr
	}
	return &iamsdk.Application{ClientID: clientID, TenantID: tenantID, Name: req.Name}, nil
}

func (o *outcomeApps) Delete(context.Context, string, string) error {
	o.muts++
	return o.mutErr
}

func (o *outcomeApps) RotateSecret(_ context.Context, _, clientID string) (*iamsdk.RotateSecretResponse, error) {
	o.muts++
	if o.mutErr != nil {
		return nil, o.mutErr
	}
	return &iamsdk.RotateSecretResponse{ClientID: clientID, ClientSecret: "new-secret"}, nil
}

// outcomeClient is the cov964 upstream client with outcomeApps as its app
// client.
type outcomeClient struct {
	*cov964Client
	apps *outcomeApps
}

func (c *outcomeClient) App() iamsdk.AppClient { return c.apps }

// appRoutes are the four application routes and the operation name their
// fixed failure bodies carry.
var appRoutes = map[string]string{
	"get":    appOpGet,
	"update": appOpUpdate,
	"delete": appOpDelete,
	"rotate": appOpRotate,
}

// mutationRoutes are the routes that run a mutation after GetApp.
var mutationRoutes = []string{"update", "delete", "rotate"}

// serveApp answers route on tenant-a's clientID over apps through the
// production adapter and the real response writer.
func serveApp(t *testing.T, route, clientID string, apps *outcomeApps) *httptest.ResponseRecorder {
	t.Helper()
	adapter := NewQuicBaaSIAMAdapter(&outcomeClient{cov964Client: cov964NewClient(), apps: apps})
	handlers := NewIAMHandlers(newTestLogger(), adapter, &mockPEPClient{}, response.NewResponseWriter(newTestLogger(), nil))
	vars := map[string]string{"tenant": "tenant-a", "id": clientID}
	path := "/api/v1/iam/tenants/tenant-a/apps/" + clientID
	rec := httptest.NewRecorder()
	switch route {
	case "get":
		handlers.GetApp(rec, createRequestWithVars(http.MethodGet, path, nil, vars))
	case "update":
		handlers.UpdateApp(rec, createRequestWithVars(http.MethodPut, path, map[string]any{"name": "docs-v2"}, vars))
	case "delete":
		handlers.DeleteApp(rec, createRequestWithVars(http.MethodDelete, path, nil, vars))
	case "rotate":
		handlers.RotateAppSecret(rec, createRequestWithVars(http.MethodPost, path+"/rotate", nil, vars))
	case "list":
		handlers.ListApps(rec, createRequestWithVars(http.MethodGet, "/api/v1/iam/tenants/tenant-a/apps", nil, map[string]string{"tenant": "tenant-a"}))
	default:
		t.Fatalf("unknown route %q", route)
	}
	return rec
}

// assertReply asserts rec's whole reply: the status and the error envelope
// carrying exactly text, with no other field set.
func assertReply(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, text string, msg ...any) {
	t.Helper()
	require.Equal(t, wantStatus, rec.Code, msg...)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), msg...)
	assert.Equal(t, map[string]any{
		"code":    float64(wantStatus),
		"error":   text,
		"success": false,
		"payload": nil,
	}, body, msg...)
}

// listing answers one complete page holding apps.
func listing(apps ...iamsdk.Application) []outcomePage {
	return []outcomePage{{apps: apps, total: len(apps)}}
}

var (
	ownC1     = iamsdk.Application{ClientID: "c1", TenantID: "tenant-a"}
	ownC2     = iamsdk.Application{ClientID: "c2", TenantID: "tenant-a"}
	foreignC1 = iamsdk.Application{ClientID: "c1", TenantID: "tenant-b", Name: "secret-name"}
)

var appMissText = ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}.Error()

// TestAppOutcome_Rows1And2_AbsentAndForeignAreByteEqual: an ID the
// tenant's complete list does not hold is the 404 built from the request,
// with no Get and no mutation; another tenant's ID answers byte-equal, with
// no Get either, as does a listed ID whose Get answers another tenant's app.
func TestAppOutcome_Rows1And2_AbsentAndForeignAreByteEqual(t *testing.T) {
	t.Parallel()
	for route := range appRoutes {
		// The backend answers NotFound for an absent record and
		// PermissionDenied for another tenant's: no Get runs for either,
		// so neither answer can tell them apart (rules 1 and 2).
		absent := &outcomeApps{pages: listing(ownC2), getErr: sdkerrors.NewNotFound("iam.app.get", "c1 not found")}
		absentRec := serveApp(t, route, "c1", absent)
		assertReply(t, absentRec, http.StatusNotFound, appMissText, route)
		assert.Zero(t, absent.gets, "%s: no Get runs for an ID the list does not hold", route)
		assert.Equal(t, 1, absent.lists, route)
		assert.Zero(t, absent.muts, route)

		foreign := &outcomeApps{pages: listing(ownC2, foreignC1), app: &foreignC1, getErr: status.Error(codes.PermissionDenied, "c1 belongs to tenant-b")}
		foreignRec := serveApp(t, route, "c1", foreign)
		assert.Zero(t, foreign.gets, "%s: no Get runs for a foreign ID", route)
		assert.Equal(t, 1, foreign.lists, route)
		assert.Zero(t, foreign.muts, route)

		// Second guard: the list holds c1, Get answers another tenant's.
		guarded := &outcomeApps{pages: listing(ownC1), app: &foreignC1}
		guardedRec := serveApp(t, route, "c1", guarded)
		assert.Equal(t, 1, guarded.gets, route)
		assert.Zero(t, guarded.muts, route)

		for name, rec := range map[string]*httptest.ResponseRecorder{"foreign": foreignRec, "guarded": guardedRec} {
			assert.Equal(t, absentRec.Code, rec.Code, "%s %s", route, name)
			assert.Equal(t, absentRec.Header(), rec.Header(), "%s %s", route, name)
			assert.Equal(t, absentRec.Body.Bytes(), rec.Body.Bytes(), "%s %s", route, name)
		}
	}
}

// TestAppOutcome_ListOmissionAnswersAbsent: an ID the tenant's complete
// list does not hold, and that does not name the tenant itself (row 13), is
// the 404 of row 1 with no Get, whatever the backend holds or answers under
// it (rules 1 and 2).
func TestAppOutcome_ListOmissionAnswersAbsent(t *testing.T) {
	t.Parallel()
	for route := range appRoutes {
		absentRec := serveApp(t, route, "c1", &outcomeApps{pages: listing(ownC2), getErr: sdkerrors.NewNotFound("iam.app.get", "c1 not found")})
		for name, apps := range map[string]*outcomeApps{
			"skipped": {pages: listing(ownC2)},
			"down":    {pages: listing(ownC2), getErr: status.Error(codes.Unavailable, "shard 7 down")},
		} {
			rec := serveApp(t, route, "c1", apps)
			assertReply(t, rec, http.StatusNotFound, appMissText, "%s %s", route, name)
			assert.Equal(t, absentRec.Body.Bytes(), rec.Body.Bytes(), "%s %s", route, name)
			assert.Zero(t, apps.gets+apps.muts, "%s %s", route, name)
		}
	}
}

// ownMinted is a client ID the backend minted for tenant-a, and
// foreignMinted one it minted for tenant-b.
const (
	ownMinted     = "app_tenant-a_0a1b2c"
	foreignMinted = "app_tenant-b_0a1b2c"
)

// TestAppOutcome_Row13_SkippedRecordIsNotAbsent: the pinned List skips a
// record it cannot read and still counts as complete. An omitted ID that
// names the caller's tenant is read directly, so a failed read answers its
// own failure and only the record's own miss is the 404 (#3435).
// tenantBoundApps is outcomeApps recording the tenant each Get's context is
// bound to: go-quicbaas refuses a Get whose context names another tenant.
type tenantBoundApps struct {
	*outcomeApps
	bound []string
}

func (b *tenantBoundApps) Get(ctx context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
	tenant, _ := tenantctx.Lookup(ctx)
	b.bound = append(b.bound, tenant)
	return b.outcomeApps.Get(ctx, tenantID, clientID)
}

// tenantBoundClient is the cov964 upstream client with tenantBoundApps as
// its app client.
type tenantBoundClient struct {
	*cov964Client
	apps *tenantBoundApps
}

func (c *tenantBoundClient) App() iamsdk.AppClient { return c.apps }

// TestGetApp_BindsTheTenant: the Get of a listed application, and the direct
// one of an application the list skipped, both run bound to the request's
// tenant, whether the caller's context carries no tenant or the system one.
func TestGetApp_BindsTheTenant(t *testing.T) {
	t.Parallel()
	listed := iamsdk.Application{ClientID: ownMinted, TenantID: "tenant-a"}
	for name, pages := range map[string][]outcomePage{"listed": listing(listed), "skipped": listing(ownC2)} {
		for caller, ctx := range map[string]context.Context{
			"unbound": context.Background(),
			"system":  tenantctx.WithTenant(context.Background(), tenantctx.SystemTenantID),
		} {
			apps := &tenantBoundApps{outcomeApps: &outcomeApps{pages: pages}}
			adapter := NewQuicBaaSIAMAdapter(&tenantBoundClient{cov964Client: cov964NewClient(), apps: apps})
			app, err := adapter.GetApp(ctx, "tenant-a", ownMinted)
			require.NoError(t, err, "%s %s", name, caller)
			assert.Equal(t, ownMinted, app.ClientID, "%s %s", name, caller)
			assert.Equal(t, []string{"tenant-a"}, apps.bound, "%s %s", name, caller)
		}
	}
}

func TestAppOutcome_Row13_SkippedRecordIsNotAbsent(t *testing.T) {
	t.Parallel()
	missText := ErrAppNotFound{TenantID: "tenant-a", AppID: ownMinted}.Error()
	for route, op := range appRoutes {
		for name, tc := range map[string]struct {
			getErr error
			status int
			text   string
		}{
			"sdk miss":           {sdkerrors.NewNotFound("iam.app.get", "gone"), http.StatusNotFound, missText},
			"grpc miss":          {status.Error(codes.NotFound, "gone"), http.StatusNotFound, missText},
			"store miss":         {storeRecordMiss(), http.StatusNotFound, missText},
			"store shard miss":   {storeShardMiss(&testShardNotFound{ShardID: 7}), http.StatusServiceUnavailable, errAppLookupIncomplete{}.Error()},
			"store unavailable":  {&quicbaassdk.DatabaseError{Code: quicbaassdk.ErrUnavailable, Op: "iam.kv.get"}, http.StatusServiceUnavailable, appBackendUnavailableText},
			"store timeout":      {&quicbaassdk.DatabaseError{Code: quicbaassdk.ErrTimeout, Op: "iam.kv.get"}, http.StatusGatewayTimeout, op + " failed"},
			"unreadable record":  {&quicbaassdk.DatabaseError{Code: quicbaassdk.ErrInternal, Op: "iam.app.get"}, http.StatusInternalServerError, op + " failed"},
			"grpc unavailable":   {status.Error(codes.Unavailable, "shard 7 down"), http.StatusServiceUnavailable, appBackendUnavailableText},
			"uncoded, miss text": {errors.New("iam.kv.get: not_found"), http.StatusInternalServerError, op + " failed"},
		} {
			apps := &outcomeApps{pages: listing(ownC2), getErr: tc.getErr}
			assertReply(t, serveApp(t, route, ownMinted, apps), tc.status, tc.text, "%s %s", route, name)
			assert.Equal(t, 1, apps.gets, "%s %s", route, name)
			assert.Zero(t, apps.muts, "%s %s: no mutation follows a failed lookup", route, name)
		}

		// The record reads after all: the route serves it.
		served := &outcomeApps{pages: listing(ownC2)}
		rec := serveApp(t, route, ownMinted, served)
		assert.Less(t, rec.Code, http.StatusBadRequest, "%s: %s", route, rec.Body.String())
		assert.Equal(t, 1, served.gets, route)

		// A record under the ID that names another tenant is the 404.
		guarded := &outcomeApps{pages: listing(ownC2), app: &iamsdk.Application{ClientID: ownMinted, TenantID: "tenant-b"}}
		assertReply(t, serveApp(t, route, ownMinted, guarded), http.StatusNotFound, missText, route)
		assert.Zero(t, guarded.muts, route)
	}
}

// TestAppOutcome_Row13_ForeignMintedIDIsNeverRead: an ID minted for another
// tenant is the 404 with no Get, whether its record reads, fails or is
// absent, so nothing tells a foreign ID from an absent one.
func TestAppOutcome_Row13_ForeignMintedIDIsNeverRead(t *testing.T) {
	t.Parallel()
	missText := ErrAppNotFound{TenantID: "tenant-a", AppID: foreignMinted}.Error()
	for route := range appRoutes {
		for name, getErr := range map[string]error{
			"held":   nil,
			"absent": storeRecordMiss(),
			"down":   status.Error(codes.Unavailable, "shard 7 down"),
		} {
			apps := &outcomeApps{pages: listing(ownC2), getErr: getErr}
			assertReply(t, serveApp(t, route, foreignMinted, apps), http.StatusNotFound, missText, "%s %s", route, name)
			assert.Zero(t, apps.gets+apps.muts, "%s %s", route, name)
		}
	}
}

// TestAppOutcome_Row3_UnknownTenant: the list's explicit NotFound is the
// tenant's 404 built from the request, on every route and on the list.
func TestAppOutcome_Row3_UnknownTenant(t *testing.T) {
	t.Parallel()
	want := ErrTenantNotFound{TenantID: "tenant-a"}.Error()
	for name, listErr := range map[string]error{
		"sdk":  sdkerrors.NewNotFound("iam.app.list", "tenant gone: tenant-a-internal"),
		"grpc": status.Error(codes.NotFound, "tenant gone: tenant-a-internal"),
	} {
		for _, route := range []string{"get", "update", "delete", "rotate", "list"} {
			apps := &outcomeApps{pages: []outcomePage{{err: listErr}}}
			assertReply(t, serveApp(t, route, "c1", apps), http.StatusNotFound, want, "%s %s", name, route)
			assert.Zero(t, apps.gets+apps.muts, "%s %s", name, route)
		}
	}
}

// TestAppOutcome_Row4_StoreUnreachable: the list, Get or the mutation
// answering the backend unavailable is the fixed 503; a backend that names
// the service not configured keeps the SERVICE_NOT_CONFIGURED discriminator.
func TestAppOutcome_Row4_StoreUnreachable(t *testing.T) {
	t.Parallel()
	unavailable := map[string]error{
		"grpc unavailable":    status.Error(codes.Unavailable, "shard 7 down"),
		"sdk unavailable":     sdkerrors.NewUnavailable("iam.app", "shard 7 down"),
		"sdk sealed":          sdkerrors.New(sdkerrors.CodeSealed, "iam.app", "shard 7 down"),
		"sdk not initialized": sdkerrors.New(sdkerrors.CodeNotInitialized, "iam.app", "shard 7 down"),
	}
	for name, cause := range unavailable {
		for _, route := range []string{"get", "update", "delete", "rotate", "list"} {
			rec := serveApp(t, route, "c1", &outcomeApps{pages: []outcomePage{{err: cause}}})
			assertReply(t, rec, http.StatusServiceUnavailable, appBackendUnavailableText, "list %s %s", name, route)
		}
		get := &outcomeApps{pages: listing(ownC1), getErr: cause}
		assertReply(t, serveApp(t, "get", "c1", get), http.StatusServiceUnavailable, appBackendUnavailableText, "get %s", name)
		for _, route := range mutationRoutes {
			mut := &outcomeApps{pages: listing(ownC1), mutErr: cause}
			assertReply(t, serveApp(t, route, "c1", mut), http.StatusServiceUnavailable, appBackendUnavailableText, "%s %s", route, name)
			assert.Equal(t, 1, mut.muts, "%s %s", route, name)
		}
	}
	bare := embedded.NewServiceNotConfiguredError("iam")
	// An SDK Unavailable wrapping the embedded cause, or a gRPC status that
	// carries the SERVICE_NOT_CONFIGURED ErrorInfo, keeps the discriminator
	// as the bare cause does (#3416).
	wrapped := &sdkerrors.QBError{Code: sdkerrors.CodeUnavailable, Op: "iam.app", Message: "iam down", Err: bare}
	info, err := status.New(codes.Unavailable, "iam not configured").WithDetails(&errdetails.ErrorInfo{
		Reason:   response.ReasonServiceNotConfigured,
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{"service": "iam"},
	})
	require.NoError(t, err)
	wrappedStatus := &sdkerrors.QBError{Code: sdkerrors.CodeUnavailable, Op: "iam.app", Message: "iam down", Err: info.Err()}
	cases := map[string]*outcomeApps{}
	for causeName, notConfigured := range map[string]error{"bare": bare, "sdk wrapped": wrapped, "sdk wrapped status": wrappedStatus} {
		cases["list "+causeName] = &outcomeApps{pages: []outcomePage{{err: notConfigured}}}
		cases["get "+causeName] = &outcomeApps{pages: listing(ownC1), getErr: notConfigured}
		for _, route := range mutationRoutes {
			cases[route+" "+causeName] = &outcomeApps{pages: listing(ownC1), mutErr: notConfigured}
		}
	}
	for name, apps := range cases {
		route, _, _ := strings.Cut(name, " ")
		if route == "list" {
			route = "get"
		}
		rec := serveApp(t, route, "c1", apps)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, name)
		var body response.ServiceUnavailableResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), name)
		assert.Equal(t, response.NewServiceUnavailableResponse("iam", appBackendUnavailableText), body, name)
	}
	// An Unavailable that carries the SERVICE_NOT_CONFIGURED reason and
	// domain with no service in its metadata keeps the reason, direct and
	// SDK-wrapped: it is never read as a transient outage.
	unnamed, err := status.New(codes.Unavailable, "not configured").WithDetails(&errdetails.ErrorInfo{
		Reason: response.ReasonServiceNotConfigured,
		Domain: response.ErrorInfoDomain,
	})
	require.NoError(t, err)
	unnamedWrapped := &sdkerrors.QBError{Code: sdkerrors.CodeUnavailable, Op: "iam.app", Message: "iam down", Err: unnamed.Err()}
	for causeName, cause := range map[string]error{"direct": unnamed.Err(), "sdk wrapped": unnamedWrapped} {
		unnamedCases := map[string]*outcomeApps{
			"list": {pages: []outcomePage{{err: cause}}},
			"get":  {pages: listing(ownC1), getErr: cause},
		}
		for _, route := range mutationRoutes {
			unnamedCases[route] = &outcomeApps{pages: listing(ownC1), mutErr: cause}
		}
		for name, apps := range unnamedCases {
			route := name
			if route == "list" {
				route = "get"
			}
			rec := serveApp(t, route, "c1", apps)
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s %s", causeName, name)
			var body response.ServiceUnavailableResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "%s %s", causeName, name)
			assert.Equal(t, response.NewServiceUnavailableResponse("", appBackendUnavailableText), body, "%s %s", causeName, name)
		}
	}
}

// TestAppOutcome_Rows5And6_ListFailed: any other explicit code on the list
// keeps its status under the fixed list body (row 5); an uncoded failure or
// the store's missing index record is the fixed 500 (row 6). GetApp and
// ListApps answer alike.
func TestAppOutcome_Rows5And6_ListFailed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"grpc permission denied": {status.Error(codes.PermissionDenied, "raft says no"), http.StatusForbidden},
		"sdk timeout":            {sdkerrors.New(sdkerrors.CodeTimeout, "iam.app.list", "slow shard"), http.StatusGatewayTimeout},
		"sdk connection":         {sdkerrors.New(sdkerrors.CodeConnection, "iam.app.list", "reset"), http.StatusServiceUnavailable},
		"grpc unimplemented":     {status.Error(codes.Unimplemented, "no list"), http.StatusNotImplemented},
		"uncoded":                {errors.New("invalid shard map: not found"), http.StatusInternalServerError},
		"store index record":     {&quicbaassdk.DatabaseError{Code: quicbaassdk.ErrNotFound, Op: "iam.kv.get"}, http.StatusInternalServerError},
	} {
		for _, route := range []string{"get", "update", "delete", "rotate", "list"} {
			apps := &outcomeApps{pages: []outcomePage{{err: tc.err}}}
			assertReply(t, serveApp(t, route, "c1", apps), tc.status, appListFailedText, "%s %s", name, route)
			assert.Zero(t, apps.gets+apps.muts, "%s %s", name, route)
		}
	}
}

// TestAppOutcome_Row7_ListReadToItsEnd: the tenant's list is read once
// against its TotalCount (rule 1). The pinned List takes no cursor, so two
// calls are two answers, never pages of one snapshot (#3433): an ID listed
// in the answer proceeds; an answer short of its total, nil or failed after
// a held ID is the fixed 503 with no Get, and the list is never called
// again to make up the count.
func TestAppOutcome_Row7_ListReadToItsEnd(t *testing.T) {
	t.Parallel()
	ownC3 := iamsdk.Application{ClientID: "c3", TenantID: "tenant-a"}
	page := func(total int, apps ...iamsdk.Application) outcomePage {
		return outcomePage{apps: apps, total: total}
	}
	for route := range appRoutes {
		// An ID listed in the answer proceeds, even a short one.
		held := &outcomeApps{pages: []outcomePage{page(2, ownC1)}}
		rec := serveApp(t, route, "c1", held)
		assert.Less(t, rec.Code, 300, route)
		assert.Equal(t, 1, held.lists, route)
		assert.Equal(t, 1, held.gets, route)

		// An answer that reaches its total without the ID: absent (row 1).
		absent := &outcomeApps{pages: []outcomePage{page(2, ownC2, ownC3)}}
		assertReply(t, serveApp(t, route, "c1", absent), http.StatusNotFound, appMissText, route)
		assert.Zero(t, absent.gets+absent.muts, route)
		assert.Equal(t, 1, absent.lists, route)

		for name, pages := range map[string][]outcomePage{
			// A capped answer short of its total: the owned ID a later
			// call would return is never read as absent, and IDs of two
			// answers never add up to a total (#3433).
			"short":            {page(2, ownC2), page(2, ownC1)},
			"short then total": {page(2, ownC2), page(2, ownC3)},
			"membership moves": {page(3, ownC2), page(2, ownC3), page(2, ownC1)},
			"nil first":        {{isNil: true}},
		} {
			apps := &outcomeApps{pages: pages}
			assertReply(t, serveApp(t, route, "c1", apps), http.StatusServiceUnavailable, appLookupUnconfirmedText, "%s %s", route, name)
			assert.Zero(t, apps.gets+apps.muts, "%s %s", route, name)
			assert.Equal(t, 1, apps.lists, "%s %s", route, name)
		}
	}
}

// TestAppOutcome_Row8_ConcurrentDelete: a listed ID whose Get or mutation
// answers an explicit NotFound is decided by a second list: gone from a
// complete one is the 404 of row 1, byte-equal; still listed the fixed 500;
// a second list not read to its end the fixed 503. The store's uncoded
// missing-record error is decided the same way.
func TestAppOutcome_Row8_ConcurrentDelete(t *testing.T) {
	t.Parallel()
	misses := map[string]error{
		"sdk not found":  sdkerrors.NewNotFound("iam.app", "c1 gone from shard 7"),
		"grpc not found": status.Error(codes.NotFound, "c1 gone from shard 7"),
	}
	absentRec := serveApp(t, "get", "c1", &outcomeApps{pages: listing(ownC2), getErr: sdkerrors.NewNotFound("iam.app.get", "c1 not found")})
	for name, miss := range misses {
		for route := range appRoutes {
			fake := func(pages []outcomePage) *outcomeApps {
				apps := &outcomeApps{pages: pages}
				if route == "get" {
					apps.getErr = miss
				} else {
					apps.mutErr = miss
				}
				return apps
			}
			gone := fake([]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {apps: nil, total: 0}})
			rec := serveApp(t, route, "c1", gone)
			assertReply(t, rec, http.StatusNotFound, appMissText, "%s %s", name, route)
			assert.Equal(t, absentRec.Header(), rec.Header(), "%s %s", name, route)
			assert.Equal(t, absentRec.Body.Bytes(), rec.Body.Bytes(), "%s %s", name, route)
			assert.Equal(t, 1, gone.gets, "%s %s: Get is reached", name, route)
			assert.Equal(t, 2, gone.lists, "%s %s", name, route)

			still := fake(listing(ownC1))
			assertReply(t, serveApp(t, route, "c1", still), http.StatusInternalServerError, appLookupUnconfirmedText, "%s %s", name, route)

			unread := fake([]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {err: status.Error(codes.Unavailable, "down")}})
			assertReply(t, serveApp(t, route, "c1", unread), http.StatusServiceUnavailable, appLookupUnconfirmedText, "%s %s", name, route)

			// A second list short of its total cannot confirm the miss:
			// 503, and no third call makes up the count (#3433).
			short := fake([]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {apps: []iamsdk.Application{ownC2}, total: 2}})
			assertReply(t, serveApp(t, route, "c1", short), http.StatusServiceUnavailable, appLookupUnconfirmedText, "%s %s", name, route)
			assert.Equal(t, 2, short.lists, "%s %s", name, route)
		}
	}
	// The store's uncoded missing-record error after the list held the ID
	// cannot tell a deleted record from a missing shard, and the second
	// list skips a record it cannot read (#3433): a held ID, a store miss
	// and a second list that omits the ID is the fixed 503, never a 404;
	// still listed the fixed 500; a second list not read to its end, or
	// failed, the fixed 503.
	for route := range appRoutes {
		for name, tc := range map[string]struct {
			pages  []outcomePage
			status int
			text   string
		}{
			"omitted":             {[]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {apps: nil, total: 0}}, http.StatusServiceUnavailable, appLookupUnconfirmedText},
			"omitted with others": {[]outcomePage{{apps: []iamsdk.Application{ownC1, ownC2}, total: 2}, {apps: []iamsdk.Application{ownC2}, total: 1}}, http.StatusServiceUnavailable, appLookupUnconfirmedText},
			"failed":              {[]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {err: status.Error(codes.PermissionDenied, "no")}}, http.StatusServiceUnavailable, appLookupUnconfirmedText},
			"still":               {listing(ownC1), http.StatusInternalServerError, appLookupUnconfirmedText},
			"unread":              {[]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {err: status.Error(codes.Unavailable, "down")}}, http.StatusServiceUnavailable, appLookupUnconfirmedText},
			"short":               {[]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {apps: []iamsdk.Application{ownC2}, total: 2}}, http.StatusServiceUnavailable, appLookupUnconfirmedText},
		} {
			apps := &outcomeApps{pages: tc.pages}
			if route == "get" {
				apps.getErr = storeRecordMiss()
			} else {
				apps.mutErr = storeRecordMiss()
			}
			rec := serveApp(t, route, "c1", apps)
			assertReply(t, rec, tc.status, tc.text, "store miss %s %s", name, route)
			if tc.status == http.StatusNotFound {
				assert.Equal(t, absentRec.Header(), rec.Header(), "store miss %s %s", name, route)
				assert.Equal(t, absentRec.Body.Bytes(), rec.Body.Bytes(), "store miss %s %s", name, route)
			}
			assert.Equal(t, 1, apps.gets, "store miss %s %s: Get is reached", name, route)
		}
	}
}

// TestAppOutcome_Rows9And10_RefusedVerb: Update and RotateSecret refused by
// type or code are the fixed 501, the same whole reply for every ID; a
// refusal only in words is no refusal (the text match is gone).
func TestAppOutcome_Rows9And10_RefusedVerb(t *testing.T) {
	t.Parallel()
	refusals := map[string]error{
		"sdk unimplemented":  sdkerrors.New(sdkerrors.CodeUnimplemented, "iam.app", "no verb for c1"),
		"grpc unimplemented": status.Error(codes.Unimplemented, "no verb for c1"),
		"unknown method":     embedded.NewUnknownMethodError("iam.AppService", "RotateSecret"),
	}
	for name, refusal := range refusals {
		for _, route := range []string{"update", "rotate"} {
			want := appRoutes[route] + " is not supported by the IAM backend"
			var first *httptest.ResponseRecorder
			for _, id := range []string{"c1", "c9"} {
				apps := &outcomeApps{pages: listing(iamsdk.Application{ClientID: id, TenantID: "tenant-a"}), mutErr: refusal}
				rec := serveApp(t, route, id, apps)
				assertReply(t, rec, http.StatusNotImplemented, want, "%s %s %s", name, route, id)
				assert.NotContains(t, rec.Body.String(), "new-secret", "%s %s", name, route)
				if first == nil {
					first = rec
					continue
				}
				assert.Equal(t, first.Header(), rec.Header(), "%s %s", name, route)
				assert.Equal(t, first.Body.Bytes(), rec.Body.Bytes(), "%s %s", name, route)
			}
		}
	}
	for _, text := range []string{"unknown method", "not implemented", "unimplemented"} {
		for _, route := range []string{"update", "rotate"} {
			apps := &outcomeApps{pages: listing(ownC1), mutErr: errors.New(text)}
			assertReply(t, serveApp(t, route, "c1", apps), http.StatusInternalServerError, appRoutes[route]+" failed", "%s %s", text, route)
		}
	}
}

// TestAppOutcome_Rows11And12_OtherFailures: any other explicit code on Get
// or a mutation keeps its status under "<operation> failed"; an uncoded
// failure is that body's 500.
func TestAppOutcome_Rows11And12_OtherFailures(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"grpc permission denied": {status.Error(codes.PermissionDenied, "raft: c1 denied"), http.StatusForbidden},
		"sdk conflict":           {sdkerrors.New(sdkerrors.CodeConflict, "iam.app", "c1 changed"), http.StatusConflict},
		"sdk invalid input":      {sdkerrors.NewInvalidInput("iam.app", "bad c1"), http.StatusBadRequest},
		"grpc internal":          {status.Error(codes.Internal, "c1 invalid"), http.StatusInternalServerError},
		"uncoded":                {errors.New("permission denied: c1 invalid"), http.StatusInternalServerError},
	} {
		get := &outcomeApps{pages: listing(ownC1), getErr: tc.err}
		assertReply(t, serveApp(t, "get", "c1", get), tc.status, appOpGet+" failed", "get %s", name)
		for _, route := range mutationRoutes {
			mut := &outcomeApps{pages: listing(ownC1), mutErr: tc.err}
			assertReply(t, serveApp(t, route, "c1", mut), tc.status, appRoutes[route]+" failed", "%s %s", route, name)
		}
	}
}

// TestGRPCCodeOf_EverySDKCode asserts the SDK code table: every SDK code
// maps to its gRPC code and is written with the table's status.
func TestGRPCCodeOf_EverySDKCode(t *testing.T) {
	t.Parallel()
	table := map[sdkerrors.ErrorCode]struct {
		code   codes.Code
		status int
	}{
		sdkerrors.CodeInvalidInput: {codes.InvalidArgument, http.StatusBadRequest},
		sdkerrors.CodeUnauthorized: {codes.Unauthenticated, http.StatusUnauthorized},
		sdkerrors.CodeForbidden:    {codes.PermissionDenied, http.StatusForbidden},
		// A NotFound on a listed ID is row 8's unconfirmed miss.
		sdkerrors.CodeNotFound:           {codes.NotFound, http.StatusInternalServerError},
		sdkerrors.CodeAlreadyExists:      {codes.AlreadyExists, http.StatusConflict},
		sdkerrors.CodeConflict:           {codes.Aborted, http.StatusConflict},
		sdkerrors.CodePreconditionFailed: {codes.FailedPrecondition, http.StatusConflict},
		sdkerrors.CodeRateLimited:        {codes.ResourceExhausted, http.StatusTooManyRequests},
		sdkerrors.CodeResourceExhausted:  {codes.ResourceExhausted, http.StatusTooManyRequests},
		sdkerrors.CodeUnimplemented:      {codes.Unimplemented, http.StatusNotImplemented},
		sdkerrors.CodeUnavailable:        {codes.Unavailable, http.StatusServiceUnavailable},
		sdkerrors.CodeSealed:             {codes.Unavailable, http.StatusServiceUnavailable},
		sdkerrors.CodeNotInitialized:     {codes.Unavailable, http.StatusServiceUnavailable},
		sdkerrors.CodeConnection:         {codes.Unavailable, http.StatusServiceUnavailable},
		sdkerrors.CodeTransport:          {codes.Unavailable, http.StatusServiceUnavailable},
		sdkerrors.CodeTimeout:            {codes.DeadlineExceeded, http.StatusGatewayTimeout},
		sdkerrors.CodeCanceled:           {codes.Canceled, http.StatusInternalServerError},
		sdkerrors.CodeInternal:           {codes.Internal, http.StatusInternalServerError},
		sdkerrors.CodeConfiguration:      {codes.Internal, http.StatusInternalServerError},
		sdkerrors.CodeUnknown:            {codes.Unknown, http.StatusInternalServerError},
	}
	for code := sdkerrors.CodeUnknown; code <= sdkerrors.CodeTransport; code++ {
		want, ok := table[code]
		require.True(t, ok, "SDK code %s has no row in the table", code)
		assert.Equal(t, want.code, grpcCodeOf(code), "%s", code)
		// A Get failure under the code is written with the table's status.
		apps := &outcomeApps{pages: listing(ownC1), getErr: sdkerrors.New(code, "iam.app.get", "shard 7")}
		rec := serveApp(t, "get", "c1", apps)
		assert.Equal(t, want.status, rec.Code, "%s", code)
		assert.NotContains(t, rec.Body.String(), "shard 7", "%s", code)
	}
	assert.Len(t, table, int(sdkerrors.CodeTransport)+1)
}
