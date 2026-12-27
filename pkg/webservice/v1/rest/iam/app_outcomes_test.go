package iam

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
// with no Get and no mutation; another tenant's ID answers byte-equal, as
// does a listed ID whose Get answers another tenant's app.
func TestAppOutcome_Rows1And2_AbsentAndForeignAreByteEqual(t *testing.T) {
	t.Parallel()
	for route := range appRoutes {
		absent := &outcomeApps{pages: listing(ownC2), getErr: sdkerrors.NewNotFound("iam.app.get", "c1 not found")}
		absentRec := serveApp(t, route, "c1", absent)
		assertReply(t, absentRec, http.StatusNotFound, appMissText, route)
		assert.Equal(t, 1, absent.gets, "%s: the Get decides an unlisted ID", route)
		assert.Equal(t, 1, absent.lists, route)
		assert.Zero(t, absent.muts, route)

		foreign := &outcomeApps{pages: listing(ownC2, foreignC1), app: &foreignC1}
		foreignRec := serveApp(t, route, "c1", foreign)
		assert.Equal(t, 1, foreign.gets, route)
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

// TestAppOutcome_ListOmissionIsNoMiss: the pinned List skips a record it
// cannot read and counts only what it returned, so a complete-looking list
// without the ID is no proof of absence (#3416). The Get decides: the
// tenant's own application is served on every route, and a Get that fails
// otherwise than a miss answers its own failure, never a 404.
func TestAppOutcome_ListOmissionIsNoMiss(t *testing.T) {
	t.Parallel()
	for route := range appRoutes {
		skipped := &outcomeApps{pages: listing(ownC2)}
		rec := serveApp(t, route, "c1", skipped)
		assert.Equal(t, http.StatusOK, rec.Code, route)
		assert.Equal(t, 1, skipped.gets, route)
		if route != "get" {
			assert.Equal(t, 1, skipped.muts, route)
		}

		down := &outcomeApps{pages: listing(ownC2), getErr: status.Error(codes.Unavailable, "shard 7 down")}
		assertReply(t, serveApp(t, route, "c1", down), http.StatusServiceUnavailable, appBackendUnavailableText, route)
		assert.Zero(t, down.muts, route)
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

// TestAppOutcome_Row7_ListReadToItsEnd: the pinned List takes no cursor,
// so the tenant's list is read once; a list shorter than its total is no
// proof, and a nil list is the fixed 503.
func TestAppOutcome_Row7_ListReadToItsEnd(t *testing.T) {
	t.Parallel()
	// A backend that caps its answer at a first page answers that page
	// again on every call: the list is read once and never re-requested,
	// and the Get decides an ID the short list does not hold (#3416).
	capped := []outcomePage{{apps: []iamsdk.Application{ownC2}, total: 2}}
	for route := range appRoutes {
		apps := &outcomeApps{pages: capped}
		rec := serveApp(t, route, "c1", apps)
		assert.Less(t, rec.Code, 300, route)
		assert.Equal(t, 1, apps.lists, route)
		assert.Equal(t, 1, apps.gets, route)

		absent := &outcomeApps{pages: capped, getErr: sdkerrors.NewNotFound("iam.app.get", "c1 not found")}
		assertReply(t, serveApp(t, route, "c1", absent), http.StatusNotFound, appMissText, route)
		assert.Equal(t, 1, absent.lists, route)

		// A nil list decides nothing: the fixed 503, with no Get.
		empty := &outcomeApps{pages: []outcomePage{{isNil: true}}}
		assertReply(t, serveApp(t, route, "c1", empty), http.StatusServiceUnavailable, appLookupUnconfirmedText, route)
		assert.Zero(t, empty.gets+empty.muts, route)
	}
}

// TestAppOutcome_Row8_ConcurrentDelete: a listed ID whose Get or mutation
// answers a miss is decided by a second list: gone from a complete one is
// the 404 of row 1, byte-equal; still listed the fixed 500; a second list
// that fails or is shorter than its total the fixed 503.
func TestAppOutcome_Row8_ConcurrentDelete(t *testing.T) {
	t.Parallel()
	misses := map[string]error{
		"sdk not found":  sdkerrors.NewNotFound("iam.app", "c1 gone from shard 7"),
		"grpc not found": status.Error(codes.NotFound, "c1 gone from shard 7"),
		"store miss":     storeRecordMiss(),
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

			// A second list shorter than its total cannot confirm the miss
			// (#3416): the fixed 503, read once.
			short := fake([]outcomePage{{apps: []iamsdk.Application{ownC1}, total: 1}, {apps: []iamsdk.Application{ownC2}, total: 2}})
			assertReply(t, serveApp(t, route, "c1", short), http.StatusServiceUnavailable, appLookupUnconfirmedText, "%s %s", name, route)
			assert.Equal(t, 2, short.lists, "%s %s", name, route)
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
