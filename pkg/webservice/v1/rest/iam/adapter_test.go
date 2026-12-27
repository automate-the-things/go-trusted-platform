package iam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// storeMissText is the text of the embedded IAM store's missing-record
// error. An untyped error with this text is no miss: only the typed error
// decides (#3336).
const storeMissText = "iam.kv.get: not_found"

// storeRecordMiss is the pinned embedded IAM store's typed answer for an
// absent record: the SDK's *DatabaseError with code ErrNotFound.
func storeRecordMiss() error {
	return &quicbaassdk.DatabaseError{Code: quicbaassdk.ErrNotFound, Op: "iam.kv.get"}
}

// TestStoreRecordMiss_TypeDecidesNotText proves a typed store miss, bare or
// wrapped, is a candidate application miss a second list confirms
// (docs/plans/3336.md row 8)
// and a list's missing index record, while an untyped error with the
// identical text is neither: it passes through as it is, so no message
// tells an application's existence apart (#3336).
func TestStoreRecordMiss_TypeDecidesNotText(t *testing.T) {
	t.Parallel()
	require.Equal(t, storeMissText, storeRecordMiss().Error(), "the typed miss and the untyped text must read the same")
	for _, miss := range []error{storeRecordMiss(), fmt.Errorf("get app: %w", storeRecordMiss())} {
		// The store's miss cannot tell a deleted record from a missing
		// shard: a second list that omits the ID is no proof (#3433).
		assert.False(t, confirmedAppMiss(miss), "%v", miss)
		assert.Equal(t, errAppLookupIncomplete{}, appMissErrorOf(miss), "%v", miss)
		assert.Equal(t, errAppListRecordMissing{}, listAppsError("tenant-a", miss), "%v", miss)
	}
	for _, untyped := range []error{errors.New(storeMissText), fmt.Errorf("get app: %w", errors.New(storeMissText))} {
		assert.False(t, confirmedAppMiss(untyped), "%v", untyped)
		assert.NoError(t, appMissErrorOf(untyped), "%v", untyped)
		assert.Same(t, untyped, listAppsError("tenant-a", untyped), "%v", untyped)
	}
	// The store's not-found constructor carries a message-only cause: the
	// same indeterminate answer, whatever its message says.
	plainMiss := quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "iam.kv.get", "application not found")
	assert.False(t, confirmedAppMiss(plainMiss))
	assert.Equal(t, errAppLookupIncomplete{}, appMissErrorOf(plainMiss))
	// Another typed store failure is no miss.
	unavailable := &quicbaassdk.DatabaseError{Code: quicbaassdk.ErrUnavailable, Op: "iam.kv.get"}
	assert.False(t, confirmedAppMiss(unavailable))
	assert.NoError(t, appMissErrorOf(unavailable))
	assert.Same(t, error(unavailable), listAppsError("tenant-a", unavailable))
}

// failingGetApps answers every read with err.
type failingGetApps struct {
	iamsdk.AppClient
	err     error
	listed  []iamsdk.Application
	listErr error
	// lists, when set, answers the n-th List call with lists[n] (the last
	// one again after it), and calls counts the List and Get calls.
	lists [][]iamsdk.Application
	calls *failingGetAppsCalls
}

// failingGetAppsCalls counts the calls a failingGetApps answers.
type failingGetAppsCalls struct{ list, get int }

func (f failingGetApps) Get(context.Context, string, string) (*iamsdk.Application, error) {
	if f.calls != nil {
		f.calls.get++
	}
	return nil, f.err
}

// List answers the tenant's applications the adapter lists to confirm a
// store miss: listErr when set, else listed (none by default, a confirmed
// miss).
func (f failingGetApps) List(context.Context, string) (*iamsdk.ListAppsResponse, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	listed := f.listed
	if len(f.lists) > 0 {
		n := len(f.lists) - 1
		if f.calls != nil && f.calls.list < n {
			n = f.calls.list
		}
		listed = f.lists[n]
	}
	if f.calls != nil {
		f.calls.list++
	}
	return &iamsdk.ListAppsResponse{Applications: listed, TotalCount: len(listed)}, nil
}

// appMissWith reports whether the adapter reads err on tenant-a's c1 as an
// application miss when the tenant's list answers listed or listErr.
func appMissWith(err error, listed []iamsdk.Application, listErr error) bool {
	adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{
		cov964Client: cov964NewClient(),
		apps:         failingGetApps{err: err, listed: listed, listErr: listErr},
	})
	var miss ErrAppNotFound
	return errors.As(adapter.appMissError(context.Background(), "tenant-a", "c1", err), &miss)
}

// confirmedAppMiss reports whether the adapter reads err as an application
// miss when the tenant's list succeeds and holds no c1.
func confirmedAppMiss(err error) bool { return appMissWith(err, nil, nil) }

// appMissErrorOf answers what the adapter reads err on tenant-a's held c1
// as when the tenant's second list succeeds and holds no c1.
func appMissErrorOf(err error) error {
	adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{cov964Client: cov964NewClient(), apps: failingGetApps{err: err}})
	return adapter.appMissError(context.Background(), "tenant-a", "c1", err)
}

// failingGetAppsClient is the cov964 upstream client with failingGetApps as
// its app client.
type failingGetAppsClient struct {
	*cov964Client
	apps failingGetApps
}

func (c *failingGetAppsClient) App() iamsdk.AppClient { return c.apps }

// TestQuicBaaSIAMAdapter_GetAppMissKinds proves GetApp answers the foreign
// application's ErrAppNotFound for every confirmed miss: the SDK's own
// not-found error, a gRPC NotFound and the embedded store's typed
// missing-record error, bare or wrapped. An untyped error with the store's
// text, bare or wrapped, is another failure and passes through as it is.
func TestQuicBaaSIAMAdapter_GetAppMissKinds(t *testing.T) {
	t.Parallel()
	// GetApp reads only an ID the tenant lists (#3404): a miss is answered
	// for an ID the list does not hold, and another failure is Get's own
	// for an ID it holds.
	getApp := func(upstream error, listed ...iamsdk.Application) error {
		adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{
			cov964Client: cov964NewClient(),
			apps:         failingGetApps{err: upstream, listed: listed},
		})
		_, err := adapter.GetApp(context.Background(), "tenant-a", "c1")
		return err
	}
	// Each miss case lists c1 on the first List, so Get runs and answers
	// the miss, and the confirmation List omits c1: the answer comes from
	// GetApp's reading of Get's miss, not from the first list.
	heldThenGone := func(miss error) (error, *failingGetAppsCalls) {
		calls := &failingGetAppsCalls{}
		adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{
			cov964Client: cov964NewClient(),
			apps: failingGetApps{err: miss, calls: calls, lists: [][]iamsdk.Application{
				{{ClientID: "c1", TenantID: "tenant-a"}},
				{{ClientID: "c2", TenantID: "tenant-a"}},
			}},
		})
		_, err := adapter.GetApp(context.Background(), "tenant-a", "c1")
		return err, calls
	}
	for name, miss := range map[string]error{
		"sdk not found":  sdkerrors.NewNotFound("iam.app.get", "no such application"),
		"grpc not found": status.Error(codes.NotFound, "no such app"),
	} {
		err, calls := heldThenGone(miss)
		assert.Equal(t, 1, calls.get, name)
		assert.Equal(t, 2, calls.list, name)
		var appMiss ErrAppNotFound
		require.ErrorAs(t, err, &appMiss, name)
		assert.Equal(t, ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}, appMiss, name)
	}
	// The store's uncoded missing-record error on a held ID is never a 404
	// (#3433): a second list that omits the ID answers the fixed
	// errAppLookupIncomplete, never the store's error.
	for name, miss := range map[string]error{
		"store miss":         storeRecordMiss(),
		"wrapped store miss": fmt.Errorf("replica sync: %w", storeRecordMiss()),
	} {
		err, calls := heldThenGone(miss)
		assert.Equal(t, 1, calls.get, name)
		assert.Equal(t, 2, calls.list, name)
		var appMiss ErrAppNotFound
		assert.False(t, errors.As(err, &appMiss), name)
		assert.Equal(t, errAppLookupIncomplete{}, err, name)
	}
	for name, other := range map[string]error{
		"store text":         errors.New(storeMissText),
		"ends in store text": fmt.Errorf("replica sync: %w", errors.New(storeMissText)),
		"store unavailable":  errors.New("iam.kv.get: unavailable"),
		"grpc unavailable":   status.Error(codes.Unavailable, "down"),
		// An explicit failure code decides before the store text (#3406).
		"grpc unavailable ending in store text": status.Error(codes.Unavailable, "lookup failed: "+storeMissText),
		"sdk unavailable of store text":         sdkerrors.NewUnavailable("iam.app.get", storeMissText),
	} {
		err := getApp(other, iamsdk.Application{ClientID: "c1", TenantID: "tenant-a"})
		var appMiss ErrAppNotFound
		assert.False(t, errors.As(err, &appMiss), name)
		assert.Same(t, other, err, name)
	}
}

// TestQuicBaaSIAMAdapter_ShardMissIsNoAppMiss proves the pinned store's
// missing-shard answer, which carries the same ErrNotFound code as a missing
// record, is no application miss while the tenant's list still holds the
// application or fails, whatever its cause: bare or wrapped, GetApp answers
// the fixed errAppLookupUnconfirmed and the handler 500.
// testShardNotFound has the shape of the pinned store's missing-shard cause.
type testShardNotFound struct{ ShardID uint64 }

func (e *testShardNotFound) Error() string { return fmt.Sprintf("shard %d not found", e.ShardID) }

// testShardNotFoundInMode has the shape of the pinned store's cause for a
// shard missing in the node's mode.
type testShardNotFoundInMode struct {
	ShardID uint64
	Mode    string
}

func (e *testShardNotFoundInMode) Error() string {
	return fmt.Sprintf("shard %d not found in %s mode", e.ShardID, e.Mode)
}

// storeShardMiss is the pinned store's missing-shard answer: the record-miss
// code over a typed cause, as the store builds it.
func storeShardMiss(cause error) error {
	return &quicbaassdk.DatabaseError{Code: quicbaassdk.ErrNotFound, Op: "iam.kv.get", Err: cause}
}

func TestQuicBaaSIAMAdapter_ShardMissIsNoAppMiss(t *testing.T) {
	t.Parallel()
	shardDown := status.Error(codes.Unavailable, "shard down")
	// The pinned SDK exposes no type that tells a missing shard from an
	// absent record: a shard miss with no cause or a plain cause reads
	// exactly as the store's record miss, so on a held ID a second list
	// decides it (docs/plans/3336.md row 8): still listed, the fixed 500.
	for name, shardMiss := range map[string]error{
		"shard miss":                  storeShardMiss(&testShardNotFound{ShardID: 7}),
		"wrapped shard miss":          fmt.Errorf("replica sync: %w", storeShardMiss(&testShardNotFound{ShardID: 7})),
		"shard miss in mode":          storeShardMiss(&testShardNotFoundInMode{ShardID: 7, Mode: "standalone"}),
		"wrapped shard miss in mode":  fmt.Errorf("replica sync: %w", storeShardMiss(&testShardNotFoundInMode{ShardID: 7, Mode: "standalone"})),
		"shard miss with no cause":    storeShardMiss(nil),
		"shard miss with plain cause": storeShardMiss(errors.New("shard 7 not found")),
	} {
		var dbErr *quicbaassdk.DatabaseError
		require.ErrorAs(t, shardMiss, &dbErr, name)
		require.Equal(t, quicbaassdk.ErrNotFound, dbErr.Code, "%s: the shard miss must carry the record-miss code", name)
		// A list's store miss is a server fault, never the store's text.
		assert.Equal(t, errAppListRecordMissing{}, listAppsError("tenant-a", shardMiss), name)

		for listName, tc := range map[string]struct {
			list       failingGetApps
			wantErr    error
			wantStatus int
		}{
			"the list still holds the app": {
				failingGetApps{listed: []iamsdk.Application{{ClientID: "c1", TenantID: "tenant-a", Name: "docs"}}},
				errAppLookupUnconfirmed{}, http.StatusInternalServerError,
			},
			// GetApp lists before it reads the ID: the failed list keeps
			// its Unavailable code (503, docs/iam/api.md section 9) under a
			// fixed text.
			"the list fails": {
				failingGetApps{listErr: shardDown},
				errAppListFailed{err: shardDown}, http.StatusServiceUnavailable,
			},
		} {
			list := tc.list
			list.err = shardMiss
			assert.False(t, appMissWith(shardMiss, list.listed, list.listErr), "%s, %s", name, listName)
			adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{cov964Client: cov964NewClient(), apps: list})
			_, err := adapter.GetApp(context.Background(), "tenant-a", "c1")
			var appMiss ErrAppNotFound
			assert.False(t, errors.As(err, &appMiss), "%s, %s", name, listName)
			// The unconfirmable lookup answers one fixed error, never the
			// store's own, so it reads the same for a foreign ID (#3404).
			assert.Equal(t, tc.wantErr, err, "%s, %s", name, listName)

			writer := &mockHttpWriter{}
			handlers := NewIAMHandlers(newTestLogger(), adapter, &mockPEPClient{}, writer)
			req := createRequestWithVars(http.MethodGet, "/api/v1/iam/tenants/tenant-a/apps/c1", nil, map[string]string{"tenant": "tenant-a", "id": "c1"})
			handlers.GetApp(httptest.NewRecorder(), req)
			assert.Equal(t, tc.wantStatus, writer.lastStatus, "%s, %s", name, listName)
		}
	}
}

// TestQuicBaaSIAMAdapter_ConfirmedStoreMissIs404 proves a store miss with
// no cause or a plain cause is an application miss once the tenant's list
// succeeds and holds no application with the client ID: GetApp answers
// ErrAppNotFound and the handler a 404 with the fixed body.
func TestQuicBaaSIAMAdapter_ConfirmedStoreMissIs404(t *testing.T) {
	t.Parallel()
	for name, miss := range map[string]error{
		"no cause":    storeShardMiss(nil),
		"plain cause": storeShardMiss(errors.New("application not found")),
	} {
		adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{
			cov964Client: cov964NewClient(),
			apps:         failingGetApps{err: miss, listed: []iamsdk.Application{{ClientID: "c2", TenantID: "tenant-a"}}},
		})
		_, err := adapter.GetApp(context.Background(), "tenant-a", "c1")
		assert.Equal(t, ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}, err, name)

		writer := &mockHttpWriter{}
		handlers := NewIAMHandlers(newTestLogger(), adapter, &mockPEPClient{}, writer)
		req := createRequestWithVars(http.MethodGet, "/api/v1/iam/tenants/tenant-a/apps/c1", nil, map[string]string{"tenant": "tenant-a", "id": "c1"})
		rec := httptest.NewRecorder()
		handlers.GetApp(rec, req)
		assert.Equal(t, http.StatusNotFound, writer.lastStatus, name)
		assert.Equal(t, ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}, writer.lastError, name)
		assert.NotContains(t, rec.Body.String(), "iam.kv.get", name)
	}
}

// failingListApps answers every list with err.
type failingListApps struct {
	iamsdk.AppClient
	err error
}

func (f failingListApps) List(context.Context, string) (*iamsdk.ListAppsResponse, error) {
	return nil, f.err
}

// failingListAppsClient is the cov964 upstream client with failingListApps
// as its app client.
type failingListAppsClient struct {
	*cov964Client
	apps failingListApps
}

func (c *failingListAppsClient) App() iamsdk.AppClient { return c.apps }

// TestAppsListOverSDKREST_FailureStatuses proves a failed list answers its
// own status, not an application's: List takes a tenant and no application,
// so an explicit NotFound is the unknown tenant (404, docs/iam/api.md §9),
// the embedded store's missing-record error is a missing index record (500,
// with no store text), and an explicit failure code is never a miss
// whatever its text ends in (#3406).
func TestAppsListOverSDKREST_FailureStatuses(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	for name, tc := range map[string]struct {
		upstream error
		want     codes.Code
	}{
		"sdk not found":         {sdkerrors.NewNotFound("iam.app.list", "no such tenant"), codes.NotFound},
		"grpc not found":        {status.Error(codes.NotFound, "no such tenant"), codes.NotFound},
		"store record missing":  {storeRecordMiss(), codes.Internal},
		"wrapped store missing": {fmt.Errorf("list for tenant invalid: %w", storeRecordMiss()), codes.Internal},
		// Never an application or tenant miss: Unavailable, written as
		// docs/iam/api.md section 9 sets it (503).
		"grpc unavailable": {status.Error(codes.Unavailable, "lookup failed: "+storeMissText), codes.Unavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter := NewQuicBaaSIAMAdapter(&failingListAppsClient{
				cov964Client: cov964NewClient(),
				apps:         failingListApps{err: tc.upstream},
			})
			client := platformv1.NewPlatformIAMServiceClient(sdkRESTConnection(t, adminSessionIAMServer(t, adapter, &mockPEPClient{})))
			_, err := client.ListApps(context.Background(), &platformv1.ListIAMAppsRequest{TenantId: tenant})
			require.Error(t, err)
			got := status.Convert(err)
			assert.Equal(t, tc.want, got.Code(), "%v", err)
			if _, explicit := explicitNotFound(tc.upstream); !explicit {
				assert.NotContains(t, got.Message(), "iam.kv.get", "the list leaks the store diagnostic")
			}
			assert.NotContains(t, got.Message(), "application not found", "a list failure answers an application miss")
		})
	}
}

// TestHandleError_ListRecordMissingIs500 proves a list's missing index
// record is a 500 before any text is read: a tenant named "invalid" or
// "not found" in a wrapping message never turns it into a 400 or a 404
// (#3406).
func TestHandleError_ListRecordMissingIs500(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		errAppListRecordMissing{},
		fmt.Errorf("list for tenant invalid: %w", errAppListRecordMissing{}),
		fmt.Errorf("tenant not found: %w", errAppListRecordMissing{}),
	} {
		handlers, writer := newTestHandlers(&mockIAMClient{}, &mockPEPClient{})
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		handlers.handleError(httptest.NewRecorder(), req, err)
		assert.Equal(t, http.StatusInternalServerError, writer.lastStatus, "%v", err)
	}
}

// vanishingApps reads every application as the caller's own and lists c1
// until a mutating call runs, then answers each mutating call with err: an
// application deleted between the adapter's check and its mutation.
type vanishingApps struct {
	iamsdk.AppClient
	err     error
	mutated bool
}

func (v *vanishingApps) Get(_ context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
	return &iamsdk.Application{ClientID: clientID, TenantID: tenantID, Name: "docs"}, nil
}

func (v *vanishingApps) Update(context.Context, string, string, *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	v.mutated = true
	return nil, v.err
}

func (v *vanishingApps) Delete(context.Context, string, string) error {
	v.mutated = true
	return v.err
}

// List holds the tenant's c1 until a mutating call runs, so GetApp's check
// reads it; after the mutation it answers no application, so the store miss
// of the vanished application is confirmed.
func (v *vanishingApps) List(_ context.Context, tenantID string) (*iamsdk.ListAppsResponse, error) {
	if v.mutated {
		return &iamsdk.ListAppsResponse{}, nil
	}
	return &iamsdk.ListAppsResponse{Applications: []iamsdk.Application{{ClientID: "c1", TenantID: tenantID}}, TotalCount: 1}, nil
}

func (v *vanishingApps) RotateSecret(context.Context, string, string) (*iamsdk.RotateSecretResponse, error) {
	v.mutated = true
	return nil, v.err
}

// vanishingAppsClient is the cov964 upstream client with vanishingApps as
// its app client.
type vanishingAppsClient struct {
	*cov964Client
	apps vanishingApps
}

func (c *vanishingAppsClient) App() iamsdk.AppClient { return &c.apps }

// TestQuicBaaSIAMAdapter_AppDeletedBeforeMutationIsAppNotFound proves an
// application deleted between the GetApp check and the update, delete or
// rotation answers the same ErrAppNotFound as one that was never there:
// the mutating call's miss is mapped before any other reading of it
// (#3336).
func TestQuicBaaSIAMAdapter_AppDeletedBeforeMutationIsAppNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	want := ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}
	for name, miss := range map[string]error{
		"sdk not found":  sdkerrors.NewNotFound("iam.app", "no such application"),
		"grpc not found": status.Error(codes.NotFound, "no such app"),
	} {
		// Each verb runs on its own store, which lists c1 until it mutates.
		vanishing := func() *QuicBaaSIAMAdapter {
			return NewQuicBaaSIAMAdapter(&vanishingAppsClient{
				cov964Client: cov964NewClient(),
				apps:         vanishingApps{err: miss},
			})
		}
		var appMiss ErrAppNotFound
		_, err := vanishing().UpdateApp(ctx, "tenant-a", "c1", &iamsdk.UpdateAppRequest{Name: "docs-v2"})
		require.ErrorAs(t, err, &appMiss, "update: %s", name)
		assert.Equal(t, want, appMiss, "update: %s", name)
		err = vanishing().DeleteApp(ctx, "tenant-a", "c1")
		require.ErrorAs(t, err, &appMiss, "delete: %s", name)
		assert.Equal(t, want, appMiss, "delete: %s", name)
		_, err = vanishing().RotateAppSecret(ctx, "tenant-a", "c1")
		require.ErrorAs(t, err, &appMiss, "rotate: %s", name)
		assert.Equal(t, want, appMiss, "rotate: %s", name)
	}
	// The store's uncoded missing-record error cannot tell a deleted
	// record from a missing shard, and the pinned List skips a record it
	// cannot read: a held c1, a store miss and a second list that omits c1
	// is the indeterminate errAppLookupIncomplete, never ErrAppNotFound
	// (docs/plans/3336.md row 8, #3433).
	indeterminate := errAppLookupIncomplete{}
	storeMiss := func() *QuicBaaSIAMAdapter {
		return NewQuicBaaSIAMAdapter(&vanishingAppsClient{
			cov964Client: cov964NewClient(),
			apps:         vanishingApps{err: storeRecordMiss()},
		})
	}
	_, err := storeMiss().UpdateApp(ctx, "tenant-a", "c1", &iamsdk.UpdateAppRequest{Name: "docs-v2"})
	assert.Equal(t, indeterminate, err, "update: store miss")
	assert.Equal(t, indeterminate, storeMiss().DeleteApp(ctx, "tenant-a", "c1"), "delete: store miss")
	_, err = storeMiss().RotateAppSecret(ctx, "tenant-a", "c1")
	assert.Equal(t, indeterminate, err, "rotate: store miss")
}

// TestQuicBaaSIAMAdapter_SDKUnknownIsNeverAMiss proves an SDK error is
// explicit whatever its code: a CodeUnknown that carries the embedded
// store's missing-record text, or wraps a NotFound status, is never read as
// an application miss on GetApp, nor as a tenant miss or a missing index
// record on a list. It passes through as it is (#3336).
func TestQuicBaaSIAMAdapter_SDKUnknownIsNeverAMiss(t *testing.T) {
	t.Parallel()
	for name, unknown := range map[string]*sdkerrors.QBError{
		"sdk unknown with the store text": sdkerrors.New(sdkerrors.CodeUnknown, "iam.kv.get", "not_found"),
		"sdk unknown of the store error":  sdkerrors.Wrap(storeRecordMiss(), sdkerrors.CodeUnknown, "iam.app.get", "lookup failed"),
		"sdk unknown of a grpc not found": sdkerrors.Wrap(status.Error(codes.NotFound, storeMissText), sdkerrors.CodeUnknown, "iam.app.get", "lookup failed"),
		"sdk unknown of an sdk not found": sdkerrors.Wrap(sdkerrors.NewNotFound("iam.kv.get", "not_found"), sdkerrors.CodeUnknown, "iam.app.get", "lookup failed"),
	} {
		assert.False(t, confirmedAppMiss(unknown), name)
		adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{
			cov964Client: cov964NewClient(),
			// The tenant lists c1, so GetApp reads it (#3404).
			apps: failingGetApps{err: unknown, listed: []iamsdk.Application{{ClientID: "c1", TenantID: "tenant-a"}}},
		})
		_, err := adapter.GetApp(context.Background(), "tenant-a", "c1")
		assert.Same(t, unknown, err, "get: %s", name)
		listErr := listAppsError("tenant-a", unknown)
		assert.Same(t, unknown, listErr, "list: %s", name)
	}
}
