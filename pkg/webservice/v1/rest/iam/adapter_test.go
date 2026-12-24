package iam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// failingGetApps answers every read with err.
type failingGetApps struct {
	iamsdk.AppClient
	err error
}

func (f failingGetApps) Get(context.Context, string, string) (*iamsdk.Application, error) {
	return nil, f.err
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
// not-found error, a gRPC NotFound and the embedded store's exact
// missing-record text. A message that only ends in the store's text is
// another failure and passes through as it is.
func TestQuicBaaSIAMAdapter_GetAppMissKinds(t *testing.T) {
	t.Parallel()
	getApp := func(upstream error) error {
		adapter := NewQuicBaaSIAMAdapter(&failingGetAppsClient{
			cov964Client: cov964NewClient(),
			apps:         failingGetApps{err: upstream},
		})
		_, err := adapter.GetApp(context.Background(), "tenant-a", "c1")
		return err
	}
	for name, miss := range map[string]error{
		"sdk not found":  sdkerrors.NewNotFound("iam.app.get", "no such application"),
		"grpc not found": status.Error(codes.NotFound, "no such app"),
		"store text":     errors.New(storeRecordNotFound),
	} {
		err := getApp(miss)
		var appMiss ErrAppNotFound
		require.ErrorAs(t, err, &appMiss, name)
		assert.Equal(t, ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}, appMiss, name)
	}
	for name, other := range map[string]error{
		"ends in store text": fmt.Errorf("replica sync: %w", errors.New(storeRecordNotFound)),
		"store unavailable":  errors.New("iam.kv.get: unavailable"),
		"grpc unavailable":   status.Error(codes.Unavailable, "down"),
		// An explicit failure code decides before the store text (#3406).
		"grpc unavailable ending in store text": status.Error(codes.Unavailable, "lookup failed: "+storeRecordNotFound),
		"sdk unavailable of store text":         sdkerrors.NewUnavailable("iam.app.get", storeRecordNotFound),
	} {
		err := getApp(other)
		var appMiss ErrAppNotFound
		assert.False(t, errors.As(err, &appMiss), name)
		assert.Same(t, other, err, name)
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
		"store record missing":  {errors.New(storeRecordNotFound), codes.Internal},
		"wrapped store missing": {fmt.Errorf("list for tenant invalid: %w", errors.New(storeRecordNotFound)), codes.Internal},
		// Never an application or tenant miss: the handler's server fault.
		"grpc unavailable": {status.Error(codes.Unavailable, "lookup failed: "+storeRecordNotFound), codes.Internal},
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
