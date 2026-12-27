package iam

import (
	"context"
	"errors"
	"fmt"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
