package cluster

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

func setupBarrierFlowDAO(t *testing.T) (*FlowDAO, *readBarrierStorage) {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	t.Cleanup(func() { _ = mock.Stop(context.Background()) })

	store := &readBarrierStorage{Storage: mock, entityType: entityTypeFlow, wait: 300 * time.Millisecond}
	dao := NewFlowDAO(store, logging.DefaultLogger(), WithFlowRequestTimeout(5*time.Second))
	return dao, store
}

// Two updates of one flow from the same version: one wins, the other gets
// a version conflict, and the stored flow is the winner's at version 2.
func TestFlowDAO_Update_ConcurrentSameVersion_OneConflict(t *testing.T) {
	dao, store := setupBarrierFlowDAO(t)
	ctx := context.Background()
	require.NoError(t, dao.Create(ctx, &FlowState{ID: "fl-cas", BridgeID: "br-0", Cookie: 1}))

	store.arm()
	cookies := []uint64{10, 20}
	errs := make([]error, len(cookies))
	var wg sync.WaitGroup
	for i, cookie := range cookies {
		wg.Add(1)
		go func(i int, cookie uint64) {
			defer wg.Done()
			errs[i] = dao.Update(ctx, "br-0", "fl-cas", &FlowState{Cookie: cookie}, 1)
		}(i, cookie)
	}
	wg.Wait()

	var winner uint64
	conflicts := 0
	for i, err := range errs {
		if err == nil {
			require.Zero(t, winner, "both updates from version 1 succeeded")
			winner = cookies[i]
			continue
		}
		var conflict ErrVersionConflict
		require.True(t, errors.As(err, &conflict), "unexpected error: %v", err)
		assert.Equal(t, uint64(1), conflict.ExpectedVersion)
		assert.Equal(t, uint64(2), conflict.ActualVersion)
		conflicts++
	}
	require.NotZero(t, winner)
	assert.Equal(t, 1, conflicts)

	got, err := dao.Get(ctx, "br-0", "fl-cas")
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Version)
	assert.Equal(t, winner, got.Cookie)
}

// Two creates of one flow ID: one wins, the other is told the flow exists.
func TestFlowDAO_Create_ConcurrentSameID_OneExists(t *testing.T) {
	dao, store := setupBarrierFlowDAO(t)
	ctx := context.Background()

	store.arm()
	cookies := []uint64{10, 20}
	errs := make([]error, len(cookies))
	var wg sync.WaitGroup
	for i, cookie := range cookies {
		wg.Add(1)
		go func(i int, cookie uint64) {
			defer wg.Done()
			errs[i] = dao.Create(ctx, &FlowState{ID: "fl-new", BridgeID: "br-0", Cookie: cookie})
		}(i, cookie)
	}
	wg.Wait()

	var winner uint64
	exists := 0
	for i, err := range errs {
		if err == nil {
			require.Zero(t, winner, "both creates of one flow ID succeeded")
			winner = cookies[i]
			continue
		}
		var dup ErrFlowAlreadyExists
		require.True(t, errors.As(err, &dup), "unexpected error: %v", err)
		exists++
	}
	require.NotZero(t, winner)
	assert.Equal(t, 1, exists)

	got, err := dao.Get(ctx, "br-0", "fl-new")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Version)
	assert.Equal(t, winner, got.Cookie)
}

// Two deletes of one flow from the same version: one deletes it, the other
// is told the flow is gone or its version moved, never both succeed.
func TestFlowDAO_Delete_ConcurrentSameVersion_OneSucceeds(t *testing.T) {
	dao, store := setupBarrierFlowDAO(t)
	ctx := context.Background()
	require.NoError(t, dao.Create(ctx, &FlowState{ID: "fl-del", BridgeID: "br-0"}))

	store.arm()
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = dao.Delete(ctx, "br-0", "fl-del", 1)
		}(i)
	}
	wg.Wait()

	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
			continue
		}
		var notFound ErrFlowNotFound
		require.True(t, errors.As(err, &notFound), "unexpected error: %v", err)
	}
	assert.Equal(t, 1, ok, "both deletes from version 1 succeeded")
}
