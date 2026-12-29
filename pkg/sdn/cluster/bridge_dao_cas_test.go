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

func setupBarrierBridgeDAO(t *testing.T) (*BridgeDAO, *readBarrierStorage) {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	t.Cleanup(func() { _ = mock.Stop(context.Background()) })

	store := &readBarrierStorage{Storage: mock, entityType: entityTypeBridge, wait: 300 * time.Millisecond}
	dao := NewBridgeDAO(store, logging.DefaultLogger(), WithBridgeRequestTimeout(5*time.Second))
	return dao, store
}

// Row #2417 acceptance (CAS): two concurrent bridge updates from the same
// version give one success and one conflict, and no update is lost.
func TestBridgeDAO_Update_ConcurrentSameVersion_OneConflict(t *testing.T) {
	dao, store := setupBarrierBridgeDAO(t)
	ctx := context.Background()
	require.NoError(t, dao.Create(ctx, &BridgeState{ID: "br-cas", Name: "base"}))

	store.arm()
	names := []string{"first", "second"}
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			errs[i] = dao.Update(ctx, "br-cas", &BridgeState{Name: name}, 1)
		}(i, name)
	}
	wg.Wait()

	var winner string
	conflicts := 0
	for i, err := range errs {
		if err == nil {
			require.Empty(t, winner, "both updates from version 1 succeeded")
			winner = names[i]
			continue
		}
		var conflict ErrVersionConflict
		require.True(t, errors.As(err, &conflict), "unexpected error: %v", err)
		assert.Equal(t, uint64(1), conflict.ExpectedVersion)
		assert.Equal(t, uint64(2), conflict.ActualVersion)
		conflicts++
	}
	require.NotEmpty(t, winner)
	assert.Equal(t, 1, conflicts)

	got, err := dao.Get(ctx, "br-cas")
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Version)
	assert.Equal(t, winner, got.Name)
}

// Two concurrent creates of one bridge ID: one succeeds, the other is
// refused as already existing.
func TestBridgeDAO_Create_ConcurrentSameID_OneExists(t *testing.T) {
	dao, store := setupBarrierBridgeDAO(t)
	ctx := context.Background()

	store.arm()
	names := []string{"first", "second"}
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			errs[i] = dao.Create(ctx, &BridgeState{ID: "br-new", Name: name})
		}(i, name)
	}
	wg.Wait()

	var winner string
	exists := 0
	for i, err := range errs {
		if err == nil {
			require.Empty(t, winner, "both creates of one bridge ID succeeded")
			winner = names[i]
			continue
		}
		var dup ErrBridgeAlreadyExists
		require.True(t, errors.As(err, &dup), "unexpected error: %v", err)
		exists++
	}
	require.NotEmpty(t, winner)
	assert.Equal(t, 1, exists)

	got, err := dao.Get(ctx, "br-new")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Version)
	assert.Equal(t, winner, got.Name)
}
