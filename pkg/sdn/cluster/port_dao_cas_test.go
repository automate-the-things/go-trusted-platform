package cluster

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupBarrierPortDAO(t *testing.T) (*PortDAO, *readBarrierStorage) {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	t.Cleanup(func() { _ = mock.Stop(context.Background()) })

	store := &readBarrierStorage{Storage: mock, entityType: entityTypePort, wait: 300 * time.Millisecond}
	dao := NewPortDAO(store, logging.DefaultLogger(), WithPortRequestTimeout(5*time.Second))
	return dao, store
}

// Two updates read the same version 1 before either writes: one must win
// and the other must get a version conflict, with no lost update.
func TestPortDAO_Update_ConcurrentSameVersion_OneConflict(t *testing.T) {
	dao, store := setupBarrierPortDAO(t)
	ctx := context.Background()
	require.NoError(t, dao.Create(ctx, &PortState{ID: "port-cas", Name: "base", BridgeID: "br0"}))

	store.arm()
	names := []string{"first", "second"}
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			errs[i] = dao.Update(ctx, "port-cas", &PortState{Name: name, BridgeID: "br0"}, 1)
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

	got, err := dao.Get(ctx, "port-cas")
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Version)
	assert.Equal(t, winner, got.Name)
}

// Two creates of one port ID that both see it absent: one must win and the
// other must get ErrPortAlreadyExists.
func TestPortDAO_Create_ConcurrentSameID_OneExists(t *testing.T) {
	dao, store := setupBarrierPortDAO(t)
	ctx := context.Background()

	store.arm()
	names := []string{"first", "second"}
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			errs[i] = dao.Create(ctx, &PortState{ID: "port-new", Name: name, BridgeID: "br0"})
		}(i, name)
	}
	wg.Wait()

	var winner string
	exists := 0
	for i, err := range errs {
		if err == nil {
			require.Empty(t, winner, "both creates of one port ID succeeded")
			winner = names[i]
			continue
		}
		var dup ErrPortAlreadyExists
		require.True(t, errors.As(err, &dup), "unexpected error: %v", err)
		exists++
	}
	require.NotEmpty(t, winner)
	assert.Equal(t, 1, exists)

	got, err := dao.Get(ctx, "port-new")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Version)
	assert.Equal(t, winner, got.Name)
}
