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

// readBarrierStorage holds each Get of one entity type until a second
// caller has read too (or the wait times out), so two read-compare-write
// cycles that are not serialised both read the same version.
type readBarrierStorage struct {
	quicbaas.Storage
	entityType string
	wait       time.Duration

	mu      sync.Mutex
	armed   bool
	readers int
	both    chan struct{}
}

func (s *readBarrierStorage) arm() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed = true
	s.readers = 0
	s.both = make(chan struct{})
}

func (s *readBarrierStorage) Get(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	data, found, err := s.Storage.Get(ctx, entityType, id, shardID)
	if entityType != s.entityType {
		return data, found, err
	}
	s.mu.Lock()
	if !s.armed {
		s.mu.Unlock()
		return data, found, err
	}
	s.readers++
	both := s.both
	if s.readers == 2 {
		close(both)
	}
	s.mu.Unlock()

	select {
	case <-both:
	case <-time.After(s.wait):
	}
	return data, found, err
}

func setupBarrierVLANDAO(t *testing.T) (*VLANDAO, *readBarrierStorage) {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	t.Cleanup(func() { _ = mock.Stop(context.Background()) })

	store := &readBarrierStorage{Storage: mock, entityType: entityTypeVLAN, wait: 300 * time.Millisecond}
	dao := NewVLANDAO(store, logging.DefaultLogger(), WithVLANRequestTimeout(5*time.Second))
	return dao, store
}

// Row #2417 acceptance (CAS): two concurrent updates from the same version
// give one success and one conflict, and no update is lost.
func TestVLANDAO_Update_ConcurrentSameVersion_OneConflict(t *testing.T) {
	dao, store := setupBarrierVLANDAO(t)
	ctx := context.Background()
	require.NoError(t, dao.Create(ctx, &VLANState{ID: 100, Name: "base"}))

	store.arm()
	names := []string{"first", "second"}
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			errs[i] = dao.Update(ctx, 100, &VLANState{Name: name}, 1)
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

	got, err := dao.Get(ctx, 100)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Version)
	assert.Equal(t, winner, got.Name)
}

// A delete and an update from the same version: one wins, the other sees
// the conflict (or the missing VLAN), never both succeed.
func TestVLANDAO_DeleteAndUpdate_ConcurrentSameVersion_OneWins(t *testing.T) {
	dao, store := setupBarrierVLANDAO(t)
	ctx := context.Background()
	require.NoError(t, dao.Create(ctx, &VLANState{ID: 200, Name: "base"}))

	store.arm()
	var updateErr, deleteErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		updateErr = dao.Update(ctx, 200, &VLANState{Name: "updated"}, 1)
	}()
	go func() {
		defer wg.Done()
		deleteErr = dao.Delete(ctx, 200, 1)
	}()
	wg.Wait()

	if updateErr == nil {
		var conflict ErrVersionConflict
		require.True(t, errors.As(deleteErr, &conflict), "delete after update: %v", deleteErr)
		got, err := dao.Get(ctx, 200)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), got.Version)
		return
	}
	require.NoError(t, deleteErr)
	var notFound ErrVLANNotFound
	require.True(t, errors.As(updateErr, &notFound), "update after delete: %v", updateErr)
	exists, err := dao.Exists(ctx, 200)
	require.NoError(t, err)
	assert.False(t, exists)
}
