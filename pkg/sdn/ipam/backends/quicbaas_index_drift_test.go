package backends

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errIndexWrite = errors.New("index write refused")

// indexWriteFailClient fails the write of one ipam_index row (by key) once
// failIndex is set, and every pool write once failPool is set.
type indexWriteFailClient struct {
	*MockQuicBaaSClient
	failIndex atomic.Uint64
	failPool  atomic.Bool
	// lostAck persists a pool write and then returns an error, as a
	// remote KV call whose response is lost after the commit does.
	lostAck atomic.Bool
}

func (c *indexWriteFailClient) Put(ctx context.Context, entityType string, id uint64, data []byte) error {
	if entityType == entityTypeIndex && id != 0 && c.failIndex.Load() == id {
		return errIndexWrite
	}
	if entityType == entityTypePool && c.failPool.Load() {
		return errPoolWrite
	}
	if entityType == entityTypePool && c.lostAck.Load() {
		if err := c.MockQuicBaaSClient.Put(ctx, entityType, id, data); err != nil {
			return err
		}
		return errPoolWrite
	}
	return c.MockQuicBaaSClient.Put(ctx, entityType, id, data)
}

func newIndexDriftBackend(t *testing.T) (*QuicBaaSBackend, *indexWriteFailClient) {
	t.Helper()
	client := &indexWriteFailClient{MockQuicBaaSClient: NewMockQuicBaaSClient()}
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	return backend, client
}

func driftNameKey(name string) uint64 { return stringToID("name:" + name) }

func driftCIDRKey(cidr string) uint64 {
	return stringToID("cidr:" + netip.MustParsePrefix(cidr).String())
}

func assertNoIndexRow(t *testing.T, c *indexWriteFailClient, id uint64) {
	t.Helper()
	_, found, err := c.Get(context.Background(), entityTypeIndex, id)
	require.NoError(t, err)
	assert.False(t, found, "index row left behind")
}

func seedIndexRow(t *testing.T, c *indexWriteFailClient, id uint64, poolID string) {
	t.Helper()
	require.NoError(t, c.MockQuicBaaSClient.Put(context.Background(), entityTypeIndex, id, []byte(poolID)))
}

func TestQuicBaaSBackend_CreatePool_IndexWriteFailureLeavesNoPool(t *testing.T) {
	cases := []struct {
		name    string
		failKey uint64
		wantKey string
	}{
		{name: "name index", failKey: driftNameKey("drift"), wantKey: "name:drift"},
		{name: "cidr index", failKey: driftCIDRKey("198.18.30.0/24"), wantKey: "cidr:198.18.30.0/24"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			backend, client := newIndexDriftBackend(t)
			client.failIndex.Store(tc.failKey)

			err := backend.CreatePool(ctx, &ipam.Pool{
				ID:   "p-drift",
				Name: "drift",
				CIDR: netip.MustParsePrefix("198.18.30.0/24"),
			})
			require.Error(t, err)
			var storageErr *ipam.ErrStorageOperation
			require.ErrorAs(t, err, &storageErr)
			assert.Equal(t, "put", storageErr.Operation)
			assert.Equal(t, tc.wantKey, storageErr.Key)
			assert.ErrorIs(t, err, errIndexWrite)

			_, err = backend.GetPool(ctx, "p-drift")
			assert.Equal(t, ipam.ErrPoolNotFound, err)
			assertNoIndexRow(t, client, driftNameKey("drift"))
			assertNoIndexRow(t, client, driftCIDRKey("198.18.30.0/24"))
		})
	}
}

func TestQuicBaaSBackend_CreatePool_PoolWriteFailureLeavesNoIndex(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	client.failPool.Store(true)

	err := backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-drift",
		Name: "drift",
		CIDR: netip.MustParsePrefix("198.18.31.0/24"),
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, errPoolWrite)

	_, err = backend.GetPool(ctx, "p-drift")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
	assertNoIndexRow(t, client, driftNameKey("drift"))
	assertNoIndexRow(t, client, driftCIDRKey("198.18.31.0/24"))
}

func TestQuicBaaSBackend_GetPoolByName_StaleIndexIsNotFound(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-live",
		Name: "live",
		CIDR: netip.MustParsePrefix("198.18.32.0/24"),
	}))

	// An index row naming a pool that does not exist.
	seedIndexRow(t, client, driftNameKey("ghost"), "p-missing")
	_, err := backend.GetPoolByName(ctx, "ghost")
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	// An index row naming a live pool that carries another name.
	seedIndexRow(t, client, driftNameKey("renamed"), "p-live")
	_, err = backend.GetPoolByName(ctx, "renamed")
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	pool, err := backend.GetPoolByName(ctx, "live")
	require.NoError(t, err)
	assert.Equal(t, "p-live", pool.ID)
}

func TestQuicBaaSBackend_GetPoolByCIDR_StaleIndexIsNotFound(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-live",
		Name: "live",
		CIDR: netip.MustParsePrefix("198.18.33.0/24"),
	}))

	seedIndexRow(t, client, driftCIDRKey("198.18.34.0/24"), "p-missing")
	_, err := backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("198.18.34.0/24"))
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	seedIndexRow(t, client, driftCIDRKey("198.18.35.0/24"), "p-live")
	_, err = backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("198.18.35.0/24"))
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	pool, err := backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("198.18.33.0/24"))
	require.NoError(t, err)
	assert.Equal(t, "p-live", pool.ID)
}

func TestQuicBaaSBackend_CreatePool_StaleNameIndexIsNotAConflict(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-live",
		Name: "live",
		CIDR: netip.MustParsePrefix("198.18.36.0/24"),
	}))

	// The pool behind the row is gone.
	seedIndexRow(t, client, driftNameKey("ghost"), "p-missing")
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-ghost",
		Name: "ghost",
		CIDR: netip.MustParsePrefix("198.18.37.0/24"),
	}))
	pool, err := backend.GetPoolByName(ctx, "ghost")
	require.NoError(t, err)
	assert.Equal(t, "p-ghost", pool.ID)

	// The pool behind the row carries another name.
	seedIndexRow(t, client, driftNameKey("old-name"), "p-live")
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-old",
		Name: "old-name",
		CIDR: netip.MustParsePrefix("198.18.38.0/24"),
	}))
	pool, err = backend.GetPoolByName(ctx, "old-name")
	require.NoError(t, err)
	assert.Equal(t, "p-old", pool.ID)

	// A live pool with the name is still a conflict.
	err = backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-dup",
		Name: "live",
		CIDR: netip.MustParsePrefix("198.18.39.0/24"),
	})
	assert.Equal(t, ipam.ErrPoolNameExists, err)
}

func TestQuicBaaSBackend_GetPool_HashCollisionIsNotFound(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)

	data, err := json.Marshal(&ipam.Pool{
		ID:   "p-b",
		Name: "b",
		CIDR: netip.MustParsePrefix("198.18.40.0/24"),
	})
	require.NoError(t, err)
	require.NoError(t, client.MockQuicBaaSClient.Put(ctx, entityTypePool, stringToID("p-a"), data))

	_, err = backend.GetPool(ctx, "p-a")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
}

func TestQuicBaaSBackend_UpdatePool_RenamePoolWriteFailureKeepsOldName(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-ren",
		Name: "before",
		CIDR: netip.MustParsePrefix("198.18.41.0/24"),
	}))

	pool, err := backend.GetPool(ctx, "p-ren")
	require.NoError(t, err)
	pool.Name = "after"
	client.failPool.Store(true)
	err = backend.UpdatePool(ctx, pool)
	require.Error(t, err)
	assert.ErrorIs(t, err, errPoolWrite)
	client.failPool.Store(false)

	got, err := backend.GetPoolByName(ctx, "before")
	require.NoError(t, err)
	assert.Equal(t, "p-ren", got.ID)
	_, err = backend.GetPoolByName(ctx, "after")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
	assertNoIndexRow(t, client, driftNameKey("after"))
}

// A pool write that commits but loses its response must not take the
// index rows with it: the pool stays reachable by name and by CIDR.
func TestQuicBaaSBackend_CreatePool_CommittedWriteErrorKeepsIndexes(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	client.lostAck.Store(true)
	_ = backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-ack",
		Name: "acked",
		CIDR: netip.MustParsePrefix("198.18.42.0/24"),
	})
	client.lostAck.Store(false)

	got, err := backend.GetPoolByName(ctx, "acked")
	require.NoError(t, err)
	assert.Equal(t, "p-ack", got.ID)
	got, err = backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("198.18.42.0/24"))
	require.NoError(t, err)
	assert.Equal(t, "p-ack", got.ID)
}

// A rename whose pool write commits but loses its response keeps the new
// name index, so the pool stays reachable under the name it carries.
func TestQuicBaaSBackend_UpdatePool_RenameCommittedWriteErrorKeepsNewName(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-ack-ren",
		Name: "before-ack",
		CIDR: netip.MustParsePrefix("198.18.43.0/24"),
	}))

	pool, err := backend.GetPool(ctx, "p-ack-ren")
	require.NoError(t, err)
	pool.Name = "after-ack"
	client.lostAck.Store(true)
	_ = backend.UpdatePool(ctx, pool)
	client.lostAck.Store(false)

	got, err := backend.GetPoolByName(ctx, "after-ack")
	require.NoError(t, err)
	assert.Equal(t, "p-ack-ren", got.ID)
	assert.Equal(t, "after-ack", got.Name)
}

// pausingClient parks the first client call that matches pause until
// release is closed, and signals paused when it gets there, so a test can
// run a second backend call in the middle of the first one.
type pausingClient struct {
	*MockQuicBaaSClient
	pause   func(op, entityType string) bool
	once    sync.Once
	paused  chan struct{}
	release chan struct{}
}

func newPausingClient(pause func(op, entityType string) bool) *pausingClient {
	return &pausingClient{
		MockQuicBaaSClient: NewMockQuicBaaSClient(),
		pause:              pause,
		paused:             make(chan struct{}),
		release:            make(chan struct{}),
	}
}

func (c *pausingClient) park(op, entityType string) {
	if !c.pause(op, entityType) {
		return
	}
	first := false
	c.once.Do(func() { first = true })
	if first {
		close(c.paused)
		<-c.release
	}
}

func (c *pausingClient) Put(ctx context.Context, entityType string, id uint64, data []byte) error {
	c.park("put", entityType)
	return c.MockQuicBaaSClient.Put(ctx, entityType, id, data)
}

func (c *pausingClient) Delete(ctx context.Context, entityType string, id uint64) error {
	c.park("delete", entityType)
	return c.MockQuicBaaSClient.Delete(ctx, entityType, id)
}

// runDuringPause starts second while the first call is parked, gives it the
// chance to finish (it does when nothing serializes the two), then lets the
// first call go on and waits for both.
func runDuringPause(t *testing.T, c *pausingClient, first, second func() error) (error, error) {
	t.Helper()
	firstErr := make(chan error, 1)
	go func() { firstErr <- first() }()
	select {
	case <-c.paused:
	case <-time.After(5 * time.Second):
		t.Fatal("first call never reached the pause point")
	}
	secondErr := make(chan error, 1)
	go func() { secondErr <- second() }()
	select {
	case err := <-secondErr:
		close(c.release)
		return <-firstErr, err
	case <-time.After(200 * time.Millisecond):
	}
	close(c.release)
	return <-firstErr, <-secondErr
}

func TestQuicBaaSBackend_DeletePool_CleanupAfterRecreateKeepsReplacement(t *testing.T) {
	ctx := context.Background()
	var armed atomic.Bool
	client := newPausingClient(func(op, entityType string) bool {
		return armed.Load() && op == "delete" && entityType == entityTypeIndex
	})
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	cidr := netip.MustParsePrefix("198.18.42.0/24")
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{ID: "p-old", Name: "reuse", CIDR: cidr}))

	// DeletePool parks after the pool record is gone, before its index
	// clean-up; a CreatePool reusing the name and CIDR runs meanwhile.
	armed.Store(true)
	delErr, createErr := runDuringPause(t, client,
		func() error { return backend.DeletePool(ctx, "p-old") },
		func() error { return backend.CreatePool(ctx, &ipam.Pool{ID: "p-new", Name: "reuse", CIDR: cidr}) })
	require.NoError(t, delErr)
	require.NoError(t, createErr)

	byName, err := backend.GetPoolByName(ctx, "reuse")
	require.NoError(t, err)
	assert.Equal(t, "p-new", byName.ID)
	byCIDR, err := backend.GetPoolByCIDR(ctx, cidr)
	require.NoError(t, err)
	assert.Equal(t, "p-new", byCIDR.ID)
}

func TestQuicBaaSBackend_CreatePool_ConcurrentSameNameOneWins(t *testing.T) {
	ctx := context.Background()
	client := newPausingClient(func(op, entityType string) bool {
		return op == "put" && entityType == entityTypeIndex
	})
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)

	// The first CreatePool parks after its checks, before its name index
	// row is written; a second one with the same name and a disjoint CIDR
	// runs meanwhile.
	errA, errB := runDuringPause(t, client,
		func() error {
			return backend.CreatePool(ctx, &ipam.Pool{ID: "p-a", Name: "same", CIDR: netip.MustParsePrefix("198.18.43.0/24")})
		},
		func() error {
			return backend.CreatePool(ctx, &ipam.Pool{ID: "p-b", Name: "same", CIDR: netip.MustParsePrefix("198.18.44.0/24")})
		})

	wins := 0
	for _, err := range []error{errA, errB} {
		if err == nil {
			wins++
		} else {
			assert.Equal(t, ipam.ErrPoolNameExists, err)
		}
	}
	assert.Equal(t, 1, wins, "exactly one CreatePool may take the name")
	pools, err := backend.ListPools(ctx)
	require.NoError(t, err)
	assert.Len(t, pools, 1)
}
