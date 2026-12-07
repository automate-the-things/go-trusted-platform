package backends

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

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

func assertNoIndexRow(t *testing.T, c *indexWriteFailClient, id uint64) {
	t.Helper()
	_, found, err := c.Get(context.Background(), entityTypeIndex, id)
	require.NoError(t, err)
	assert.False(t, found, "index row left behind")
}

// legacyPoolByIndex resolves a pool through a legacy ipam_index row the way
// the retired raw-KV lookups did: the row names a pool ID, and a row whose
// pool is gone or no longer matches never resolves. The backend's own
// by-name and by-CIDR lookups run only on the entity store, so the drift
// tests check the rows the raw-KV pool update still leaves with this. Pools
// are seeded in the legacy format (seedRawPool): only a store-backed
// backend creates pools.
func legacyPoolByIndex(ctx context.Context, b *QuicBaaSBackend, key uint64, match func(*ipam.Pool) bool) (*ipam.Pool, error) {
	data, found, err := b.client.Get(ctx, entityTypeIndex, key)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ipam.ErrPoolNotFound
	}
	pool, err := b.GetPool(ctx, string(data))
	if err != nil {
		return nil, err
	}
	if !match(pool) {
		return nil, ipam.ErrPoolNotFound
	}
	return pool, nil
}

func legacyPoolByName(ctx context.Context, b *QuicBaaSBackend, name string) (*ipam.Pool, error) {
	return legacyPoolByIndex(ctx, b, nameIndexKey(name), func(p *ipam.Pool) bool { return p.Name == name })
}

func TestQuicBaaSBackend_GetPool_HashCollisionIsNotFound(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)

	data, err := json.Marshal(&ipam.Pool{
		ID:   "p-b",
		Name: "b",
		CIDR: netip.MustParsePrefix("10.40.0.0/24"),
	})
	require.NoError(t, err)
	require.NoError(t, client.MockQuicBaaSClient.Put(ctx, entityTypePool, stringToID("p-a"), data))

	_, err = backend.GetPool(ctx, "p-a")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
}

func TestQuicBaaSBackend_UpdatePool_RenamePoolWriteFailureKeepsOldName(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	seedRawPool(t, client, &ipam.Pool{
		ID:   "p-ren",
		Name: "before",
		CIDR: netip.MustParsePrefix("10.41.0.0/24"),
	})

	pool, err := backend.GetPool(ctx, "p-ren")
	require.NoError(t, err)
	pool.Name = "after"
	client.failPool.Store(true)
	err = backend.UpdatePool(ctx, pool)
	require.Error(t, err)
	assert.ErrorIs(t, err, errPoolWrite)
	client.failPool.Store(false)

	got, err := legacyPoolByName(ctx, backend, "before")
	require.NoError(t, err)
	assert.Equal(t, "p-ren", got.ID)
	_, err = legacyPoolByName(ctx, backend, "after")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
	assertNoIndexRow(t, client, driftNameKey("after"))
}

// A rename whose pool write commits but loses its response keeps the new
// name index, so the pool stays reachable under the name it carries.
func TestQuicBaaSBackend_UpdatePool_RenameCommittedWriteErrorKeepsNewName(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	seedRawPool(t, client, &ipam.Pool{
		ID:   "p-ack-ren",
		Name: "before-ack",
		CIDR: netip.MustParsePrefix("10.43.0.0/24"),
	})

	pool, err := backend.GetPool(ctx, "p-ack-ren")
	require.NoError(t, err)
	pool.Name = "after-ack"
	client.lostAck.Store(true)
	_ = backend.UpdatePool(ctx, pool)
	client.lostAck.Store(false)

	got, err := legacyPoolByName(ctx, backend, "after-ack")
	require.NoError(t, err)
	assert.Equal(t, "p-ack-ren", got.ID)
	assert.Equal(t, "after-ack", got.Name)
}
