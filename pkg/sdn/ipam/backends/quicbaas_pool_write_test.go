package backends

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

var errPoolWrite = errors.New("pool write refused")

// poolWriteFailClient fails every pool write once failPool is set, while
// allocation and index writes still succeed. It isolates the pool update
// that Allocate, AllocateSpecific and Release make after the address is
// chosen.
type poolWriteFailClient struct {
	*MockQuicBaaSClient
	failPool atomic.Bool
}

func (c *poolWriteFailClient) Put(ctx context.Context, entityType string, id uint64, data []byte) error {
	if entityType == entityTypePool && c.failPool.Load() {
		return errPoolWrite
	}
	return c.MockQuicBaaSClient.Put(ctx, entityType, id, data)
}

func newPoolWriteFailBackend(t *testing.T) (*QuicBaaSBackend, *poolWriteFailClient) {
	t.Helper()
	client := &poolWriteFailClient{MockQuicBaaSClient: NewMockQuicBaaSClient()}
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(context.Background(), &ipam.Pool{
		ID:   "pool-write",
		Name: "pool-write",
		CIDR: netip.MustParsePrefix("198.51.100.0/24"),
	}))
	return backend, client
}

// assertPoolWriteError checks that a failed pool write reaches the caller
// as a typed pool-operation error carrying the storage cause.
func assertPoolWriteError(t *testing.T, err error, operation string) {
	t.Helper()
	var opErr *ipam.ErrPoolOperationFailed
	require.ErrorAs(t, err, &opErr)
	assert.Equal(t, "pool-write", opErr.PoolID)
	assert.Equal(t, operation, opErr.Operation)
	assert.ErrorIs(t, err, errPoolWrite)
}

func TestQuicBaaSBackend_Allocate_PoolWriteFailure(t *testing.T) {
	ctx := context.Background()
	backend, client := newPoolWriteFailBackend(t)
	client.failPool.Store(true)

	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-write", DeviceID: "dev-1"})

	assert.Nil(t, alloc)
	assertPoolWriteError(t, err, "allocate")
	allocs, err := backend.GetAllocationsByPool(ctx, "pool-write")
	require.NoError(t, err)
	assert.Empty(t, allocs, "a failed allocation must not hold an address")
}

func TestQuicBaaSBackend_Allocate_PoolWriteSucceeds(t *testing.T) {
	ctx := context.Background()
	backend, _ := newPoolWriteFailBackend(t)

	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-write", DeviceID: "dev-1"})

	require.NoError(t, err)
	got, err := backend.GetAllocation(ctx, alloc.IP)
	require.NoError(t, err)
	assert.Equal(t, "dev-1", got.DeviceID)
}

func TestQuicBaaSBackend_AllocateSpecific_PoolWriteFailure(t *testing.T) {
	ctx := context.Background()
	backend, client := newPoolWriteFailBackend(t)
	client.failPool.Store(true)
	ip := netip.MustParseAddr("198.51.100.50")

	alloc, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{
		PoolID: "pool-write", DeviceID: "dev-1", RequestedIP: ip,
	})

	assert.Nil(t, alloc)
	assertPoolWriteError(t, err, "allocate")
	_, err = backend.GetAllocation(ctx, ip)
	assert.ErrorIs(t, err, ipam.ErrAllocationNotFound, "a failed allocation must not hold the address")
}

// allocationReadFailClient fails every allocation read once failRead is set.
type allocationReadFailClient struct {
	*MockQuicBaaSClient
	failRead atomic.Bool
}

var errAllocationRead = errors.New("allocation read refused")

func (c *allocationReadFailClient) Get(ctx context.Context, entityType string, id uint64) ([]byte, bool, error) {
	if entityType == entityTypeAllocation && c.failRead.Load() {
		return nil, false, errAllocationRead
	}
	return c.MockQuicBaaSClient.Get(ctx, entityType, id)
}

// TestQuicBaaSBackend_AllocateSpecific_KeepsRecordItCannotReuse verifies that
// the stored record of an address survives unless it is known to be reusable.
func TestQuicBaaSBackend_AllocateSpecific_KeepsRecordItCannotReuse(t *testing.T) {
	ctx := context.Background()
	addr := netip.MustParseAddr("198.18.0.10")
	key := allocationKey("tenant-a", addr)
	status := func(s ipam.AllocationStatus) func(*testing.T, *allocationReadFailClient, *ipam.Allocation) {
		return func(t *testing.T, c *allocationReadFailClient, alloc *ipam.Allocation) {
			alloc.Status = s
			data, err := json.Marshal(alloc)
			require.NoError(t, err)
			require.NoError(t, c.Put(ctx, entityTypeAllocation, key, data))
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, c *allocationReadFailClient, alloc *ipam.Allocation)
		check   func(t *testing.T, err error) // nil: the address is reused
	}{
		{"read fails", func(_ *testing.T, c *allocationReadFailClient, _ *ipam.Allocation) {
			c.failRead.Store(true)
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, errAllocationRead) }},
		{"malformed record", func(t *testing.T, c *allocationReadFailClient, _ *ipam.Allocation) {
			require.NoError(t, c.Put(ctx, entityTypeAllocation, key, []byte("{")))
		}, func(t *testing.T, err error) {
			var target *ipam.ErrSerialization
			require.ErrorAs(t, err, &target)
		}},
		{"active", status(ipam.AllocationStatusActive), func(t *testing.T, err error) {
			var target *ipam.ErrIPConflict
			require.ErrorAs(t, err, &target)
			assert.Equal(t, "holder", target.DeviceID)
		}},
		{"reserved", status(ipam.AllocationStatusReserved), func(t *testing.T, err error) {
			require.ErrorIs(t, err, ipam.ErrIPAlreadyAllocated)
		}},
		{"released", status(ipam.AllocationStatusReleased), nil},
		{"expired", status(ipam.AllocationStatusExpired), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &allocationReadFailClient{MockQuicBaaSClient: NewMockQuicBaaSClient()}
			backend, err := NewQuicBaaSBackend(client, nil)
			require.NoError(t, err)
			require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))
			held, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "a", DeviceID: "holder", RequestedIP: addr})
			require.NoError(t, err)
			tc.prepare(t, client, held)
			before, _, err := client.MockQuicBaaSClient.Get(ctx, entityTypeAllocation, key)
			require.NoError(t, err)

			got, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "a", DeviceID: "other", RequestedIP: addr})
			if tc.check == nil {
				require.NoError(t, err)
				assert.Equal(t, "other", got.DeviceID)
				return
			}
			tc.check(t, err)
			after, _, err := client.MockQuicBaaSClient.Get(ctx, entityTypeAllocation, key)
			require.NoError(t, err)
			assert.Equal(t, before, after, "the original record survives")
		})
	}
}

func TestQuicBaaSBackend_Release_PoolWriteFailure(t *testing.T) {
	ctx := context.Background()
	backend, client := newPoolWriteFailBackend(t)
	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-write", DeviceID: "dev-1"})
	require.NoError(t, err)
	client.failPool.Store(true)

	err = backend.Release(ctx, alloc.IP)

	assertPoolWriteError(t, err, "release")
	got, err := backend.GetAllocation(ctx, alloc.IP)
	require.NoError(t, err)
	assert.Equal(t, ipam.AllocationStatusActive, got.Status, "a failed release must leave the allocation active")
}

// TestQuicBaaSBackend_ExpireInactive_PoolWriteFailure verifies that the
// caller gets the allocations that were stored as expired, and that the
// failed pool write is logged.
func TestQuicBaaSBackend_ExpireInactive_PoolWriteFailure(t *testing.T) {
	ctx := context.Background()
	var logs bytes.Buffer
	client := &poolWriteFailClient{MockQuicBaaSClient: NewMockQuicBaaSClient()}
	backend, err := NewQuicBaaSBackend(client, &QuicBaaSBackendConfig{
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:                "pool-write",
		Name:              "pool-write",
		CIDR:              netip.MustParsePrefix("198.51.100.0/24"),
		InactivityTimeout: time.Nanosecond,
	}))
	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-write", DeviceID: "dev-1"})
	require.NoError(t, err)
	require.Empty(t, logs.String())
	client.failPool.Store(true)

	expired, err := backend.ExpireInactive(ctx, "pool-write")

	require.NoError(t, err)
	require.Len(t, expired, 1)
	assert.Equal(t, alloc.IP, expired[0].IP)
	got, err := backend.GetAllocation(ctx, alloc.IP)
	require.NoError(t, err)
	assert.Equal(t, ipam.AllocationStatusExpired, got.Status)
	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), "allocations expired but the pool was not updated")
	assert.Contains(t, logs.String(), "id=pool-write")
}
