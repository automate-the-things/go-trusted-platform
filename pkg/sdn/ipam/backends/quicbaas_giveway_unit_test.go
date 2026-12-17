package backends

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// gatedAllocStore parks one caller on a stale read of an allocation record:
// once armed, the gated Get of an allocation entity key reads the value,
// signals parked and blocks until release before returning it. skip lets
// that many allocation entity Gets through before the gate closes on one.
type gatedAllocStore struct {
	*memKV
	armed   atomic.Bool
	skip    atomic.Int32
	parked  chan struct{}
	release chan struct{}
}

func (s *gatedAllocStore) Get(ctx context.Context, key string) ([]byte, error) {
	v, err := s.memKV.Get(ctx, key)
	if err != nil || !strings.HasPrefix(key, entityTypeAllocationEntity+"/") || !s.armed.Load() {
		return v, err
	}
	if s.skip.Add(-1) >= 0 {
		return v, err
	}
	if !s.armed.CompareAndSwap(true, false) {
		return v, err
	}
	close(s.parked)
	<-s.release
	return v, err
}

// race runs a until it is parked in the gate, then b to completion, then
// releases a and waits for it.
func (s *gatedAllocStore) race(t *testing.T, skip int32, a, b func() (*ipam.Allocation, error)) (resA *ipam.Allocation, errA error, resB *ipam.Allocation, errB error) {
	t.Helper()
	s.parked = make(chan struct{})
	s.release = make(chan struct{})
	s.skip.Store(skip)
	s.armed.Store(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		resA, errA = a()
	}()
	select {
	case <-s.parked:
	case <-done:
		t.Fatalf("caller A finished without reaching the gate: %v", errA)
	case <-time.After(10 * time.Second):
		t.Fatal("caller A never reached the gate")
	}
	resB, errB = b()
	close(s.release)
	<-done
	return resA, errA, resB, errB
}

// newGatedExpiredBackend builds a backend on a gated store with a pool whose
// one-address dynamic window holds an expired allocation.
func newGatedExpiredBackend(t *testing.T, poolID, cidr, addr string) (*QuicBaaSBackend, *gatedAllocStore, netip.Addr) {
	t.Helper()
	ctx := context.Background()
	store := &gatedAllocStore{memKV: newMemKV()}
	backend, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: toQRDBStore(store)})
	require.NoError(t, err)
	pool := entityTestPool(poolID, poolID, cidr)
	pool.RangeStart = netip.MustParseAddr(addr)
	pool.RangeEnd = netip.MustParseAddr(addr)
	pool.InactivityTimeout = time.Millisecond
	require.NoError(t, backend.CreatePool(ctx, pool))

	first, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: poolID, DeviceID: "dev-1"})
	require.NoError(t, err)
	time.Sleep(2 * time.Millisecond)
	expired, err := backend.ExpireInactive(ctx, poolID)
	require.NoError(t, err)
	require.Len(t, expired, 1)
	return backend, store, first.IP
}

func requireSoleHolder(t *testing.T, backend *QuicBaaSBackend, poolID string, ip netip.Addr, deviceID string) {
	t.Helper()
	ctx := context.Background()
	got, err := backend.GetAllocation(ctx, ip)
	require.NoError(t, err)
	require.Equal(t, ipam.AllocationStatusActive, got.Status)
	require.Equal(t, deviceID, got.DeviceID)
	inPool, err := backend.GetAllocationsByPool(ctx, poolID)
	require.NoError(t, err)
	active := 0
	for _, a := range inPool {
		if a.Status == ipam.AllocationStatusActive {
			active++
			require.Equal(t, deviceID, a.DeviceID)
		}
	}
	require.Equal(t, 1, active)
}

// TestQuicBaaSBackend_GiveWay_TwoAllocatesOneExpiredAddress parks caller A on
// a stale read of the expired record while caller B takes the address. A must
// not remove B's record and take the address too.
func TestQuicBaaSBackend_GiveWay_TwoAllocatesOneExpiredAddress(t *testing.T) {
	ctx := context.Background()
	// skip 0 parks A on its first allocation read (the pool listing), skip 1
	// on the read of the record that is to give way.
	for _, skip := range []int32{0, 1} {
		t.Run(fmt.Sprintf("Allocate gate %d", skip), func(t *testing.T) {
			backend, store, ip := newGatedExpiredBackend(t, "pool-g", "10.61.0.0/24", "10.61.0.10")
			resA, errA, resB, errB := store.race(t, skip,
				func() (*ipam.Allocation, error) {
					return backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-g", DeviceID: "dev-A"})
				},
				func() (*ipam.Allocation, error) {
					return backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-g", DeviceID: "dev-B"})
				})
			require.NoError(t, errB)
			require.Equal(t, ip, resB.IP)
			require.Error(t, errA, "A must not get the address B holds")
			require.Nil(t, resA)
			require.True(t, errors.Is(errA, ipam.ErrPoolExhausted), "A: %v", errA)
			requireSoleHolder(t, backend, "pool-g", ip, "dev-B")
		})

		t.Run(fmt.Sprintf("AllocateSpecific gate %d", skip), func(t *testing.T) {
			backend, store, ip := newGatedExpiredBackend(t, "pool-s", "10.62.0.0/24", "10.62.0.10")
			resA, errA, resB, errB := store.race(t, skip,
				func() (*ipam.Allocation, error) {
					return backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-s", DeviceID: "dev-A", RequestedIP: ip})
				},
				func() (*ipam.Allocation, error) {
					return backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-s", DeviceID: "dev-B", RequestedIP: ip})
				})
			require.NoError(t, errB)
			require.Equal(t, ip, resB.IP)
			require.Nil(t, resA)
			var conflict *ipam.ErrIPConflict
			require.True(t, errors.As(errA, &conflict), "A: %v", errA)
			requireSoleHolder(t, backend, "pool-s", ip, "dev-B")
		})
	}
}

// TestQuicBaaSBackend_GiveWay_ConcurrentAllocatesOverExpired runs 16 Allocate
// calls over a window of three expired addresses: no address is handed out
// twice and the store keeps exactly the winners.
func TestQuicBaaSBackend_GiveWay_ConcurrentAllocatesOverExpired(t *testing.T) {
	ctx := context.Background()
	backend, _ := newEntityPoolBackend(t)
	pool := entityTestPool("pool-c", "stress", "10.63.0.0/24")
	pool.RangeStart = netip.MustParseAddr("10.63.0.10")
	pool.RangeEnd = netip.MustParseAddr("10.63.0.12")
	pool.InactivityTimeout = time.Millisecond
	require.NoError(t, backend.CreatePool(ctx, pool))
	for i := 0; i < 3; i++ {
		_, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-c", DeviceID: fmt.Sprintf("dev-%d", i)})
		require.NoError(t, err)
	}
	time.Sleep(2 * time.Millisecond)
	expired, err := backend.ExpireInactive(ctx, "pool-c")
	require.NoError(t, err)
	require.Len(t, expired, 3)

	const callers = 16
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners = make(map[netip.Addr]string)
		dup     []string
		errs    []error
	)
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(dev string) {
			defer wg.Done()
			<-start
			a, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-c", DeviceID: dev})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			if prev, ok := winners[a.IP]; ok {
				dup = append(dup, fmt.Sprintf("%s to %s and %s", a.IP, prev, dev))
				return
			}
			winners[a.IP] = dev
		}(fmt.Sprintf("dev-g%d", i))
	}
	close(start)
	wg.Wait()

	require.Empty(t, dup, "an address was handed out twice")
	require.LessOrEqual(t, len(winners), 3)
	for _, err := range errs {
		require.True(t, errors.Is(err, ipam.ErrPoolExhausted), "loser: %v", err)
	}
	inPool, err := backend.GetAllocationsByPool(ctx, "pool-c")
	require.NoError(t, err)
	active := make(map[netip.Addr]string)
	for _, a := range inPool {
		if a.Status == ipam.AllocationStatusActive {
			active[a.IP] = a.DeviceID
		}
	}
	require.Equal(t, winners, active)
}
