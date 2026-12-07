package backends

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

func newTestAllocationEntityStore(t *testing.T) *allocationEntityStore {
	t.Helper()
	s, err := newAllocationEntityStore(qrdbsdk.NewMemoryKVStore())
	if err != nil {
		t.Fatalf("newAllocationEntityStore: %v", err)
	}
	return s
}

func entityTestAllocation(poolID, ip, device string) *ipam.Allocation {
	return &ipam.Allocation{
		ID:       "a-" + ip + "-" + device,
		PoolID:   poolID,
		IP:       netip.MustParseAddr(ip),
		DeviceID: device,
		Status:   ipam.AllocationStatusActive,
	}
}

func TestAllocationEntityStore_CreateResolvesByAddressAndPool(t *testing.T) {
	ctx := context.Background()
	s := newTestAllocationEntityStore(t)
	for _, a := range []*ipam.Allocation{
		entityTestAllocation("p1", "10.0.0.10", "d1"),
		entityTestAllocation("p1", "10.0.0.11", "d2"),
		entityTestAllocation("p2", "10.1.0.10", "d3"),
	} {
		if err := s.create(ctx, a); err != nil {
			t.Fatalf("create %s: %v", a.IP, err)
		}
	}
	got, err := s.get(ctx, netip.MustParseAddr("10.0.0.11"))
	if err != nil || got.DeviceID != "d2" || got.PoolID != "p1" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if _, err := s.get(ctx, netip.MustParseAddr("10.0.0.99")); !errors.Is(err, ipam.ErrAllocationNotFound) {
		t.Fatalf("get missing = %v, want ErrAllocationNotFound", err)
	}
	byPool, err := s.listByPool(ctx, "p1")
	if err != nil || len(byPool) != 2 {
		t.Fatalf("listByPool(p1) = %d (%v), want 2", len(byPool), err)
	}
	byPool, err = s.listByPool(ctx, "p3")
	if err != nil || len(byPool) != 0 {
		t.Fatalf("listByPool(p3) = %d (%v), want 0", len(byPool), err)
	}
}

func TestAllocationEntityStore_CreateRefusesActiveHolder(t *testing.T) {
	ctx := context.Background()
	s := newTestAllocationEntityStore(t)
	if err := s.create(ctx, entityTestAllocation("p1", "10.0.0.10", "d1")); err != nil {
		t.Fatal(err)
	}
	err := s.create(ctx, entityTestAllocation("p1", "10.0.0.10", "d2"))
	var conflict *ipam.ErrIPConflict
	if !errors.As(err, &conflict) || conflict.DeviceID != "d1" {
		t.Fatalf("second create = %v, want ErrIPConflict held by d1", err)
	}
	got, err := s.get(ctx, netip.MustParseAddr("10.0.0.10"))
	if err != nil || got.DeviceID != "d1" {
		t.Fatalf("holder after refused create = %+v, %v", got, err)
	}
}

func TestAllocationEntityStore_ReleasedAddressIsReusable(t *testing.T) {
	ctx := context.Background()
	s := newTestAllocationEntityStore(t)
	if err := s.release(ctx, netip.MustParseAddr("10.0.0.10")); err != nil {
		t.Fatalf("release of a free address: %v", err)
	}
	if err := s.create(ctx, entityTestAllocation("p1", "10.0.0.10", "d2")); err != nil {
		t.Fatal(err)
	}
	got, err := s.get(ctx, netip.MustParseAddr("10.0.0.10"))
	if err != nil || got.DeviceID != "d2" || got.Status != ipam.AllocationStatusActive {
		t.Fatalf("holder = %+v, %v", got, err)
	}

	if err := s.release(ctx, netip.MustParseAddr("10.0.0.10")); err != nil {
		t.Fatalf("release: %v", err)
	}
	if _, err := s.get(ctx, netip.MustParseAddr("10.0.0.10")); !errors.Is(err, ipam.ErrAllocationNotFound) {
		t.Fatalf("get after release = %v", err)
	}
	if left, err := s.listByPool(ctx, "p1"); err != nil || len(left) != 0 {
		t.Fatalf("listByPool after release = %d (%v), want 0", len(left), err)
	}
	if err := s.create(ctx, entityTestAllocation("p1", "10.0.0.10", "d3")); err != nil {
		t.Fatalf("create after release: %v", err)
	}
}

// Racing allocations of one address hand it out exactly once (run with -race).
func TestAllocationEntityStore_ConcurrentCreateOneWinner(t *testing.T) {
	ctx := context.Background()
	s := newTestAllocationEntityStore(t)
	const n = 16
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = s.create(ctx, entityTestAllocation("p1", "10.0.0.10", fmt.Sprintf("d%d", i)))
		}(i)
	}
	wg.Wait()
	wins := 0
	for _, err := range errs {
		var conflict *ipam.ErrIPConflict
		switch {
		case err == nil:
			wins++
		case errors.As(err, &conflict):
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d creates won, want 1", wins)
	}
	all, err := s.listByPool(ctx, "p1")
	if err != nil || len(all) != 1 {
		t.Fatalf("stored %d allocations (%v), want 1", len(all), err)
	}
}
