package backends

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

func newTestPoolEntityStore(t *testing.T) *poolEntityStore {
	t.Helper()
	s, err := newPoolEntityStore(newMemKVStore())
	if err != nil {
		t.Fatalf("newPoolEntityStore: %v", err)
	}
	return s
}

func entityTestPool(id, name, cidr string) *ipam.Pool {
	return &ipam.Pool{ID: id, Name: name, CIDR: netip.MustParsePrefix(cidr)}
}

func TestPoolEntityStore_CreateResolvesByIDNameAndCIDR(t *testing.T) {
	ctx := context.Background()
	s := newTestPoolEntityStore(t)
	if err := s.create(ctx, entityTestPool("p1", "mgmt", "10.0.0.0/24")); err != nil {
		t.Fatalf("create: %v", err)
	}

	for name, get := range map[string]func() (*ipam.Pool, error){
		"id":   func() (*ipam.Pool, error) { return s.get(ctx, "p1") },
		"name": func() (*ipam.Pool, error) { return s.getByName(ctx, "mgmt") },
		"cidr": func() (*ipam.Pool, error) { return s.getByCIDR(ctx, netip.MustParsePrefix("10.0.0.0/24")) },
	} {
		p, err := get()
		if err != nil {
			t.Fatalf("by %s: %v", name, err)
		}
		if p.ID != "p1" || p.Name != "mgmt" {
			t.Fatalf("by %s: got %+v", name, p)
		}
	}

	if _, err := s.get(ctx, "nope"); !errors.Is(err, ipam.ErrPoolNotFound) {
		t.Fatalf("get missing: %v, want ErrPoolNotFound", err)
	}
	if _, err := s.getByName(ctx, "nope"); !errors.Is(err, ipam.ErrPoolNotFound) {
		t.Fatalf("getByName missing: %v, want ErrPoolNotFound", err)
	}
	if _, err := s.getByCIDR(ctx, netip.MustParsePrefix("10.9.0.0/24")); !errors.Is(err, ipam.ErrPoolNotFound) {
		t.Fatalf("getByCIDR missing: %v, want ErrPoolNotFound", err)
	}
}

func TestPoolEntityStore_CreateRefusesDuplicates(t *testing.T) {
	ctx := context.Background()
	s := newTestPoolEntityStore(t)
	if err := s.create(ctx, entityTestPool("p1", "mgmt", "10.0.0.0/24")); err != nil {
		t.Fatalf("create: %v", err)
	}
	cases := []struct {
		pool *ipam.Pool
		want error
	}{
		{entityTestPool("p1", "other", "10.1.0.0/24"), ipam.ErrPoolAlreadyExists},
		{entityTestPool("p2", "mgmt", "10.1.0.0/24"), ipam.ErrPoolNameExists},
		{entityTestPool("p3", "other", "10.0.0.0/24"), ipam.ErrPoolCIDROverlaps},
	}
	for _, c := range cases {
		if err := s.create(ctx, c.pool); !errors.Is(err, c.want) {
			t.Fatalf("create %+v: %v, want %v", c.pool, err, c.want)
		}
	}
	// A refused create leaves nothing behind: the losers resolve nowhere.
	for _, id := range []string{"p2", "p3"} {
		if _, err := s.get(ctx, id); !errors.Is(err, ipam.ErrPoolNotFound) {
			t.Fatalf("refused pool %s stored: %v", id, err)
		}
	}
	if p, err := s.getByName(ctx, "mgmt"); err != nil || p.ID != "p1" {
		t.Fatalf("name index moved: %+v, %v", p, err)
	}
}

// failingQueryPoolDAO is the pool DAO with a QueryByIndex that always fails,
// as a storage outage would.
type failingQueryPoolDAO struct {
	quicbaassdk.QRDBGenericDAO[*poolEntity]
	err error
}

func (d failingQueryPoolDAO) QueryByIndex(context.Context, string, any) ([]*poolEntity, error) {
	return nil, d.err
}

// TestPoolEntityStore_UniqueConflictReturnsQueryErrors: a QueryByIndex
// failure is a storage error, never "no conflict". create and update return
// an ipam.ErrStorageOperation for the query, not nil and not a conflict.
func TestPoolEntityStore_UniqueConflictReturnsQueryErrors(t *testing.T) {
	ctx := context.Background()
	s := newTestPoolEntityStore(t)
	if err := s.create(ctx, entityTestPool("p1", "mgmt", "10.0.0.0/24")); err != nil {
		t.Fatalf("create: %v", err)
	}
	queryErr := errors.New("index unavailable")
	s.dao = failingQueryPoolDAO{QRDBGenericDAO: s.dao, err: queryErr}

	check := func(op string, err error) {
		t.Helper()
		var storageErr *ipam.ErrStorageOperation
		if !errors.As(err, &storageErr) {
			t.Fatalf("%s: %v, want an ErrStorageOperation", op, err)
		}
		if storageErr.Operation != "query" || !errors.Is(err, queryErr) {
			t.Fatalf("%s: %+v, want the query error", op, storageErr)
		}
		for _, conflict := range []error{ipam.ErrPoolAlreadyExists, ipam.ErrPoolNameExists, ipam.ErrPoolCIDROverlaps} {
			if errors.Is(err, conflict) {
				t.Fatalf("%s: %v reads as a conflict", op, err)
			}
		}
	}
	// The name is taken, so the store refuses the write and create asks
	// the indexes which one: the failed query is the answer.
	check("create", s.create(ctx, entityTestPool("p2", "mgmt", "10.1.0.0/24")))
	// update checks the indexes before its Save.
	check("update", s.update(ctx, entityTestPool("p1", "renamed", "10.0.0.0/24")))
}

func TestPoolEntityStore_ConcurrentCreateOneWinner(t *testing.T) {
	for _, distinctIDs := range []bool{false, true} {
		t.Run(fmt.Sprintf("distinctIDs=%v", distinctIDs), func(t *testing.T) {
			ctx := context.Background()
			s := newTestPoolEntityStore(t)
			const n = 16
			var wg sync.WaitGroup
			errs := make([]error, n)
			for i := 0; i < n; i++ {
				id := "p"
				if distinctIDs {
					id = fmt.Sprintf("p%d", i)
				}
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					errs[i] = s.create(ctx, entityTestPool(id, "same", "10.0.0.0/24"))
				}(i)
			}
			wg.Wait()
			wins := 0
			for _, err := range errs {
				switch {
				case err == nil:
					wins++
				case errors.Is(err, ipam.ErrPoolAlreadyExists),
					errors.Is(err, ipam.ErrPoolNameExists),
					errors.Is(err, ipam.ErrPoolCIDROverlaps):
				default:
					t.Fatalf("unexpected error: %v", err)
				}
			}
			if wins != 1 {
				t.Fatalf("%d creates won, want 1", wins)
			}
			pools, err := s.list(ctx)
			if err != nil || len(pools) != 1 {
				t.Fatalf("stored %d pools (%v), want 1", len(pools), err)
			}
		})
	}
}

func TestPoolEntityStore_ListPagesThroughDAO(t *testing.T) {
	ctx := context.Background()
	s := newTestPoolEntityStore(t)
	s.pageSize = 2
	const n = 5
	for i := 0; i < n; i++ {
		p := entityTestPool(fmt.Sprintf("p%d", i), fmt.Sprintf("pool-%d", i), fmt.Sprintf("10.%d.0.0/24", i))
		if err := s.create(ctx, p); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	pools, err := s.list(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	seen := map[string]bool{}
	for _, p := range pools {
		seen[p.ID] = true
	}
	if len(pools) != n || len(seen) != n {
		t.Fatalf("list returned %d pools (%d distinct), want %d", len(pools), len(seen), n)
	}
}
