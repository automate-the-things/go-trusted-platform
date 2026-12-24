// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build kubernetes

package kubenet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// storeClient is an in-memory backends.QuicBaaSClient. It behaves as the
// client the backend's own tests use, which is not exported.
type storeClient struct {
	mu   sync.Mutex
	rows map[string]map[uint64][]byte
	// onPut, when set, runs before a row is written.
	onPut func(entityType string)
}

var _ backends.QuicBaaSClient = (*storeClient)(nil)

func (c *storeClient) IsStarted() bool { return true }

func (c *storeClient) Put(_ context.Context, entityType string, id uint64, data []byte) error {
	if c.onPut != nil {
		c.onPut(entityType)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rows == nil {
		c.rows = map[string]map[uint64][]byte{}
	}
	if c.rows[entityType] == nil {
		c.rows[entityType] = map[uint64][]byte{}
	}
	c.rows[entityType][id] = slices.Clone(data)
	return nil
}

func (c *storeClient) Get(_ context.Context, entityType string, id uint64) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	data, ok := c.rows[entityType][id]
	return slices.Clone(data), ok, nil
}

func (c *storeClient) Delete(_ context.Context, entityType string, id uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.rows[entityType], id)
	return nil
}

func (c *storeClient) List(_ context.Context, entityType string, _ uint64, _ string) ([]*service.Entity, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*service.Entity
	for id, data := range c.rows[entityType] {
		out = append(out, &service.Entity{ID: id, Data: slices.Clone(data)})
	}
	return out, "", nil
}

func (c *storeClient) Query(ctx context.Context, entityType, _ string, _ []byte) ([]*service.Entity, error) {
	out, _, err := c.List(ctx, entityType, 0, "")
	return out, err
}

// faultyAllocator runs a hook before CreatePool and DeletePool; a hook that
// returns an error replaces the call.
type faultyAllocator struct {
	ipam.Allocator
	onCreate func(pool *ipam.Pool) error
	onDelete func(poolID string) error
}

func (f *faultyAllocator) CreatePool(ctx context.Context, pool *ipam.Pool) error {
	if f.onCreate != nil {
		if err := f.onCreate(pool); err != nil {
			return err
		}
	}
	return f.Allocator.CreatePool(ctx, pool)
}

func (f *faultyAllocator) DeletePool(ctx context.Context, poolID string) error {
	if f.onDelete != nil {
		if err := f.onDelete(poolID); err != nil {
			return err
		}
	}
	return f.Allocator.DeletePool(ctx, poolID)
}

func testPlan(t *testing.T) *netplan.Plan {
	t.Helper()
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	require.NoError(t, err)
	return plan
}

func newReserver(t *testing.T, alloc ipam.Allocator) *Reserver {
	t.Helper()
	r, err := NewReserver(alloc, testPlan(t))
	require.NoError(t, err)
	return r
}

// forEachBackend runs one test against both IPAM backends.
func forEachBackend(t *testing.T, run func(t *testing.T, alloc ipam.Allocator)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) { run(t, backends.NewMemoryBackend()) })
	t.Run("quicbaas", func(t *testing.T) {
		alloc, err := backends.NewQuicBaaSBackend(&storeClient{}, nil)
		require.NoError(t, err)
		run(t, alloc)
	})
}

func poolIDs(t *testing.T, alloc ipam.Allocator) []string {
	t.Helper()
	pools, err := alloc.ListPools(context.Background())
	require.NoError(t, err)
	ids := make([]string, 0, len(pools))
	for _, p := range pools {
		ids = append(ids, p.ID)
	}
	slices.Sort(ids)
	return ids
}

// assertNoOverlapPerVRF checks every pair of pools of each VRF.
func assertNoOverlapPerVRF(t *testing.T, alloc ipam.Allocator) {
	t.Helper()
	pools, err := alloc.ListPools(context.Background())
	require.NoError(t, err)
	for i, a := range pools {
		for _, b := range pools[i+1:] {
			if a.VRF == b.VRF {
				assert.Falsef(t, a.CIDR.Overlaps(b.CIDR), "%s %s overlaps %s %s", a.ID, a.CIDR, b.ID, b.CIDR)
			}
		}
	}
}

func foreignPool(id, vrf, cidr string) *ipam.Pool {
	return &ipam.Pool{ID: id, Name: id, VRF: vrf, CIDR: netip.MustParsePrefix(cidr)}
}

func TestReserve_PodAndServiceDisjoint(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx := context.Background()
		got, err := newReserver(t, alloc).Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 23})
		require.NoError(t, err)

		assert.Equal(t, "tenant-a", got.VRF)
		assert.Equal(t, "c1", got.Cluster)
		assert.Equal(t, 20, got.Pod.Bits())
		assert.Equal(t, 23, got.Service.Bits())
		assert.False(t, got.Pod.Overlaps(got.Service))

		for id, want := range map[string]netip.Prefix{got.PodPoolID: got.Pod, got.ServicePoolID: got.Service} {
			pool, err := alloc.GetPool(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, want, pool.CIDR)
			assert.Equal(t, "tenant-a", pool.VRF)
		}

		// The Pod range's anycast gateway is never handed to a Pod.
		gw, err := netplan.AnycastGateway(got.Pod)
		require.NoError(t, err)
		first, err := alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: got.PodPoolID, DeviceID: "pod"})
		require.NoError(t, err)
		assert.NotEqual(t, gw, first.IP)
		pod, err := alloc.GetPool(ctx, got.PodPoolID)
		require.NoError(t, err)
		assert.True(t, pod.IsReserved(gw))
	})
}

func TestReserve_AvoidsEveryPoolOfTheVRF(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx := context.Background()
		require.NoError(t, alloc.CreatePool(ctx, foreignPool("subnet-1", "tenant-a", "10.4.192.0/24")))
		require.NoError(t, alloc.CreatePool(ctx, foreignPool("subnet-2", "tenant-a", "10.4.208.128/25")))
		require.NoError(t, alloc.CreatePool(ctx, foreignPool("elsewhere", "tenant-b", "10.4.224.0/20")))

		got, err := newReserver(t, alloc).Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 24})
		require.NoError(t, err)
		assert.Equal(t, "10.4.224.0/20", got.Pod.String(), "the first /20 no pool of the VRF touches")
		assert.Equal(t, "10.4.193.0/24", got.Service.String(), "the first /24 no pool of the VRF touches")
		assertNoOverlapPerVRF(t, alloc)

		// One /20 and one /24 are free: a narrow Pod range does not break up
		// the only block the service range fits.
		for i, cidr := range []string{
			"10.4.208.0/20", "10.4.224.0/20", "10.4.240.0/21", "10.4.248.0/22", "10.4.252.0/23", "10.4.254.0/24",
		} {
			require.NoError(t, alloc.CreatePool(ctx, foreignPool(fmt.Sprintf("full-%d", i), "tenant-c", cidr)))
		}
		got, err = newReserver(t, alloc).Reserve(ctx, Request{VRF: "tenant-c", Cluster: "c1", PodBits: 24, ServiceBits: 20})
		require.NoError(t, err)
		assert.Equal(t, "10.4.255.0/24", got.Pod.String())
		assert.Equal(t, "10.4.192.0/20", got.Service.String())
	})
}

func TestReserve_TwoClustersOneVRF_NoOverlap(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx := context.Background()
		r := newReserver(t, alloc)

		t.Run("in turn", func(t *testing.T) {
			a, err := r.Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: 22, ServiceBits: 25})
			require.NoError(t, err)
			b, err := r.Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c2", PodBits: 23, ServiceBits: 24})
			require.NoError(t, err)
			require.NoError(t, r.Release(ctx, "tenant-a", "c1"))
			_, err = r.Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c3", PodBits: 24, ServiceBits: 22})
			require.NoError(t, err)
			assert.False(t, a.Pod.Overlaps(b.Pod))
			assertNoOverlapPerVRF(t, alloc)
		})

		// Two Reservers share no lock: the IPAM's own refusal keeps them
		// apart and each call takes the next free prefix.
		t.Run("at once from two reservers", func(t *testing.T) {
			reservers := []*Reserver{newReserver(t, alloc), newReserver(t, alloc)}
			const clusters = 8
			errs := make([]error, clusters)
			var wg sync.WaitGroup
			for i := range clusters {
				wg.Go(func() {
					_, errs[i] = reservers[i%2].Reserve(ctx, Request{
						VRF: "tenant-p", Cluster: fmt.Sprintf("c%d", i), PodBits: 23, ServiceBits: 26,
					})
				})
			}
			wg.Wait()
			for i, err := range errs {
				assert.NoErrorf(t, err, "cluster c%d", i)
			}
			assertNoOverlapPerVRF(t, alloc)
		})

		// The names are escaped into the pool IDs, so no two pairs of VRF
		// and cluster share a pool.
		t.Run("names holding the separator", func(t *testing.T) {
			a, err := r.Reserve(ctx, Request{VRF: "x:y", Cluster: "z", PodBits: 26, ServiceBits: 28})
			require.NoError(t, err)
			b, err := r.Reserve(ctx, Request{VRF: "x", Cluster: "y:z", PodBits: 26, ServiceBits: 28})
			require.NoError(t, err)
			assert.NotEqual(t, a.PodPoolID, b.PodPoolID)
			assert.Equal(t, "x", b.VRF)
		})
	})
}

func TestReserve_TwoVRFs_MayReuseRange(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx := context.Background()
		r := newReserver(t, alloc)
		a, err := r.Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: 19, ServiceBits: 20})
		require.NoError(t, err)
		b, err := r.Reserve(ctx, Request{VRF: "tenant-b", Cluster: "c1", PodBits: 19, ServiceBits: 20})
		require.NoError(t, err)
		assert.Equal(t, a.Pod, b.Pod)
		assert.Equal(t, a.Service, b.Service)
		assert.NotEqual(t, a.PodPoolID, b.PodPoolID)
		assert.NotEqual(t, a.ServicePoolID, b.ServicePoolID)
	})
}

func TestReserve_InsideTenantRange(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		plan := testPlan(t)
		tenant, ok := plan.Range(netplan.RangeTenantDefault)
		require.True(t, ok)
		r := newReserver(t, alloc)
		for i, bits := range [][2]int{{20, 23}, {24, 24}, {30, 30}, {23, 20}} {
			got, err := r.Reserve(context.Background(), Request{
				VRF: "tenant-a", Cluster: fmt.Sprintf("c%d", i), PodBits: bits[0], ServiceBits: bits[1],
			})
			require.NoError(t, err)
			for _, p := range []netip.Prefix{got.Pod, got.Service} {
				assert.Truef(t, tenant.Contains(p.Addr()) && p.Bits() >= tenant.Bits(), "%s is outside %s", p, tenant)
				assert.NoError(t, plan.CheckTenantSubnet(p))
			}
		}
	})
}

func TestReserve_Idempotent(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx := context.Background()
		req := Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 23}
		first, err := newReserver(t, alloc).Reserve(ctx, req)
		require.NoError(t, err)
		before := poolIDs(t, alloc)

		// A second Reserver holds no state of the first: the ranges are read
		// from the IPAM.
		r := newReserver(t, alloc)
		again, err := r.Reserve(ctx, req)
		require.NoError(t, err)
		assert.Equal(t, first, again)
		got, err := r.Get(ctx, "tenant-a", "c1")
		require.NoError(t, err)
		assert.Equal(t, first, got)
		assert.Equal(t, before, poolIDs(t, alloc))

		_, err = r.Get(ctx, "tenant-a", "c2")
		assert.ErrorIs(t, err, ErrClusterUnknown{VRF: "tenant-a", Cluster: "c2"})

		// An interrupted Reserve left one pool: the next one completes it,
		// and a left pool of another length is taken again.
		for _, tc := range []struct {
			name    string
			podBits int
		}{{"same length", 20}, {"other length", 21}} {
			t.Run(tc.name, func(t *testing.T) {
				require.NoError(t, alloc.DeletePool(ctx, first.ServicePoolID))
				_, err := r.Get(ctx, "tenant-a", "c1")
				require.ErrorIs(t, err, ErrClusterUnknown{VRF: "tenant-a", Cluster: "c1"})
				got, err := r.Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: tc.podBits, ServiceBits: 23})
				require.NoError(t, err)
				assert.Equal(t, tc.podBits, got.Pod.Bits())
				assert.Equal(t, before, poolIDs(t, alloc))
				assertNoOverlapPerVRF(t, alloc)
			})
		}
	})
}

func TestReserve_Exhausted_Typed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		taken    []string
		pod, svc int
		wantBits int
	}{
		{"nothing left", []string{"10.4.192.0/18"}, 24, 26, 24},
		{"no room for the service range", []string{"10.4.192.0/19"}, 19, 24, 24},
		{"free space too fragmented", []string{"10.4.200.0/24", "10.4.216.0/24", "10.4.224.0/19"}, 20, 24, 20},
		{"both cannot be the whole range", nil, 18, 18, 18},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
				ctx := context.Background()
				for i, cidr := range tc.taken {
					require.NoError(t, alloc.CreatePool(ctx, foreignPool(fmt.Sprintf("taken-%d", i), "tenant-a", cidr)))
				}
				before := poolIDs(t, alloc)
				_, err := newReserver(t, alloc).Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: tc.pod, ServiceBits: tc.svc})
				var exhausted ErrRangeExhausted
				require.ErrorAs(t, err, &exhausted)
				assert.Equal(t, ErrRangeExhausted{
					VRF: "tenant-a", Bits: tc.wantBits, Within: netip.MustParsePrefix("10.4.192.0/18"),
				}, exhausted)
				assert.Equal(t, before, poolIDs(t, alloc), "a failed reservation leaves nothing")
			})
		})
	}
}

func TestReserve_BadSize_Typed(t *testing.T) {
	size := func(name string, bits int) error {
		return ErrRangeSize{Range: name, Bits: bits, Min: 18, Max: 30}
	}
	for _, tc := range []struct {
		name string
		req  Request
		want error
	}{
		{"no Pod length", Request{VRF: "v", Cluster: "c", ServiceBits: 23}, size("pod", 0)},
		{"no service length", Request{VRF: "v", Cluster: "c", PodBits: 20}, size("service", 0)},
		{"wider than the tenant range", Request{VRF: "v", Cluster: "c", PodBits: 17, ServiceBits: 23}, size("pod", 17)},
		{"no room for a workload", Request{VRF: "v", Cluster: "c", PodBits: 20, ServiceBits: 31}, size("service", 31)},
		{"negative", Request{VRF: "v", Cluster: "c", PodBits: -1, ServiceBits: 23}, size("pod", -1)},
		{"past IPv4", Request{VRF: "v", Cluster: "c", PodBits: 64, ServiceBits: 23}, size("pod", 64)},
		{"empty VRF is the platform's scope", Request{Cluster: "c", PodBits: 20, ServiceBits: 23}, ErrRequired{Field: "VRF"}},
		{"empty cluster", Request{VRF: "v", PodBits: 20, ServiceBits: 23}, ErrRequired{Field: "cluster"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
				_, err := newReserver(t, alloc).Reserve(context.Background(), tc.req)
				require.ErrorIs(t, err, tc.want)
				assert.Empty(t, poolIDs(t, alloc))
			})
		})
	}

	t.Run("missing dependencies", func(t *testing.T) {
		_, err := NewReserver(nil, testPlan(t))
		require.ErrorIs(t, err, ErrRequired{Field: "allocator"})
		_, err = NewReserver(backends.NewMemoryBackend(), nil)
		require.ErrorIs(t, err, ErrRequired{Field: "network plan"})
	})
}

func TestReserve_ServicePoolFails_PodPoolRolledBack(t *testing.T) {
	errStore := errors.New("store down")
	req := Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 23}

	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var created []string
		faulty := &faultyAllocator{Allocator: alloc}
		faulty.onCreate = func(pool *ipam.Pool) error {
			if len(created) == 1 {
				// The caller's context ends with the failure: the pool
				// created before is still taken back.
				cancel()
				return errStore
			}
			created = append(created, pool.ID)
			return nil
		}
		r := newReserver(t, faulty)
		_, err := r.Reserve(ctx, req)
		require.ErrorIs(t, err, errStore)
		require.Len(t, created, 1, "one pool was created before the failure")
		assert.Empty(t, poolIDs(t, alloc))

		faulty.onCreate = nil
		_, err = r.Reserve(context.Background(), req)
		require.NoError(t, err, "the cluster can be reserved after the failure")
	})

	t.Run("a failed roll-back is reported", func(t *testing.T) {
		errDelete := errors.New("delete refused")
		calls := 0
		r := newReserver(t, &faultyAllocator{
			Allocator: backends.NewMemoryBackend(),
			onCreate: func(*ipam.Pool) error {
				if calls++; calls > 1 {
					return errStore
				}
				return nil
			},
			onDelete: func(string) error { return errDelete },
		})
		_, err := r.Reserve(context.Background(), req)
		require.ErrorIs(t, err, errStore)
		require.ErrorIs(t, err, errDelete)
	})
}

// TestReserve_ConflictsUpToTheLastAttempt lets the service pool conflict on
// every attempt but the last, and then on the last one too.
func TestReserve_ConflictsUpToTheLastAttempt(t *testing.T) {
	req := Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 23}
	serviceID := poolID(req.VRF, req.Cluster, rangeService)
	for _, tc := range []struct {
		name      string
		conflicts int
		want      error
	}{
		{"the last attempt succeeds", maxReserveAttempts - 1, nil},
		{"every attempt conflicts", maxReserveAttempts, ipam.ErrPoolCIDROverlaps},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
				seen := 0
				r := newReserver(t, &faultyAllocator{Allocator: alloc, onCreate: func(pool *ipam.Pool) error {
					if pool.ID == serviceID && seen < tc.conflicts {
						seen++
						return ipam.ErrPoolCIDROverlaps
					}
					return nil
				}})
				got, err := r.Reserve(context.Background(), req)
				assert.Equal(t, tc.conflicts, seen)
				if tc.want != nil {
					require.ErrorIs(t, err, tc.want)
					assert.Empty(t, poolIDs(t, alloc), "a failed reservation leaves nothing")
					return
				}
				require.NoError(t, err)
				held, err := r.Get(context.Background(), req.VRF, req.Cluster)
				require.NoError(t, err)
				assert.Equal(t, held, got)
			})
		})
	}
}

// TestReserve_SameClusterTwoReservers_CancelledCallKeepsOthersPools pauses
// one Reserver after its first pool while a second one, on the same
// allocator, asks for the same cluster, and then ends the first call's
// context: its roll-back must not touch what the second call returns.
func TestReserve_SameClusterTwoReservers_CancelledCallKeepsOthersPools(t *testing.T) {
	req := Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 23}
	for _, tc := range []struct {
		name string
		// other is what the second caller asks; another length makes it drop
		// a pool that it finds alone.
		other Request
	}{
		{"same lengths", req},
		{"other lengths", Request{VRF: "tenant-a", Cluster: "c1", PodBits: 21, ServiceBits: 24}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				paused, resume := make(chan struct{}), make(chan struct{})
				calls := 0
				first := newReserver(t, &faultyAllocator{Allocator: alloc, onCreate: func(*ipam.Pool) error {
					if calls++; calls == 2 {
						close(paused)
						<-resume
						return ctx.Err()
					}
					return nil
				}})
				second := newReserver(t, alloc)

				firstErr := make(chan error, 1)
				go func() {
					_, err := first.Reserve(ctx, req)
					firstErr <- err
				}()
				<-paused

				// A caller that waits for the cluster still obeys its context.
				ended, end := context.WithCancel(context.Background())
				end()
				_, err := second.Reserve(ended, req)
				require.ErrorIs(t, err, context.Canceled)
				require.ErrorIs(t, second.Release(ended, "tenant-a", "c1"), context.Canceled)

				type result struct {
					ranges Ranges
					err    error
				}
				secondDone := make(chan result, 1)
				go func() {
					ranges, err := second.Reserve(context.Background(), tc.other)
					secondDone <- result{ranges, err}
				}()
				// The second call must not finish while the first one owns the
				// cluster; without the lock it returns here.
				var got result
				returned := false
				select {
				case got = <-secondDone:
					returned = true
				case <-time.After(50 * time.Millisecond):
				}
				cancel()
				close(resume)
				require.ErrorIs(t, <-firstErr, context.Canceled)
				if !returned {
					got = <-secondDone
				}
				require.NoError(t, got.err)

				held, err := second.Get(context.Background(), "tenant-a", "c1")
				require.NoError(t, err, "the second caller's ranges are complete")
				assert.Equal(t, got.ranges, held)
				assert.Equal(t, tc.other.PodBits, held.Pod.Bits())
				assert.False(t, returned, "the second call ran inside the first one")
			})
		})
	}

	clusterLocksMu.Lock()
	defer clusterLocksMu.Unlock()
	assert.Empty(t, clusterLocks, "no lock outlives its calls")
}

func TestRelease_FreesBoth(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx := context.Background()
		r := newReserver(t, alloc)
		req := Request{VRF: "tenant-a", Cluster: "c1", PodBits: 19, ServiceBits: 19}
		first, err := r.Reserve(ctx, req)
		require.NoError(t, err)

		// An address given back does not hold the range.
		_, err = alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: first.PodPoolID, DeviceID: "pod"})
		require.NoError(t, err)
		_, err = alloc.ReleaseByDeviceID(ctx, "pod")
		require.NoError(t, err)

		require.NoError(t, r.Release(ctx, "tenant-a", "c1"))
		assert.Empty(t, poolIDs(t, alloc))
		require.ErrorIs(t, r.Release(ctx, "tenant-a", "c1"), ErrClusterUnknown{VRF: "tenant-a", Cluster: "c1"})

		req.Cluster = "c2"
		second, err := r.Reserve(ctx, req)
		require.NoError(t, err)
		assert.Equal(t, first.Pod, second.Pod)
		assert.Equal(t, first.Service, second.Service)

		// One pool left by an interrupted release is released too.
		require.NoError(t, alloc.DeletePool(ctx, second.PodPoolID))
		require.NoError(t, r.Release(ctx, "tenant-a", "c2"))
		assert.Empty(t, poolIDs(t, alloc))
	})
}

func TestRelease_RefusedWhileAllocated(t *testing.T) {
	forEachBackend(t, func(t *testing.T, alloc ipam.Allocator) {
		ctx := context.Background()
		faulty := &faultyAllocator{Allocator: alloc}
		r := newReserver(t, faulty)
		ranges, err := r.Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 23})
		require.NoError(t, err)
		// The same address in the platform's scope holds nothing of the VRF.
		require.NoError(t, alloc.CreatePool(ctx, foreignPool("platform", "", "10.4.192.0/18")))
		_, err = alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: "platform", DeviceID: "host"})
		require.NoError(t, err)

		for _, poolID := range []string{ranges.PodPoolID, ranges.ServicePoolID} {
			t.Run(poolID, func(t *testing.T) {
				want := ErrRangeInUse{VRF: "tenant-a", Cluster: "c1", PoolID: poolID}
				take := func() {
					_, err := alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: poolID, DeviceID: "dev"})
					require.NoError(t, err)
				}
				giveBack := func() {
					n, err := alloc.ReleaseByDeviceID(ctx, "dev")
					require.NoError(t, err)
					require.Equal(t, 1, n)
				}

				take()
				faulty.onDelete = func(id string) error {
					assert.Failf(t, "pool deleted", "%s, although an address is held", id)
					return nil
				}
				require.ErrorIs(t, r.Release(ctx, "tenant-a", "c1"), want)
				got, err := r.Get(ctx, "tenant-a", "c1")
				require.NoError(t, err)
				assert.Equal(t, ranges, got, "a refused release keeps both ranges")
				giveBack()

				// The address is taken after Release looked, before the
				// pool is deleted: still refused, still both ranges.
				taken := false
				faulty.onDelete = func(id string) error {
					if id == poolID && !taken {
						taken = true
						take()
					}
					return nil
				}
				require.ErrorIs(t, r.Release(ctx, "tenant-a", "c1"), want)
				faulty.onDelete = nil
				got, err = r.Get(ctx, "tenant-a", "c1")
				require.NoError(t, err)
				assert.Equal(t, ranges, got, "a refused release keeps both ranges")
				giveBack()
			})
		}
		require.NoError(t, r.Release(ctx, "tenant-a", "c1"))
	})
}

// TestRelease_DuringAllocation_QuicBaaS releases a cluster while an
// allocation of its Pod range stands between its pool write and its own: the
// address is handed out, so the ranges must stay.
func TestRelease_DuringAllocation_QuicBaaS(t *testing.T) {
	ctx := context.Background()
	client := &storeClient{}
	alloc, err := backends.NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	r := newReserver(t, alloc)
	ranges, err := r.Reserve(ctx, Request{VRF: "tenant-a", Cluster: "c1", PodBits: 20, ServiceBits: 23})
	require.NoError(t, err)

	released := make(chan error, 1)
	client.onPut = func(entityType string) {
		if entityType != "ipam_allocation" {
			return
		}
		go func() { released <- r.Release(ctx, "tenant-a", "c1") }()
		// Release finishes here when nothing keeps it out.
		select {
		case err := <-released:
			released <- err
		case <-time.After(100 * time.Millisecond):
		}
	}
	_, err = alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: ranges.PodPoolID, DeviceID: "pod"})
	require.NoError(t, err)
	require.ErrorIs(t, <-released, ErrRangeInUse{VRF: "tenant-a", Cluster: "c1", PoolID: ranges.PodPoolID})
	got, err := r.Get(ctx, "tenant-a", "c1")
	require.NoError(t, err)
	assert.Equal(t, ranges, got)
}
