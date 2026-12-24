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
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
)

const (
	rangePod     = "pod"
	rangeService = "service"

	// maxRangeBits is the longest IPv4 prefix netplan.Plan.CheckTenantSubnet
	// accepts.
	maxRangeBits = 30

	// maxReserveAttempts bounds how often Reserve looks again after another
	// writer took the prefix it had chosen.
	maxReserveAttempts = 32

	// rollbackTimeout bounds the roll-back of a failed Reserve or Release,
	// which runs also when the caller's context has ended.
	rollbackTimeout = 30 * time.Second
)

// Request asks for the ranges of one cluster.
type Request struct {
	// VRF is the key of the tenant's VRF. It is required: the empty VRF is
	// the platform's own scope.
	VRF string
	// Cluster names the cluster inside the VRF.
	Cluster string
	// PodBits and ServiceBits are the prefix lengths of the Pod range and
	// the service range. Both are required.
	PodBits, ServiceBits int
}

// Ranges are the ranges a cluster holds.
type Ranges struct {
	// VRF and Cluster name the cluster.
	VRF, Cluster string
	// Pod and Service are the two ranges.
	Pod, Service netip.Prefix
	// PodPoolID and ServicePoolID are the IPAM pools of the ranges.
	PodPoolID, ServicePoolID string
}

// Reserver takes cluster ranges from the IPAM and gives them back. It keeps
// no state of its own: what a cluster holds is read from the IPAM's pools.
// It is safe for concurrent use.
type Reserver struct {
	alloc  ipam.Allocator
	plan   *netplan.Plan
	tenant netip.Prefix

	// mu keeps the calls of this Reserver from interleaving. Between
	// Reservers lockCluster keeps the calls for one cluster apart, and for
	// two clusters the IPAM's refusal of an overlapping pool decides.
	mu sync.Mutex
}

// clusterLock is held by the one call that reads and writes a cluster's
// pools; users counts the holder and the waiters.
type clusterLock struct {
	held  chan struct{}
	users int
}

// clusterLocks are the locks in use, by VRF and cluster. They are shared by
// every Reserver of the process, because a cluster's pools have fixed IDs: a
// call that rolls back, or drops a left pool, must not meet the pools another
// call has just returned. Processes need no lock between them, as the stored
// IPAM backend has a single writer.
var (
	clusterLocksMu sync.Mutex
	clusterLocks   = map[[2]string]*clusterLock{}
)

// lockCluster waits until no other call works on the cluster's pools, or
// until ctx ends. The returned function gives the lock back.
func lockCluster(ctx context.Context, vrf, cluster string) (func(), error) {
	key := [2]string{vrf, cluster}
	clusterLocksMu.Lock()
	lock := clusterLocks[key]
	if lock == nil {
		lock = &clusterLock{held: make(chan struct{}, 1)}
		clusterLocks[key] = lock
	}
	lock.users++
	clusterLocksMu.Unlock()

	leave := func() {
		clusterLocksMu.Lock()
		defer clusterLocksMu.Unlock()
		if lock.users--; lock.users == 0 {
			delete(clusterLocks, key)
		}
	}
	select {
	case lock.held <- struct{}{}:
		return func() { <-lock.held; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}

// NewReserver returns a Reserver that takes ranges from alloc inside the
// tenant range of plan.
func NewReserver(alloc ipam.Allocator, plan *netplan.Plan) (*Reserver, error) {
	if alloc == nil {
		return nil, ErrRequired{Field: "allocator"}
	}
	if plan == nil {
		return nil, ErrRequired{Field: "network plan"}
	}
	tenant, ok := plan.Range(netplan.RangeTenantDefault)
	if !ok {
		return nil, ErrRequired{Field: "tenant range of the network plan"}
	}
	return &Reserver{alloc: alloc, plan: plan, tenant: tenant}, nil
}

// Reserve takes a Pod range and a service range for a cluster: free prefixes
// of the asked lengths that overlap no pool of the VRF. Both are created or
// neither is. A cluster that already holds its ranges gets the same ones
// back, whatever lengths are asked.
func (r *Reserver) Reserve(ctx context.Context, req Request) (Ranges, error) {
	if err := checkNames(req.VRF, req.Cluster); err != nil {
		return Ranges{}, err
	}
	if err := r.checkBits(rangePod, req.PodBits); err != nil {
		return Ranges{}, err
	}
	if err := r.checkBits(rangeService, req.ServiceBits); err != nil {
		return Ranges{}, err
	}

	unlock, err := lockCluster(ctx, req.VRF, req.Cluster)
	if err != nil {
		return Ranges{}, err
	}
	defer unlock()
	r.mu.Lock()
	defer r.mu.Unlock()

	var created []string
	fail := func(err error) (Ranges, error) {
		return Ranges{}, errors.Join(err, r.rollBack(ctx, created))
	}
	var conflict error
	for range maxReserveAttempts {
		held, err := r.read(ctx, req.VRF, req.Cluster)
		if err != nil {
			return fail(err)
		}
		if held.complete() {
			return held.ranges(req.VRF, req.Cluster), nil
		}
		// One pool alone is what an interrupted call left. It is kept when
		// it has the asked length.
		if held, err = r.dropOtherLength(ctx, req, held); err != nil {
			return fail(err)
		}
		missing, err := r.choose(ctx, req, held)
		if err != nil {
			return fail(err)
		}
		conflict = nil
		for _, pool := range missing {
			err := r.alloc.CreatePool(ctx, pool)
			if err == nil {
				created = append(created, pool.ID)
				continue
			}
			if !isConflict(err) {
				// The write may have been stored although it reported an
				// error, so this pool is rolled back too.
				created = append(created, pool.ID)
				return fail(err)
			}
			conflict = err
			break
		}
		if conflict == nil {
			return held.with(req, missing).ranges(req.VRF, req.Cluster), nil
		}
	}
	return fail(conflict)
}

// Get returns the ranges a cluster holds, or ErrClusterUnknown.
func (r *Reserver) Get(ctx context.Context, vrf, cluster string) (Ranges, error) {
	if err := checkNames(vrf, cluster); err != nil {
		return Ranges{}, err
	}
	held, err := r.read(ctx, vrf, cluster)
	if err != nil {
		return Ranges{}, err
	}
	if !held.complete() {
		return Ranges{}, ErrClusterUnknown{VRF: vrf, Cluster: cluster}
	}
	return held.ranges(vrf, cluster), nil
}

// Release gives both ranges of a cluster back. It returns ErrRangeInUse, and
// keeps both, while an address of either is allocated.
func (r *Reserver) Release(ctx context.Context, vrf, cluster string) error {
	if err := checkNames(vrf, cluster); err != nil {
		return err
	}

	unlock, err := lockCluster(ctx, vrf, cluster)
	if err != nil {
		return err
	}
	defer unlock()
	r.mu.Lock()
	defer r.mu.Unlock()

	held, err := r.read(ctx, vrf, cluster)
	if err != nil {
		return err
	}
	pools := held.pools()
	if len(pools) == 0 {
		return ErrClusterUnknown{VRF: vrf, Cluster: cluster}
	}
	for _, pool := range pools {
		allocs, err := r.alloc.GetAllocationsByPool(ctx, pool.ID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(allocs, isHeld) {
			return ErrRangeInUse{VRF: vrf, Cluster: cluster, PoolID: pool.ID}
		}
	}
	for i, pool := range pools {
		err := r.alloc.DeletePool(ctx, pool.ID)
		switch {
		case err == nil, errors.Is(err, ipam.ErrPoolNotFound):
		case errors.Is(err, ipam.ErrPoolHasAllocations):
			// An address was taken since the check: put back what is gone.
			return errors.Join(
				ErrRangeInUse{VRF: vrf, Cluster: cluster, PoolID: pool.ID},
				r.restore(ctx, pools[:i]),
			)
		default:
			return err
		}
	}
	return nil
}

// heldPools are the pools a cluster has in the IPAM; nil is a missing one.
type heldPools struct {
	pod, service *ipam.Pool
}

func (h heldPools) complete() bool { return h.pod != nil && h.service != nil }

func (h heldPools) pools() []*ipam.Pool {
	return slices.DeleteFunc([]*ipam.Pool{h.pod, h.service}, func(p *ipam.Pool) bool { return p == nil })
}

// with adds the created pools that choose returned for the missing ones, in
// either order.
func (h heldPools) with(req Request, created []*ipam.Pool) heldPools {
	for _, pool := range created {
		if pool.ID == poolID(req.VRF, req.Cluster, rangePod) {
			h.pod = pool
		} else {
			h.service = pool
		}
	}
	return h
}

func (h heldPools) ranges(vrf, cluster string) Ranges {
	return Ranges{
		VRF: vrf, Cluster: cluster,
		Pod: h.pod.CIDR, Service: h.service.CIDR,
		PodPoolID: h.pod.ID, ServicePoolID: h.service.ID,
	}
}

// read returns the pools of a cluster.
func (r *Reserver) read(ctx context.Context, vrf, cluster string) (heldPools, error) {
	get := func(kind string) (*ipam.Pool, error) {
		pool, err := r.alloc.GetPool(ctx, poolID(vrf, cluster, kind))
		if errors.Is(err, ipam.ErrPoolNotFound) {
			return nil, nil
		}
		return pool, err
	}
	pod, err := get(rangePod)
	if err != nil {
		return heldPools{}, err
	}
	service, err := get(rangeService)
	if err != nil {
		return heldPools{}, err
	}
	return heldPools{pod: pod, service: service}, nil
}

// dropOtherLength deletes a held pool whose length is not the asked one.
func (r *Reserver) dropOtherLength(ctx context.Context, req Request, held heldPools) (heldPools, error) {
	drop := func(pool *ipam.Pool, bits int) (*ipam.Pool, error) {
		if pool == nil || pool.CIDR.Bits() == bits {
			return pool, nil
		}
		err := r.alloc.DeletePool(ctx, pool.ID)
		if errors.Is(err, ipam.ErrPoolHasAllocations) {
			return nil, ErrRangeInUse{VRF: req.VRF, Cluster: req.Cluster, PoolID: pool.ID}
		}
		if err != nil && !errors.Is(err, ipam.ErrPoolNotFound) {
			return nil, err
		}
		return nil, nil
	}
	pod, err := drop(held.pod, req.PodBits)
	if err != nil {
		return heldPools{}, err
	}
	service, err := drop(held.service, req.ServiceBits)
	if err != nil {
		return heldPools{}, err
	}
	return heldPools{pod: pod, service: service}, nil
}

// choose returns the pools a cluster still misses, on free prefixes. The
// wider range is placed first: placed second, it could find its only free
// block broken by the narrower one.
func (r *Reserver) choose(ctx context.Context, req Request, held heldPools) ([]*ipam.Pool, error) {
	all, err := r.alloc.ListPools(ctx)
	if err != nil {
		return nil, err
	}
	var taken []netip.Prefix
	for _, pool := range all {
		if pool.VRF == req.VRF {
			taken = append(taken, pool.CIDR)
		}
	}

	type want struct {
		kind string
		bits int
	}
	var wants []want
	if held.pod == nil {
		wants = append(wants, want{rangePod, req.PodBits})
	}
	if held.service == nil {
		wants = append(wants, want{rangeService, req.ServiceBits})
	}
	slices.SortStableFunc(wants, func(a, b want) int { return a.bits - b.bits })

	pools := make([]*ipam.Pool, 0, len(wants))
	for _, w := range wants {
		prefix, ok := r.firstFree(w.bits, taken)
		if !ok {
			return nil, ErrRangeExhausted{VRF: req.VRF, Bits: w.bits, Within: r.tenant}
		}
		taken = append(taken, prefix)
		id := poolID(req.VRF, req.Cluster, w.kind)
		pool := &ipam.Pool{
			ID: id, Name: id, VRF: req.VRF, CIDR: prefix,
			Description: "Kubernetes " + w.kind + " range of cluster " + req.Cluster,
		}
		// Pods sit in a subnet with an anycast gateway, which the pool keeps
		// from being allocated; service addresses have none.
		if w.kind == rangePod {
			if pool.Gateway, err = netplan.AnycastGateway(prefix); err != nil {
				return nil, err
			}
		}
		pools = append(pools, pool)
	}
	return pools, nil
}

// firstFree returns the first prefix of the given length inside the tenant
// range that overlaps nothing taken and that the plan lets a tenant use.
func (r *Reserver) firstFree(bits int, taken []netip.Prefix) (netip.Prefix, bool) {
	size := uint64(1) << (r.tenant.Addr().BitLen() - bits)
	for n := range uint64(1) << (bits - r.tenant.Bits()) {
		addr, err := ipam.OffsetToIP(r.tenant, n*size)
		if err != nil {
			return netip.Prefix{}, false
		}
		prefix := netip.PrefixFrom(addr, bits)
		if slices.ContainsFunc(taken, func(t netip.Prefix) bool { return ipam.CIDROverlaps(prefix, t) }) {
			continue
		}
		if r.plan.CheckTenantSubnet(prefix) == nil {
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

// rollBack deletes the pools a failed Reserve created.
func (r *Reserver) rollBack(ctx context.Context, poolIDs []string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	var errs []error
	for _, id := range poolIDs {
		if err := r.alloc.DeletePool(ctx, id); err != nil && !errors.Is(err, ipam.ErrPoolNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// restore creates again the pools a refused Release had deleted.
func (r *Reserver) restore(ctx context.Context, pools []*ipam.Pool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	var errs []error
	for _, pool := range pools {
		errs = append(errs, r.alloc.CreatePool(ctx, pool))
	}
	return errors.Join(errs...)
}

// checkBits checks an asked prefix length.
func (r *Reserver) checkBits(kind string, bits int) error {
	if bits < r.tenant.Bits() || bits > maxRangeBits {
		return ErrRangeSize{Range: kind, Bits: bits, Min: r.tenant.Bits(), Max: maxRangeBits}
	}
	return nil
}

func checkNames(vrf, cluster string) error {
	if vrf == "" {
		return ErrRequired{Field: "VRF"}
	}
	if cluster == "" {
		return ErrRequired{Field: "cluster"}
	}
	return nil
}

// poolID is the ID, and the name, of a cluster's pool. The names are escaped
// so that no two clusters share an ID.
func poolID(vrf, cluster, kind string) string {
	return "kubenet:" + url.QueryEscape(vrf) + ":" + url.QueryEscape(cluster) + ":" + kind
}

// isConflict reports whether another writer took the prefix or the pool
// since it was chosen, so that looking again can succeed.
func isConflict(err error) bool {
	return errors.Is(err, ipam.ErrPoolCIDROverlaps) || errors.Is(err, ipam.ErrPoolAlreadyExists)
}

// isHeld reports whether an allocation record still holds its address.
func isHeld(a *ipam.Allocation) bool {
	return a.Status == ipam.AllocationStatusActive || a.Status == ipam.AllocationStatusReserved
}
