//go:build !platform_p2p

// Copyright (c) 2025 Jeremy Hahn. All rights reserved.
// Use of this source code is governed by the MIT license
// that can be found in the LICENSE file.

// Package backends provides storage backend implementations for IPAM.
// This file implements the QuicBaaS backend for strongly consistent IP allocation.
package backends

import (
	"context"
	"errors"
	"hash/fnv"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

const (
	// Entity type prefixes for QuicBaaS storage
	entityTypePool       = "ipam_pool"
	entityTypeAllocation = "ipam_allocation"
	entityTypeIndex      = "ipam_index"

	// Index field names

	// Default configuration
	defaultMaxRetries       = 10
	defaultRequestTimeout   = 30 * time.Second
	defaultInactivityPeriod = 720 * time.Hour // 30 days
)

// QuicBaaSClient defines the interface required from a QuicBaaS client.
// This interface allows for dependency injection and mocking in tests.
type QuicBaaSClient interface {
	// IsStarted returns true if the client is connected and ready.
	IsStarted() bool

	// Put stores a value with the given entity type and ID.
	Put(ctx context.Context, entityType string, id uint64, data []byte) error

	// Get retrieves a value by entity type and ID.
	// Returns (data, found, error).
	Get(ctx context.Context, entityType string, id uint64) ([]byte, bool, error)

	// Delete removes an entity by type and ID.
	Delete(ctx context.Context, entityType string, id uint64) error

	// List retrieves entities with pagination.
	List(ctx context.Context, entityType string, pageSize uint64, pageToken string) ([]*service.Entity, string, error)

	// Query searches for entities using secondary indexes.
	Query(ctx context.Context, entityType, indexField string, value []byte) ([]*service.Entity, error)
}

// QuicBaaSBackend implements ipam.Allocator using QuicBaaS for storage.
// It provides strongly consistent IP allocation using QuicBaaS's Raft-based
// consensus protocol. The backend stores allocations directly rather than
// using bitmaps, providing better persistence and recovery characteristics.
type QuicBaaSBackend struct {
	client     QuicBaaSClient
	logger     *slog.Logger
	maxRetries int
	closed     atomic.Bool

	// poolMu serializes CreatePool, UpdatePool and DeletePool on this
	// backend instance, so each one's conflict check (the overlap scan the
	// unique CIDR index cannot do) and its entity write are atomic with
	// respect to the others, and a delete never races a recreate. The store
	// has no compare-and-swap yet, so this
	// backend is single-writer: two instances on one store may still race
	// (qrdb CAS, #2735, lifts that).
	poolMu sync.Mutex

	// pools is the qrdb pool entity store, nil unless config.Store is set.
	pools *poolEntityStore

	// allocs is the qrdb allocation entity store, nil unless config.Store
	// is set.
	allocs *allocationEntityStore
}

// QuicBaaSBackendConfig holds configuration for the QuicBaaS backend.
type QuicBaaSBackendConfig struct {
	// MaxRetries is the maximum number of retry attempts for concurrent operations.
	MaxRetries int
	// Logger is the logger instance for the backend.
	Logger *slog.Logger
	// Store, when set, keeps pools as qrdb entities whose unique Name and
	// CIDR indexes the store maintains, in place of the raw pool records
	// and the hand ipam_index rows (#2418); allocations are entities with a
	// PoolID index and a unique Address index. With a Store, Client is read
	// only by Ping.
	Store quicbaassdk.QRDBKVStore
}

// NewQuicBaaSBackend creates a new QuicBaaS-backed IPAM allocator.
// The provided client must be started before use.
func NewQuicBaaSBackend(client QuicBaaSClient, config *QuicBaaSBackendConfig) (*QuicBaaSBackend, error) {
	if client == nil {
		return nil, ipam.ErrBackendUnavailable
	}

	if config == nil {
		config = &QuicBaaSBackendConfig{}
	}

	maxRetries := config.MaxRetries
	if maxRetries <= 0 {
		maxRetries = defaultMaxRetries
	}

	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}

	backend := &QuicBaaSBackend{
		client:     client,
		logger:     logger.With(slog.String("component", "ipam-quicbaas")),
		maxRetries: maxRetries,
	}
	if config.Store != nil {
		pools, err := newPoolEntityStore(config.Store)
		if err != nil {
			return nil, err
		}
		backend.pools = pools
		allocs, err := newAllocationEntityStore(config.Store)
		if err != nil {
			return nil, err
		}
		backend.allocs = allocs
	}
	return backend, nil
}

// Pool Management

// CreatePool creates a new IP address pool.
func (d *QuicBaaSBackend) CreatePool(ctx context.Context, pool *ipam.Pool) error {
	if d.closed.Load() {
		return ipam.ErrBackendUnavailable
	}

	d.poolMu.Lock()
	defer d.poolMu.Unlock()

	if pool == nil {
		return ipam.ErrInvalidPoolID
	}

	if pool.ID == "" {
		return ipam.ErrInvalidPoolID
	}

	if pool.Name == "" {
		return ipam.ErrInvalidPoolName
	}

	if err := ipam.NewPoolManager().ValidatePool(pool); err != nil {
		return err
	}

	// Pools are created only on the qrdb entity store, whose unique Name and
	// CIDR indexes are written with the pool in one save, so no pool can be
	// left without its index or an index without its pool. The raw-KV
	// create with its hand-written ipam_index rows is retired: a backend
	// built without a store refuses it.
	if d.pools == nil {
		return ipam.ErrBackendUnavailable
	}
	return d.createEntityPool(ctx, pool)
}

// createEntityPool creates a validated pool in the qrdb entity store. The
// store writes the pool and its unique Name and CIDR indexes in one
// SaveIfAbsent, so a failure leaves neither a pool without its index nor an
// index without its pool. The overlap check stays here: a unique CIDR index
// refuses only the same prefix, not an overlapping one. The caller holds
// poolMu.
func (d *QuicBaaSBackend) createEntityPool(ctx context.Context, pool *ipam.Pool) error {
	if _, err := d.pools.get(ctx, pool.ID); err == nil {
		return ipam.ErrPoolAlreadyExists
	} else if !errors.Is(err, ipam.ErrPoolNotFound) {
		return err
	}
	if _, err := d.pools.getByName(ctx, pool.Name); err == nil {
		return ipam.ErrPoolNameExists
	} else if !errors.Is(err, ipam.ErrPoolNotFound) {
		return err
	}
	if err := d.checkCIDROverlap(ctx, pool.CIDR, pool.ID); err != nil {
		return err
	}

	pool.TotalIPs = pool.AllocatableIPs()
	pool.AvailableIPs = pool.TotalIPs
	pool.AllocatedIPs = 0
	now := time.Now()
	pool.CreatedAt = now
	pool.UpdatedAt = now

	if err := d.pools.create(ctx, pool); err != nil {
		return err
	}

	d.logger.Info("pool created",
		slog.String("id", pool.ID),
		slog.String("name", pool.Name),
		slog.String("cidr", pool.CIDR.String()),
		slog.Uint64("total_ips", pool.TotalIPs))
	return nil
}

// GetPool retrieves a pool by ID.
func (d *QuicBaaSBackend) GetPool(ctx context.Context, poolID string) (*ipam.Pool, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if poolID == "" {
		return nil, ipam.ErrInvalidPoolID
	}

	// The by-ID read runs only on the qrdb entity store: the raw pool row
	// read is retired, so a backend built without a store refuses it.
	if d.pools == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	return d.pools.get(ctx, poolID)
}

// GetPoolByName retrieves a pool by name.
func (d *QuicBaaSBackend) GetPoolByName(ctx context.Context, name string) (*ipam.Pool, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if name == "" {
		return nil, ipam.ErrInvalidPoolName
	}

	// The by-name lookup runs only on the qrdb entity store's Name index:
	// the legacy ipam_index read is retired, so a backend built without a
	// store refuses it.
	if d.pools == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	return d.pools.getByName(ctx, name)
}

// GetPoolByCIDR retrieves a pool by CIDR.
func (d *QuicBaaSBackend) GetPoolByCIDR(ctx context.Context, cidr netip.Prefix) (*ipam.Pool, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if !cidr.IsValid() {
		return nil, ipam.ErrInvalidCIDR
	}

	// The by-CIDR lookup runs only on the qrdb entity store's CIDR index:
	// the legacy ipam_index read is retired, so a backend built without a
	// store refuses it.
	if d.pools == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	return d.pools.getByCIDR(ctx, cidr)
}

// ListPools returns all pools.
func (d *QuicBaaSBackend) ListPools(ctx context.Context) ([]*ipam.Pool, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	// Listing runs only on the qrdb entity store: the hand-paged raw pool
	// row scan is retired.
	if d.pools == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	return d.pools.list(ctx)
}

// ListPoolsByZone returns all pools whose Zone field matches zone.
// An empty zone returns all pools (equivalent to ListPools).
func (d *QuicBaaSBackend) ListPoolsByZone(ctx context.Context, zone string) ([]*ipam.Pool, error) {
	if zone == "" {
		return d.ListPools(ctx)
	}
	all, err := d.ListPools(ctx)
	if err != nil {
		return nil, err
	}
	var filtered []*ipam.Pool
	for _, p := range all {
		if p.Zone == zone {
			filtered = append(filtered, p)
		}
	}
	return filtered, nil
}

// UpdatePool updates an existing pool.
func (d *QuicBaaSBackend) UpdatePool(ctx context.Context, pool *ipam.Pool) error {
	if d.closed.Load() {
		return ipam.ErrBackendUnavailable
	}

	d.poolMu.Lock()
	defer d.poolMu.Unlock()

	if pool == nil || pool.ID == "" {
		return ipam.ErrInvalidPoolID
	}

	// Pools are updated only on the qrdb entity store, which moves the
	// unique Name index with the pool in one write. The raw-KV pool record
	// write (with the hand-written ipam_index rows of a rename) is retired:
	// a backend built without a store
	// refuses every update.
	if d.pools == nil {
		return ipam.ErrBackendUnavailable
	}

	// Verify pool exists
	existing, err := d.GetPool(ctx, pool.ID)
	if err != nil {
		return err
	}

	if pool.CIDR != existing.CIDR {
		return &ipam.ErrPoolOperationFailed{PoolID: pool.ID, Operation: "update", Cause: ipam.ErrInvalidCIDR}
	}
	if err := ipam.NewPoolManager().ValidatePool(pool); err != nil {
		return err
	}
	// Allocation counters and the creation time belong to the backend, not
	// to the caller; the size follows the (possibly changed) reserved
	// prefixes.
	pool.AllocatedIPs = existing.AllocatedIPs
	pool.CreatedAt = existing.CreatedAt
	pool.TotalIPs = pool.AllocatableIPs()
	pool.AvailableIPs = 0
	if pool.TotalIPs > pool.AllocatedIPs {
		pool.AvailableIPs = pool.TotalIPs - pool.AllocatedIPs
	}

	pool.UpdatedAt = time.Now()

	// The store checks the new name against its Name index and moves the
	// index with the pool in one write.
	return d.pools.update(ctx, pool)
}

// DeletePool deletes a pool and all its allocations.
func (d *QuicBaaSBackend) DeletePool(ctx context.Context, poolID string) error {
	if d.closed.Load() {
		return ipam.ErrBackendUnavailable
	}

	d.poolMu.Lock()
	defer d.poolMu.Unlock()

	if poolID == "" {
		return ipam.ErrInvalidPoolID
	}

	// Pools are deleted only on the qrdb entity store, which drops the
	// unique Name and CIDR indexes with the pool. The raw-KV delete with its
	// hand cleanup of the ipam_index rows is retired: a backend built
	// without a store refuses it.
	if d.pools == nil {
		return ipam.ErrBackendUnavailable
	}

	// Get pool to check for allocations
	pool, err := d.GetPool(ctx, poolID)
	if err != nil {
		return err
	}

	// Check for active allocations
	allocations, err := d.GetAllocationsByPool(ctx, poolID)
	if err != nil {
		return err
	}

	activeCount := 0
	for _, alloc := range allocations {
		if alloc.Status == ipam.AllocationStatusActive {
			activeCount++
		}
	}

	if activeCount > 0 {
		return ipam.ErrPoolHasAllocations
	}

	// Delete all allocations. On the entity store they go first and a failed
	// delete stops before the pool, so a retry finds the pool and finishes:
	// no allocation entity outlives its pool and keeps its address held.
	for _, alloc := range allocations {
		if err := d.allocs.release(ctx, alloc.IP); err != nil {
			return &ipam.ErrPoolOperationFailed{PoolID: poolID, Operation: "delete", Cause: err}
		}
	}

	// The store drops the Name and CIDR indexes with the pool.
	if err := d.pools.delete(ctx, pool); err != nil {
		return err
	}
	d.logger.Info("pool deleted", slog.String("id", poolID))
	return nil
}

// GetPoolStats returns statistics for a pool.
func (d *QuicBaaSBackend) GetPoolStats(ctx context.Context, poolID string) (*ipam.PoolStats, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	pool, err := d.GetPool(ctx, poolID)
	if err != nil {
		return nil, err
	}

	allocations, err := d.GetAllocationsByPool(ctx, poolID)
	if err != nil {
		return nil, err
	}

	stats := &ipam.PoolStats{
		PoolID:   poolID,
		TotalIPs: pool.TotalIPs,
	}

	for _, alloc := range allocations {
		switch alloc.Status {
		case ipam.AllocationStatusActive:
			if alloc.IsExpired() {
				stats.ExpiredIPs++
			} else {
				stats.AllocatedIPs++
			}
		case ipam.AllocationStatusExpired:
			stats.ExpiredIPs++
		case ipam.AllocationStatusReserved:
			stats.ReservedIPs++
		}
	}

	stats.AvailableIPs = pool.TotalIPs - stats.AllocatedIPs - stats.ExpiredIPs - stats.ReservedIPs
	stats.CalculateUtilization()

	return stats, nil
}

// IP Allocation

// Allocate allocates the next available IP address from a pool.
func (d *QuicBaaSBackend) Allocate(ctx context.Context, req *ipam.AllocationRequest) (*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if req == nil {
		return nil, ipam.ErrPoolIDRequired
	}

	if err := req.Validate(); err != nil {
		return nil, err
	}

	// Addresses are allocated only on the qrdb entity store, where
	// SaveIfAbsent on the unique Address index holds each address once. The
	// raw-KV path (a pool Put and then an allocation Put, not atomic) is
	// retired: a backend built without a store refuses it.
	if d.allocs == nil {
		return nil, ipam.ErrBackendUnavailable
	}

	// Get pool
	pool, err := d.GetPool(ctx, req.PoolID)
	if err != nil {
		return nil, err
	}

	// Get existing allocations to find available IPs
	allocations, err := d.GetAllocationsByPool(ctx, req.PoolID)
	if err != nil {
		return nil, err
	}

	// Build set of allocated IPs
	// An expired or released record keeps its entity (and its unique
	// Address index entry) until it is deleted: such an address is free to
	// hand out, but the record must give way first, as in AllocateSpecific,
	// or SaveIfAbsent refuses it and the address is lost for good. The
	// give-way is a compare-and-delete on the exact stale record, so it
	// never removes a holder another caller wrote since the listing.
	allocatedIPs := make(map[netip.Addr]bool)
	staleIPs := make(map[netip.Addr]bool)
	for _, alloc := range allocations {
		if alloc.Status == ipam.AllocationStatusActive || alloc.Status == ipam.AllocationStatusReserved {
			allocatedIPs[alloc.IP] = true
		} else {
			staleIPs[alloc.IP] = true
		}
	}

	// Find the next free, unreserved address in the dynamic window. With
	// the entity store, a save that loses the address to a concurrent
	// allocation marks it taken and tries the next one: SaveIfAbsent on the
	// unique Address index never hands one address out twice. A give-way
	// that finds the stale record replaced likewise marks the address
	// taken.
	_, last, _ := pool.DynamicOffsets()
	for {
		alloc, err := d.nextAllocation(pool, req, allocatedIPs, last)
		if err != nil {
			return nil, err
		}
		var conflict *ipam.ErrIPConflict
		if staleIPs[alloc.IP] {
			delete(staleIPs, alloc.IP)
			if err := d.allocs.giveWay(ctx, alloc.IP); err != nil {
				if errors.As(err, &conflict) {
					// Another caller took the address since the listing.
					allocatedIPs[alloc.IP] = true
					continue
				}
				return nil, err
			}
		}
		err = d.commitAllocation(ctx, pool, alloc)
		if errors.As(err, &conflict) {
			allocatedIPs[alloc.IP] = true
			continue
		}
		if err != nil {
			return nil, err
		}
		d.logger.Info("IP allocated",
			slog.String("ip", alloc.IP.String()),
			slog.String("pool", req.PoolID),
			slog.String("device", req.DeviceID))
		return alloc, nil
	}
}

// commitAllocation writes a pool and its new allocation as one unit: both
// land or neither does. The allocation is claimed first with SaveIfAbsent on
// its unique Address, so a lost race (ErrIPConflict) or a failed save leaves
// the pool untouched; a failed pool write then releases the claimed address,
// so no allocation outlives a pool change that did not happen.
//
// This is the commit-then-compensate order of a qrdb UnitOfWork, done by
// hand: at go-qrdb v0.19 RegisterSave queues the raw entity row only (no
// secondary index entries, no SaveIfAbsent), so the unique Address index
// cannot ride in a UnitOfWork until the go-quicbaas bump (#906/#937).
func (d *QuicBaaSBackend) commitAllocation(ctx context.Context, pool *ipam.Pool, alloc *ipam.Allocation) error {
	if err := d.allocs.create(ctx, alloc); err != nil {
		return err
	}
	if err := d.UpdatePool(ctx, pool); err != nil {
		if relErr := d.allocs.release(ctx, alloc.IP); relErr != nil {
			d.logger.Error("allocate: releasing the address after a failed pool write",
				slog.String("ip", alloc.IP.String()),
				slog.String("pool", pool.ID),
				slog.String("error", relErr.Error()))
		}
		return &ipam.ErrPoolOperationFailed{PoolID: pool.ID, Operation: "allocate", Cause: err}
	}
	return nil
}

// nextAllocation builds the allocation record for the next free, unreserved
// address of the pool's dynamic window that is not in allocatedIPs.
func (d *QuicBaaSBackend) nextAllocation(pool *ipam.Pool, req *ipam.AllocationRequest, allocatedIPs map[netip.Addr]bool, last uint64) (*ipam.Allocation, error) {
	allocatedIP, _, err := pool.NextDynamic(func(from uint64) (uint64, bool) {
		for off := from; ; off++ {
			ip, err := ipam.OffsetToIP(pool.CIDR, off)
			if err != nil {
				return 0, false
			}
			if !allocatedIPs[ip] {
				return off, true
			}
			if off >= last {
				return 0, false
			}
		}
	})
	if err != nil {
		return nil, err
	}

	// Create allocation record
	now := time.Now()
	alloc := &ipam.Allocation{
		ID:          uuid.New().String(),
		PoolID:      req.PoolID,
		Zone:        pool.Zone,
		IP:          allocatedIP,
		DeviceID:    req.DeviceID,
		Hostname:    req.Hostname,
		Description: req.Description,
		Tags:        req.Tags,
		Metadata:    req.Metadata,
		AllocatedAt: now,
		LastSeen:    now,
		Status:      ipam.AllocationStatusActive,
	}

	// Set expiration
	if req.LeaseDuration > 0 {
		alloc.ExpiresAt = now.Add(req.LeaseDuration)
	} else if pool.DefaultLeaseDuration > 0 {
		alloc.ExpiresAt = now.Add(pool.DefaultLeaseDuration)
	}

	return alloc, nil
}

// AllocateSpecific allocates a specific IP address from a pool.
func (d *QuicBaaSBackend) AllocateSpecific(ctx context.Context, req *ipam.AllocationRequest) (*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if req == nil {
		return nil, ipam.ErrPoolIDRequired
	}

	if err := req.Validate(); err != nil {
		return nil, err
	}

	if !req.RequestedIP.IsValid() {
		return nil, ipam.ErrInvalidIP
	}

	// As in Allocate: only the qrdb entity store allocates.
	if d.allocs == nil {
		return nil, ipam.ErrBackendUnavailable
	}

	// Get pool
	pool, err := d.GetPool(ctx, req.PoolID)
	if err != nil {
		return nil, err
	}

	// The address must be in the pool, usable, and not reserved.
	if err := pool.CheckSpecific(req.RequestedIP); err != nil {
		return nil, err
	}

	// Check if already allocated
	existing, err := d.GetAllocation(ctx, req.RequestedIP)
	if err == nil && existing != nil && existing.Status == ipam.AllocationStatusActive {
		return nil, &ipam.ErrIPConflict{IP: req.RequestedIP, DeviceID: existing.DeviceID}
	}

	// Create allocation record
	now := time.Now()
	alloc := &ipam.Allocation{
		ID:          uuid.New().String(),
		PoolID:      req.PoolID,
		Zone:        pool.Zone,
		IP:          req.RequestedIP,
		DeviceID:    req.DeviceID,
		Hostname:    req.Hostname,
		Description: req.Description,
		Tags:        req.Tags,
		Metadata:    req.Metadata,
		AllocatedAt: now,
		LastSeen:    now,
		Status:      ipam.AllocationStatusActive,
	}

	if req.LeaseDuration > 0 {
		alloc.ExpiresAt = now.Add(req.LeaseDuration)
	} else if pool.DefaultLeaseDuration > 0 {
		alloc.ExpiresAt = now.Add(pool.DefaultLeaseDuration)
	}

	// A record that is not active (expired) gives way by a
	// compare-and-delete on the exact stale record, so a holder another
	// request wrote since the read above is kept (ErrIPConflict);
	// SaveIfAbsent on the unique Address index then lets one request hold
	// the address.
	if existing != nil && existing.Status != ipam.AllocationStatusActive {
		if err := d.allocs.giveWay(ctx, req.RequestedIP); err != nil {
			return nil, err
		}
	}
	// As in Allocate: the allocation is saved first and released again
	// when the pool write fails, so the pool and its allocation change
	// as one unit and a lost save leaves the pool untouched.
	if err := d.commitAllocation(ctx, pool, alloc); err != nil {
		return nil, err
	}
	d.logger.Info("specific IP allocated",
		slog.String("ip", req.RequestedIP.String()),
		slog.String("pool", req.PoolID),
		slog.String("device", req.DeviceID))
	return alloc, nil
}

// Release releases an IP allocation.
func (d *QuicBaaSBackend) Release(ctx context.Context, ip netip.Addr) error {
	if d.closed.Load() {
		return ipam.ErrBackendUnavailable
	}

	if !ip.IsValid() {
		return ipam.ErrInvalidIP
	}

	// Releases run only on the qrdb entity store; the raw-KV path (a pool
	// counter Put and then an allocation-row Put) is retired.
	if d.allocs == nil {
		return ipam.ErrBackendUnavailable
	}

	alloc, err := d.GetAllocation(ctx, ip)
	if err != nil {
		return err
	}

	// In the entity store a free address keeps no allocation record:
	// the release deletes the entity, which also drops it from the
	// PoolID and Address indexes. The pool holds no allocation state,
	// so there is no pool write to keep in step.
	if err := d.allocs.release(ctx, ip); err != nil {
		return err
	}
	d.logger.Info("IP released",
		slog.String("ip", ip.String()),
		slog.String("pool", alloc.PoolID),
		slog.String("device", alloc.DeviceID))
	return nil
}

// ReleaseByDeviceID releases all allocations for a device.
func (d *QuicBaaSBackend) ReleaseByDeviceID(ctx context.Context, deviceID string) (int, error) {
	if d.closed.Load() {
		return 0, ipam.ErrBackendUnavailable
	}

	if deviceID == "" {
		return 0, ipam.ErrDeviceIDRequired
	}

	allocations, err := d.GetAllocationsByDevice(ctx, deviceID)
	if err != nil {
		return 0, err
	}

	released := 0
	for _, alloc := range allocations {
		if alloc.Status == ipam.AllocationStatusActive {
			if err := d.Release(ctx, alloc.IP); err != nil {
				d.logger.Warn("failed to release allocation",
					slog.String("ip", alloc.IP.String()),
					slog.Any("error", err))
				continue
			}
			released++
		}
	}

	return released, nil
}

// Renew renews an IP allocation lease.
func (d *QuicBaaSBackend) Renew(ctx context.Context, ip netip.Addr) error {
	if d.closed.Load() {
		return ipam.ErrBackendUnavailable
	}

	if !ip.IsValid() {
		return ipam.ErrInvalidIP
	}

	// Renewals run only on the qrdb entity store; the raw allocation-row
	// Put is retired.
	if d.allocs == nil {
		return ipam.ErrBackendUnavailable
	}

	alloc, err := d.GetAllocation(ctx, ip)
	if err != nil {
		return err
	}

	// A release deletes the entity, so a released address never reaches
	// here (GetAllocation answers ErrAllocationNotFound). A record that
	// ExpireInactive marked Expired is refused as expired; a Reserved one
	// is refused as before.
	if alloc.Status == ipam.AllocationStatusExpired {
		return ipam.ErrAllocationExpired
	}
	if alloc.Status != ipam.AllocationStatusActive {
		return ipam.ErrAllocationReleased
	}

	if alloc.IsExpired() {
		return ipam.ErrAllocationExpired
	}

	// Get pool for default lease duration
	pool, err := d.GetPool(ctx, alloc.PoolID)
	if err != nil {
		return err
	}

	now := time.Now()
	alloc.LastSeen = now

	// Extend expiration if lease duration is set
	if pool.DefaultLeaseDuration > 0 {
		alloc.ExpiresAt = now.Add(pool.DefaultLeaseDuration)
	}

	return d.allocs.save(ctx, alloc)
}

// GetAllocation retrieves an allocation by IP.
func (d *QuicBaaSBackend) GetAllocation(ctx context.Context, ip netip.Addr) (*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if !ip.IsValid() {
		return nil, ipam.ErrInvalidIP
	}

	// The by-address read runs only on the qrdb entity store: the raw
	// allocation row read is retired.
	if d.allocs == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	return d.allocs.get(ctx, ip)
}

// GetAllocationsByDevice retrieves all allocations for a device.
func (d *QuicBaaSBackend) GetAllocationsByDevice(ctx context.Context, deviceID string) ([]*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if deviceID == "" {
		return nil, ipam.ErrDeviceIDRequired
	}

	// The by-device reads run only on the qrdb entity store: the legacy
	// raw-KV scan of allocation rows is retired, so a backend built without
	// a store refuses them.
	if d.allocs == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	var allocations []*ipam.Allocation
	err := d.allocs.forEach(ctx, func(alloc *ipam.Allocation) error {
		if alloc.DeviceID == deviceID {
			allocations = append(allocations, alloc)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return allocations, nil
}

// GetAllocationsByPool retrieves all allocations for a pool.
func (d *QuicBaaSBackend) GetAllocationsByPool(ctx context.Context, poolID string) ([]*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if poolID == "" {
		return nil, ipam.ErrInvalidPoolID
	}

	// The by-pool read runs only on the qrdb entity store, where the PoolID
	// index answers it; the raw scan of every allocation row is retired.
	if d.allocs == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	return d.allocs.listByPool(ctx, poolID)
}

// ExpireInactive marks inactive allocations as expired.
func (d *QuicBaaSBackend) ExpireInactive(ctx context.Context, poolID string) ([]*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	// Expiry runs only on the qrdb entity store; the raw allocation-row
	// Puts and the pool counter write beside them are retired.
	if d.allocs == nil {
		return nil, ipam.ErrBackendUnavailable
	}

	pool, err := d.GetPool(ctx, poolID)
	if err != nil {
		return nil, err
	}

	allocations, err := d.GetAllocationsByPool(ctx, poolID)
	if err != nil {
		return nil, err
	}

	inactivityTimeout := pool.InactivityTimeout
	if inactivityTimeout == 0 {
		inactivityTimeout = defaultInactivityPeriod
	}

	now := time.Now()
	var expired []*ipam.Allocation

	for _, alloc := range allocations {
		if alloc.Status != ipam.AllocationStatusActive {
			continue
		}

		// Check if expired based on last seen time
		if now.Sub(alloc.LastSeen) > inactivityTimeout {
			alloc.Status = ipam.AllocationStatusExpired

			// A failed save is reported, not skipped: the caller would
			// otherwise take the address for expired while its entity
			// still says active.
			if err := d.allocs.save(ctx, alloc); err != nil {
				return expired, &ipam.ErrPoolOperationFailed{PoolID: poolID, Operation: "expire", Cause: err}
			}

			expired = append(expired, alloc)
		}
	}

	// The pool holds no allocation state on the entity store (GetPoolStats
	// counts the entities), so there is no pool write to keep in step.
	return expired, nil
}

// Health

// Ping checks if the backend is healthy.
func (d *QuicBaaSBackend) Ping(ctx context.Context) error {
	if d.closed.Load() {
		return ipam.ErrBackendUnavailable
	}

	// Every pool and allocation call runs only on the qrdb entity store, so
	// a backend built without one is
	// not healthy, whatever its raw client says.
	if d.pools == nil || d.allocs == nil {
		return ipam.ErrBackendUnavailable
	}

	if !d.client.IsStarted() {
		return ipam.ErrBackendUnavailable
	}

	return nil
}

// Close closes the backend.
func (d *QuicBaaSBackend) Close() error {
	d.closed.Store(true)
	return nil
}

// Helper functions

// checkCIDROverlap checks if a CIDR overlaps with existing pools.
func (d *QuicBaaSBackend) checkCIDROverlap(ctx context.Context, cidr netip.Prefix, excludePoolID string) error {
	pools, err := d.ListPools(ctx)
	if err != nil {
		return err
	}

	for _, pool := range pools {
		if pool.ID == excludePoolID {
			continue
		}
		if cidr.Overlaps(pool.CIDR) {
			return ipam.ErrPoolCIDROverlaps
		}
	}

	return nil
}

// stringToID converts a string to a uint64 ID using FNV-1a hashing.
func stringToID(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

// Compile-time interface verification
var _ ipam.Allocator = (*QuicBaaSBackend)(nil)
