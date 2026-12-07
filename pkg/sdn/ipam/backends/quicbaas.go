//go:build !platform_p2p

// Copyright (c) 2025 Jeremy Hahn. All rights reserved.
// Use of this source code is governed by the MIT license
// that can be found in the LICENSE file.

// Package backends provides storage backend implementations for IPAM.
// This file implements the QuicBaaS backend for strongly consistent IP allocation.
package backends

import (
	"bytes"
	"context"
	"encoding/json"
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
	// backend instance, so each one's conflict check and its index and pool
	// writes are atomic with respect to the others: an index row whose pool
	// record is missing is never an in-progress write, and a clean-up never
	// races a recreate. The store has no compare-and-swap yet, so this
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
	// only by MigrateLegacy and Ping.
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

// MigrateLegacy moves the raw pool and allocation records into the qrdb
// entity store and deletes the ipam_index rows. It is idempotent: run it
// once at start-up, before the backend serves requests. It returns
// ipam.ErrBackendUnavailable when the backend has no Store.
func (d *QuicBaaSBackend) MigrateLegacy(ctx context.Context) error {
	if d.closed.Load() {
		return ipam.ErrBackendUnavailable
	}
	res, err := migrateLegacyIPAM(ctx, d.client, d.pools, d.allocs)
	if err != nil {
		return err
	}
	if res != (ipamMigrationResult{}) {
		d.logger.Info("legacy IPAM records migrated",
			slog.Int("pools", res.Pools),
			slog.Int("allocations", res.Allocations),
			slog.Int("index_rows_deleted", res.IndexRowsDeleted))
	}
	return nil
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

	if d.pools != nil {
		return d.createEntityPool(ctx, pool)
	}

	// Check if pool already exists
	poolID := stringToID(pool.ID)
	existing, found, err := d.client.Get(ctx, entityTypePool, poolID)
	if err != nil {
		return &ipam.ErrStorageOperation{Operation: "get", Key: pool.ID, Cause: err}
	}
	if found && len(existing) > 0 {
		return ipam.ErrPoolAlreadyExists
	}

	// Check for name conflict
	if err := d.checkPoolNameConflict(ctx, pool.Name, pool.ID); err != nil {
		return err
	}

	// Check for CIDR overlap
	if err := d.checkCIDROverlap(ctx, pool.CIDR, pool.ID); err != nil {
		return err
	}

	// Initialize pool statistics: what is actually allocatable.
	pool.TotalIPs = pool.AllocatableIPs()
	pool.AvailableIPs = pool.TotalIPs
	pool.AllocatedIPs = 0

	now := time.Now()
	pool.CreatedAt = now
	pool.UpdatedAt = now

	// Serialize pool
	data, err := json.Marshal(pool)
	if err != nil {
		return &ipam.ErrSerialization{EntityType: "pool", Operation: "marshal", Cause: err}
	}

	// The pool record is the commit point: write both index rows first, then
	// the pool, and undo the index rows written when a later write fails, so
	// no pool is left without its index and no index without its pool.
	nameIndexID := nameIndexKey(pool.Name)
	cidrIndexID := cidrIndexKey(pool.CIDR)
	if err := d.client.Put(ctx, entityTypeIndex, nameIndexID, []byte(pool.ID)); err != nil {
		return &ipam.ErrStorageOperation{Operation: "put", Key: "name:" + pool.Name, Cause: err}
	}
	if err := d.client.Put(ctx, entityTypeIndex, cidrIndexID, []byte(pool.ID)); err != nil {
		d.undoIndexRows(ctx, pool.ID, nameIndexID)
		return &ipam.ErrStorageOperation{Operation: "put", Key: "cidr:" + pool.CIDR.String(), Cause: err}
	}
	if err := d.client.Put(ctx, entityTypePool, poolID, data); err != nil {
		// A Put error does not prove the write failed: the response of a
		// committed write can be lost. Undo the index rows only when the
		// pool record is read back without this write.
		switch d.poolWriteOutcome(ctx, poolID, data) {
		case poolWriteCommitted:
			d.logger.Warn("pool write reported an error but committed",
				slog.String("id", pool.ID), slog.String("error", err.Error()))
		case poolWriteNotCommitted:
			d.undoIndexRows(ctx, pool.ID, nameIndexID, cidrIndexID)
			return &ipam.ErrStorageOperation{Operation: "put", Key: pool.ID, Cause: err}
		default:
			return &ipam.ErrStorageOperation{Operation: "put", Key: pool.ID, Cause: err}
		}
	}

	d.logger.Info("pool created",
		slog.String("id", pool.ID),
		slog.String("name", pool.Name),
		slog.String("cidr", pool.CIDR.String()),
		slog.Uint64("total_ips", pool.TotalIPs))

	return nil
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

	if d.pools != nil {
		return d.pools.get(ctx, poolID)
	}

	id := stringToID(poolID)
	data, found, err := d.client.Get(ctx, entityTypePool, id)
	if err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "get", Key: poolID, Cause: err}
	}
	if !found {
		return nil, ipam.ErrPoolNotFound
	}

	var pool ipam.Pool
	if err := json.Unmarshal(data, &pool); err != nil {
		return nil, &ipam.ErrSerialization{EntityType: "pool", Operation: "unmarshal", Cause: err}
	}
	// The row ID is a hash of the pool ID: a record for another pool under
	// the same hash is not the pool asked for.
	if pool.ID != poolID {
		return nil, ipam.ErrPoolNotFound
	}

	return &pool, nil
}

// GetPoolByName retrieves a pool by name.
func (d *QuicBaaSBackend) GetPoolByName(ctx context.Context, name string) (*ipam.Pool, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if name == "" {
		return nil, ipam.ErrInvalidPoolName
	}

	if d.pools != nil {
		return d.pools.getByName(ctx, name)
	}

	// Look up pool ID from name index
	data, found, err := d.client.Get(ctx, entityTypeIndex, nameIndexKey(name))
	if err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "get", Key: "name:" + name, Cause: err}
	}
	if !found {
		return nil, ipam.ErrPoolNotFound
	}

	// A stale index row (pool gone or renamed) never resolves.
	pool, err := d.GetPool(ctx, string(data))
	if err != nil {
		return nil, err
	}
	if pool.Name != name {
		return nil, ipam.ErrPoolNotFound
	}
	return pool, nil
}

// GetPoolByCIDR retrieves a pool by CIDR.
func (d *QuicBaaSBackend) GetPoolByCIDR(ctx context.Context, cidr netip.Prefix) (*ipam.Pool, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if !cidr.IsValid() {
		return nil, ipam.ErrInvalidCIDR
	}

	if d.pools != nil {
		return d.pools.getByCIDR(ctx, cidr)
	}

	// Look up pool ID from CIDR index
	data, found, err := d.client.Get(ctx, entityTypeIndex, cidrIndexKey(cidr))
	if err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "get", Key: "cidr:" + cidr.String(), Cause: err}
	}
	if !found {
		return nil, ipam.ErrPoolNotFound
	}

	// A stale index row (pool gone or CIDR changed) never resolves.
	pool, err := d.GetPool(ctx, string(data))
	if err != nil {
		return nil, err
	}
	if pool.CIDR != cidr {
		return nil, ipam.ErrPoolNotFound
	}
	return pool, nil
}

// ListPools returns all pools.
func (d *QuicBaaSBackend) ListPools(ctx context.Context) ([]*ipam.Pool, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if d.pools != nil {
		return d.pools.list(ctx)
	}

	var pools []*ipam.Pool
	var pageToken string

	for {
		entities, nextToken, err := d.client.List(ctx, entityTypePool, 100, pageToken)
		if err != nil {
			return nil, &ipam.ErrStorageOperation{Operation: "list", Key: entityTypePool, Cause: err}
		}

		for _, entity := range entities {
			var pool ipam.Pool
			if err := json.Unmarshal(entity.Data, &pool); err != nil {
				d.logger.Warn("failed to unmarshal pool", slog.Uint64("id", entity.ID), slog.Any("error", err))
				continue
			}
			pools = append(pools, &pool)
		}

		if nextToken == "" {
			break
		}
		pageToken = nextToken
	}

	return pools, nil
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

	// Check for name conflict if name changed. The entity store checks the
	// name through its own Name index in update, so only the legacy path
	// reads an ipam_index row here.
	if d.pools == nil && pool.Name != existing.Name {
		if err := d.checkPoolNameConflict(ctx, pool.Name, pool.ID); err != nil {
			return err
		}
	}

	pool.UpdatedAt = time.Now()

	if d.pools != nil {
		// The store moves the Name index with the pool in one write.
		return d.pools.update(ctx, pool)
	}

	data, err := json.Marshal(pool)
	if err != nil {
		return &ipam.ErrSerialization{EntityType: "pool", Operation: "marshal", Cause: err}
	}

	// On a rename the new name index goes first and the pool record is the
	// commit point; the old name index is dropped only after it.
	renamed := pool.Name != existing.Name
	newNameIndexID := nameIndexKey(pool.Name)
	if renamed {
		if err := d.client.Put(ctx, entityTypeIndex, newNameIndexID, []byte(pool.ID)); err != nil {
			return &ipam.ErrPoolOperationFailed{PoolID: pool.ID, Operation: "update", Cause: err}
		}
	}

	poolID := stringToID(pool.ID)
	if err := d.client.Put(ctx, entityTypePool, poolID, data); err != nil {
		// As in CreatePool: undo the new name index only when the pool
		// record is read back without this write; when the outcome is
		// unknown both name rows stay and readers keep the one whose name
		// the pool carries.
		switch d.poolWriteOutcome(ctx, poolID, data) {
		case poolWriteCommitted:
			d.logger.Warn("pool write reported an error but committed",
				slog.String("id", pool.ID), slog.String("error", err.Error()))
		case poolWriteNotCommitted:
			if renamed {
				d.undoIndexRows(ctx, pool.ID, newNameIndexID)
			}
			return &ipam.ErrStorageOperation{Operation: "put", Key: pool.ID, Cause: err}
		default:
			return &ipam.ErrStorageOperation{Operation: "put", Key: pool.ID, Cause: err}
		}
	}

	if renamed {
		// A row left behind here is stale and ignored by every reader.
		d.deleteOwnedIndexRow(ctx, pool.ID, nameIndexKey(existing.Name))
	}

	return nil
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
		if d.allocs != nil {
			if err := d.allocs.release(ctx, alloc.IP); err != nil {
				return &ipam.ErrPoolOperationFailed{PoolID: poolID, Operation: "delete", Cause: err}
			}
			continue
		}
		allocID := stringToID(alloc.IP.String())
		d.client.Delete(ctx, entityTypeAllocation, allocID)
	}

	if d.pools != nil {
		// The store drops the Name and CIDR indexes with the pool.
		if err := d.pools.delete(ctx, pool); err != nil {
			return err
		}
		d.logger.Info("pool deleted", slog.String("id", poolID))
		return nil
	}

	// Delete the pool record first: it is the commit point. Index rows left
	// behind are stale and ignored by every reader.
	id := stringToID(poolID)
	if err := d.client.Delete(ctx, entityTypePool, id); err != nil {
		return &ipam.ErrStorageOperation{Operation: "delete", Key: poolID, Cause: err}
	}
	d.deleteOwnedIndexRow(ctx, poolID, nameIndexKey(pool.Name))
	d.deleteOwnedIndexRow(ctx, poolID, cidrIndexKey(pool.CIDR))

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
	allocatedIPs := make(map[netip.Addr]bool)
	for _, alloc := range allocations {
		if alloc.Status == ipam.AllocationStatusActive || alloc.Status == ipam.AllocationStatusReserved {
			allocatedIPs[alloc.IP] = true
		}
	}

	// Find the next free, unreserved address in the dynamic window. With
	// the entity store, a save that loses the address to a concurrent
	// allocation marks it taken and tries the next one: SaveIfAbsent on the
	// unique Address index never hands one address out twice.
	_, last, _ := pool.DynamicOffsets()
	for {
		alloc, err := d.nextAllocation(pool, req, allocatedIPs, last)
		if err != nil {
			return nil, err
		}
		if d.allocs == nil {
			return d.putRawAllocation(ctx, pool, alloc)
		}
		err = d.commitAllocation(ctx, pool, alloc)
		var conflict *ipam.ErrIPConflict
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

// putRawAllocation writes an allocation as a raw record (no entity store).
func (d *QuicBaaSBackend) putRawAllocation(ctx context.Context, pool *ipam.Pool, alloc *ipam.Allocation) (*ipam.Allocation, error) {
	allocatedIP := alloc.IP
	allocData, err := json.Marshal(alloc)
	if err != nil {
		return nil, &ipam.ErrSerialization{EntityType: "allocation", Operation: "marshal", Cause: err}
	}

	// The pool write goes first so that a failed one leaves no allocation
	// holding the address.
	if err := d.UpdatePool(ctx, pool); err != nil {
		return nil, &ipam.ErrPoolOperationFailed{PoolID: pool.ID, Operation: "allocate", Cause: err}
	}

	allocID := stringToID(allocatedIP.String())
	if err := d.client.Put(ctx, entityTypeAllocation, allocID, allocData); err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "put", Key: allocatedIP.String(), Cause: err}
	}

	d.logger.Info("IP allocated",
		slog.String("ip", allocatedIP.String()),
		slog.String("pool", alloc.PoolID),
		slog.String("device", alloc.DeviceID))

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

	if d.allocs != nil {
		// A record that is not active (expired) gives way; SaveIfAbsent on
		// the unique Address index then lets one request hold the address.
		if existing != nil && existing.Status != ipam.AllocationStatusActive {
			if err := d.allocs.release(ctx, req.RequestedIP); err != nil {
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

	// Store allocation
	allocData, err := json.Marshal(alloc)
	if err != nil {
		return nil, &ipam.ErrSerialization{EntityType: "allocation", Operation: "marshal", Cause: err}
	}

	// The pool write goes first so that a failed one leaves no allocation
	// holding the address.
	if err := d.UpdatePool(ctx, pool); err != nil {
		return nil, &ipam.ErrPoolOperationFailed{PoolID: pool.ID, Operation: "allocate", Cause: err}
	}

	allocID := stringToID(req.RequestedIP.String())
	if err := d.client.Put(ctx, entityTypeAllocation, allocID, allocData); err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "put", Key: req.RequestedIP.String(), Cause: err}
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

	// Get allocation
	alloc, err := d.GetAllocation(ctx, ip)
	if err != nil {
		return err
	}

	if alloc.Status == ipam.AllocationStatusReleased {
		return ipam.ErrAllocationReleased
	}

	if d.allocs != nil {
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

	// Get pool
	pool, err := d.GetPool(ctx, alloc.PoolID)
	if err != nil {
		return err
	}

	// Update allocation status
	alloc.Status = ipam.AllocationStatusReleased
	alloc.ReleasedAt = time.Now()

	allocData, err := json.Marshal(alloc)
	if err != nil {
		return &ipam.ErrSerialization{EntityType: "allocation", Operation: "marshal", Cause: err}
	}

	// The pool write goes first so that a failed one leaves the
	// allocation active.
	if err := d.UpdatePool(ctx, pool); err != nil {
		return &ipam.ErrPoolOperationFailed{PoolID: pool.ID, Operation: "release", Cause: err}
	}

	allocID := stringToID(ip.String())
	if err := d.client.Put(ctx, entityTypeAllocation, allocID, allocData); err != nil {
		return &ipam.ErrStorageOperation{Operation: "put", Key: ip.String(), Cause: err}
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

	alloc, err := d.GetAllocation(ctx, ip)
	if err != nil {
		return err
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

	if d.allocs != nil {
		return d.allocs.save(ctx, alloc)
	}

	allocData, err := json.Marshal(alloc)
	if err != nil {
		return &ipam.ErrSerialization{EntityType: "allocation", Operation: "marshal", Cause: err}
	}

	allocID := stringToID(ip.String())
	if err := d.client.Put(ctx, entityTypeAllocation, allocID, allocData); err != nil {
		return &ipam.ErrStorageOperation{Operation: "put", Key: ip.String(), Cause: err}
	}

	return nil
}

// GetAllocation retrieves an allocation by IP.
func (d *QuicBaaSBackend) GetAllocation(ctx context.Context, ip netip.Addr) (*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if !ip.IsValid() {
		return nil, ipam.ErrInvalidIP
	}

	if d.allocs != nil {
		return d.allocs.get(ctx, ip)
	}

	allocID := stringToID(ip.String())
	data, found, err := d.client.Get(ctx, entityTypeAllocation, allocID)
	if err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "get", Key: ip.String(), Cause: err}
	}
	if !found {
		return nil, ipam.ErrAllocationNotFound
	}

	var alloc ipam.Allocation
	if err := json.Unmarshal(data, &alloc); err != nil {
		return nil, &ipam.ErrSerialization{EntityType: "allocation", Operation: "unmarshal", Cause: err}
	}

	return &alloc, nil
}

// GetAllocationsByDevice retrieves all allocations for a device.
func (d *QuicBaaSBackend) GetAllocationsByDevice(ctx context.Context, deviceID string) ([]*ipam.Allocation, error) {
	if d.closed.Load() {
		return nil, ipam.ErrBackendUnavailable
	}

	if deviceID == "" {
		return nil, ipam.ErrDeviceIDRequired
	}

	// List all allocations and filter by device
	var allocations []*ipam.Allocation
	if d.allocs != nil {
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
	var pageToken string

	for {
		entities, nextToken, err := d.client.List(ctx, entityTypeAllocation, 100, pageToken)
		if err != nil {
			return nil, &ipam.ErrStorageOperation{Operation: "list", Key: entityTypeAllocation, Cause: err}
		}

		for _, entity := range entities {
			var alloc ipam.Allocation
			if err := json.Unmarshal(entity.Data, &alloc); err != nil {
				continue
			}
			if alloc.DeviceID == deviceID {
				allocations = append(allocations, &alloc)
			}
		}

		if nextToken == "" {
			break
		}
		pageToken = nextToken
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

	if d.allocs != nil {
		// The PoolID index answers this; no scan of every allocation.
		return d.allocs.listByPool(ctx, poolID)
	}

	var allocations []*ipam.Allocation
	var pageToken string

	for {
		entities, nextToken, err := d.client.List(ctx, entityTypeAllocation, 100, pageToken)
		if err != nil {
			return nil, &ipam.ErrStorageOperation{Operation: "list", Key: entityTypeAllocation, Cause: err}
		}

		for _, entity := range entities {
			var alloc ipam.Allocation
			if err := json.Unmarshal(entity.Data, &alloc); err != nil {
				continue
			}
			if alloc.PoolID == poolID {
				allocations = append(allocations, &alloc)
			}
		}

		if nextToken == "" {
			break
		}
		pageToken = nextToken
	}

	return allocations, nil
}

// ExpireInactive marks inactive allocations as expired.
func (d *QuicBaaSBackend) ExpireInactive(ctx context.Context, poolID string) ([]*ipam.Allocation, error) {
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

	inactivityTimeout := pool.InactivityTimeout
	if inactivityTimeout == 0 {
		inactivityTimeout = defaultInactivityPeriod
	}

	now := time.Now()
	var expired []*ipam.Allocation
	expiredCount := 0

	for _, alloc := range allocations {
		if alloc.Status != ipam.AllocationStatusActive {
			continue
		}

		// Check if expired based on last seen time
		if now.Sub(alloc.LastSeen) > inactivityTimeout {
			alloc.Status = ipam.AllocationStatusExpired

			if d.allocs != nil {
				// A failed save is reported, not skipped: the caller
				// would otherwise take the address for expired while
				// its entity still says active.
				if err := d.allocs.save(ctx, alloc); err != nil {
					return expired, &ipam.ErrPoolOperationFailed{PoolID: poolID, Operation: "expire", Cause: err}
				}
			} else {
				allocData, err := json.Marshal(alloc)
				if err != nil {
					continue
				}

				allocID := stringToID(alloc.IP.String())
				if err := d.client.Put(ctx, entityTypeAllocation, allocID, allocData); err != nil {
					continue
				}
			}

			expired = append(expired, alloc)
			expiredCount++
		}
	}

	// Update pool stats. On the entity store the pool holds no allocation
	// state (GetPoolStats counts the entities), so there is no pool write
	// to keep in step with the allocations.
	if expiredCount > 0 && d.pools == nil {
		pool.AllocatedIPs -= uint64(expiredCount)
		pool.AvailableIPs += uint64(expiredCount)
		pool.UpdatedAt = now
		d.UpdatePool(ctx, pool)
	}

	return expired, nil
}

// Health

// Ping checks if the backend is healthy.
func (d *QuicBaaSBackend) Ping(ctx context.Context) error {
	if d.closed.Load() {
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

// checkPoolNameConflict checks if a pool name already exists.
func (d *QuicBaaSBackend) checkPoolNameConflict(ctx context.Context, name, excludePoolID string) error {
	data, found, err := d.client.Get(ctx, entityTypeIndex, nameIndexKey(name))
	if err != nil {
		return &ipam.ErrStorageOperation{Operation: "get", Key: "name:" + name, Cause: err}
	}
	if !found || string(data) == excludePoolID {
		return nil
	}
	// Only a live pool that still carries the name is a conflict; a stale
	// row (pool gone or renamed) is overwritten by the caller. The caller
	// holds poolMu, so no create or rename of this backend is in progress:
	// a row whose pool record is missing is not a pending write.
	other, err := d.GetPool(ctx, string(data))
	if err != nil {
		if errors.Is(err, ipam.ErrPoolNotFound) {
			return nil
		}
		return err
	}
	if other.Name == name {
		return ipam.ErrPoolNameExists
	}
	return nil
}

// undoIndexRows deletes ipam_index rows written by a pool write that did not
// commit, best effort: a row it cannot delete is stale and readers ignore it.
// poolWriteResult is what a read-back says about a pool write that
// returned an error.
type poolWriteResult int

const (
	poolWriteUnknown poolWriteResult = iota
	poolWriteCommitted
	poolWriteNotCommitted
)

// poolWriteOutcome reads the pool record back after a failed Put. The
// caller holds poolMu, so no other write of this backend changed the
// record in between: the stored bytes equal to data mean the write
// committed, other or no bytes mean it did not, and a read error leaves
// the outcome unknown.
func (d *QuicBaaSBackend) poolWriteOutcome(ctx context.Context, poolID uint64, data []byte) poolWriteResult {
	stored, found, err := d.client.Get(ctx, entityTypePool, poolID)
	if err != nil {
		return poolWriteUnknown
	}
	if found && bytes.Equal(stored, data) {
		return poolWriteCommitted
	}
	return poolWriteNotCommitted
}

func (d *QuicBaaSBackend) undoIndexRows(ctx context.Context, poolID string, ids ...uint64) {
	for _, id := range ids {
		d.deleteOwnedIndexRow(ctx, poolID, id)
	}
}

// deleteOwnedIndexRow deletes the ipam_index row id only while it still
// names poolID, so a row another pool has since taken over is kept. The
// caller holds poolMu, which makes the read and the delete atomic within
// this backend. A failure is logged: a row left behind is stale and every
// reader verifies it against the pool record.
func (d *QuicBaaSBackend) deleteOwnedIndexRow(ctx context.Context, poolID string, id uint64) {
	data, found, err := d.client.Get(ctx, entityTypeIndex, id)
	if err != nil {
		d.logger.Warn("failed to read index row", slog.String("pool", poolID), slog.Any("error", err))
		return
	}
	if !found || string(data) != poolID {
		return
	}
	if err := d.client.Delete(ctx, entityTypeIndex, id); err != nil {
		d.logger.Warn("failed to delete index row", slog.String("pool", poolID), slog.Any("error", err))
	}
}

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

// TODO(#2735): replace the ipam_index rows with unique qrdb entity indexes in one UnitOfWork once go-quicbaas is bumped (#2418).

// nameIndexKey is the ipam_index row ID of a pool name.
func nameIndexKey(name string) uint64 {
	return stringToID("name:" + name)
}

// cidrIndexKey is the ipam_index row ID of a pool CIDR.
func cidrIndexKey(cidr netip.Prefix) uint64 {
	return stringToID("cidr:" + cidr.String())
}

// Compile-time interface verification
var _ ipam.Allocator = (*QuicBaaSBackend)(nil)
