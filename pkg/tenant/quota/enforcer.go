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

package quota

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Enforcer validates and reserves quota before resource creation.
//
// With a store that is a RecordStore the reservations are part of the tenant's
// stored record, and every change of an amount is one guarded write of it: any
// enforcer on the same store sees, commits and releases them. With any other
// QuotaStore the reservations live in this process, so the enforcer guards the
// limit among the callers of one process only.
type Enforcer struct {
	store  QuotaStore
	logger *slog.Logger

	// records is store when it keeps whole records, otherwise nil.
	records RecordStore

	// defaults gives the limits of a tenant whose record has none.
	defaults func() TenantQuotas

	// exists answers whether the resource of an expired reservation exists.
	exists ResourceExists

	// tenants are the IDs of the tenants this enforcer stored a reservation
	// for; CleanupExpiredReservations visits them.
	tenants sync.Map

	// localMu makes the check and the change of the amounts one step for a
	// store that keeps no records.
	localMu sync.Mutex

	// pending holds the uncommitted reservations of a store that keeps no
	// records. Key is reservation ID, value is *Reservation.
	pending sync.Map

	// reservationTTL is the time-to-live for reservations.
	reservationTTL time.Duration

	// clk is the enforcer's view of time. Reservation expiry is the only thing
	// this type derives from the clock, and it is the whole of what its tests
	// need to control. Fixed at construction and never mutated; production
	// always gets realQuotaClock.
	clk quotaClock
}

// quotaClock is the enforcer's entire view of time.
//
// One method, and identical in shape to pkg/sdn/bgp's dampeningClock (#284) —
// the first two consumers of this seam diverged, so a match is worth stating
// explicitly. Both are single-method because nothing in either package blocks on
// a computed interval; pkg/security/ratelimit needed a second method (After)
// precisely because its WaitN does.
type quotaClock interface {
	Now() time.Time
}

// realQuotaClock is the production clock: the standard library, unmodified.
type realQuotaClock struct{}

// Now returns the current wall-clock time.
func (realQuotaClock) Now() time.Time { return time.Now() }

// WithQuotaClock substitutes the enforcer's clock. It exists for tests, which
// advance a fake to expire a reservation instantly rather than sleeping out its
// TTL; passing nil leaves the production clock in place.
func WithQuotaClock(clk quotaClock) EnforcerOption {
	return func(e *Enforcer) {
		if clk != nil {
			e.clk = clk
		}
	}
}

// EnforcerOption is a functional option for configuring the Enforcer.
type EnforcerOption func(*Enforcer)

// WithReservationTTL sets the reservation time-to-live.
func WithReservationTTL(ttl time.Duration) EnforcerOption {
	return func(e *Enforcer) {
		e.reservationTTL = ttl
	}
}

// WithDefaultLimits supplies the deployment's default limits, which apply to a
// tenant that has no record or a record without limits. Without this option
// such a tenant is ErrTenantNotFound. The enforcer cannot tell a tenant that
// was never created from one without a record; its caller checks that first.
func WithDefaultLimits(defaults func() TenantQuotas) EnforcerOption {
	return func(e *Enforcer) {
		e.defaults = defaults
	}
}

// ResourceExists reports whether the tenant's resource a reservation names
// exists on any node of the deployment. An error means that this cannot be
// told now.
type ResourceExists func(ctx context.Context, tenantID string, purpose Purpose) (bool, error)

// WithResourceExists supplies the question that decides an expired stored
// reservation. Without it an expired reservation that names a resource stays
// and counts against the limit.
func WithResourceExists(exists ResourceExists) EnforcerOption {
	return func(e *Enforcer) {
		e.exists = exists
	}
}

// NewEnforcer creates a new quota enforcer.
func NewEnforcer(store QuotaStore, logger *slog.Logger, opts ...EnforcerOption) (*Enforcer, error) {
	if store == nil {
		return nil, ErrNilStore{}
	}
	if logger == nil {
		return nil, ErrNilLogger{}
	}

	e := &Enforcer{
		store:          store,
		logger:         logger,
		reservationTTL: DefaultReservationTTL,
		clk:            realQuotaClock{},
	}
	if records, ok := store.(RecordStore); ok {
		e.records = records
	}

	for _, opt := range opts {
		opt(e)
	}

	return e, nil
}

// expired reports whether r has passed its expiry according to THIS enforcer's
// clock.
//
// Reservation.IsExpired() answers the same question from the wall clock, which
// is correct for an external caller holding a reservation but unreachable from a
// test driving the enforcer: the predicate lives on the value type, and the
// clock lives on the manager. All four production callers are in this file, so
// routing them through the enforcer is enough — the exported method stays for
// callers who do want wall-clock semantics.
//
// entities.Invitation had the same split and could not take this shape, because
// its objects are reconstituted zero-valued from the datastore; it resolved it
// the other way, by taking now as a parameter on every method (#311).
func (e *Enforcer) expired(r *Reservation) bool {
	return e.clk.Now().After(r.ExpiresAt)
}

// getReservedAmount returns the current reserved amount for a tenant resource.
func (e *Enforcer) getReservedAmount(tenantID string, resource ResourceType) int64 {
	var total int64

	e.pending.Range(func(_, value any) bool {
		res := value.(*Reservation)
		if res.TenantID == tenantID && res.Resource == resource && !res.Committed && !e.expired(res) {
			total += res.Amount
		}
		return true
	})

	return total
}

// standing returns the tenant's limit for the resource and the amount taken of
// it: what is in use plus what is reserved.
func (e *Enforcer) standing(ctx context.Context, tenantID string, resource ResourceType) (limit, taken int64, err error) {
	if e.records != nil {
		record, err := e.record(ctx, tenantID)
		if err != nil {
			return 0, 0, err
		}
		return e.standingOf(record, resource)
	}

	quotas, err := e.store.GetQuota(ctx, tenantID)
	if err != nil {
		return 0, 0, ErrStoreFailed{Operation: "GetQuota", Err: err}
	}
	if quotas == nil {
		return 0, 0, ErrTenantNotFound{TenantID: tenantID}
	}

	usage, err := e.store.GetUsage(ctx, tenantID)
	if err != nil {
		return 0, 0, ErrStoreFailed{Operation: "GetUsage", Err: err}
	}
	if usage != nil {
		taken = usage.GetUsage(resource)
	}
	return quotas.GetLimit(resource), taken + e.getReservedAmount(tenantID, resource), nil
}

// standingOf is standing for a record that was already read.
func (e *Enforcer) standingOf(record *Record, resource ResourceType) (limit, taken int64, err error) {
	limits := record.Limits
	if limits == nil {
		if e.defaults == nil {
			return 0, 0, ErrTenantNotFound{TenantID: record.TenantID}
		}
		defaults := e.defaults()
		limits = &defaults
	}
	if record.Usage != nil {
		taken = record.Usage.GetUsage(resource)
	}
	return limits.GetLimit(resource), taken + record.reserved(resource), nil
}

// record reads the tenant's stored record. A tenant with none has an empty one.
func (e *Enforcer) record(ctx context.Context, tenantID string) (*Record, error) {
	record, err := e.records.GetRecord(ctx, tenantID)
	var absent ErrTenantNotFound
	if errors.As(err, &absent) && tenantID != "" {
		return &Record{TenantID: tenantID}, nil
	}
	if err != nil {
		return nil, storeError("GetRecord", err)
	}
	return record, nil
}

// update changes the tenant's record in one guarded write. A refusal by change
// is returned as it is.
func (e *Enforcer) update(ctx context.Context, tenantID string, change func(*Record) error) error {
	var refused error
	err := e.records.UpdateRecord(ctx, tenantID, func(record *Record) error {
		refused = change(record)
		return refused
	})
	if err == nil || refused != nil {
		return err
	}
	return storeError("UpdateRecord", err)
}

// storeError gives an error of a RecordStore the type ErrStoreFailed, unless it
// already has one of this package's types.
func storeError(operation string, err error) error {
	var (
		failed   ErrStoreFailed
		conflict ErrRecordConflict
		absent   ErrTenantNotFound
	)
	if errors.As(err, &failed) || errors.As(err, &conflict) || errors.As(err, &absent) {
		return err
	}
	return ErrStoreFailed{Operation: operation, Err: err}
}

// fits returns ErrQuotaExceeded when amount is more than what is left of limit.
func fits(tenantID string, resource ResourceType, amount, limit, taken int64) error {
	if available := max(limit-taken, 0); amount > available {
		return ErrQuotaExceeded{
			TenantID:  tenantID,
			Resource:  resource,
			Requested: amount,
			Available: available,
		}
	}
	return nil
}

// CheckQuota verifies if the request can be fulfilled.
func (e *Enforcer) CheckQuota(ctx context.Context, tenantID string, resource ResourceType, amount int64) error {
	if !resource.IsValid() {
		return ErrInvalidResource{Resource: resource}
	}
	if amount < 0 {
		return ErrInvalidAmount{Resource: resource, Amount: amount}
	}

	limit, taken, err := e.standing(ctx, tenantID, resource)
	if err != nil {
		return err
	}
	return fits(tenantID, resource, amount, limit, taken)
}

// Reserve creates a temporary quota reservation that names no resource. When
// it expires, its amount is given back without a question.
func (e *Enforcer) Reserve(ctx context.Context, tenantID string, resource ResourceType, amount int64) (*Reservation, error) {
	return e.ReserveFor(ctx, tenantID, resource, amount, Purpose{})
}

// ReserveFor creates a temporary quota reservation for the resource purpose
// names. The caller ends it with Commit or Release. A stored reservation that
// was not ended keeps its amount after its expiry until SettleExpired decides
// it.
func (e *Enforcer) ReserveFor(ctx context.Context, tenantID string, resource ResourceType, amount int64, purpose Purpose) (*Reservation, error) {
	if !resource.IsValid() {
		return nil, ErrInvalidResource{Resource: resource}
	}
	if amount <= 0 {
		return nil, ErrInvalidAmount{Resource: resource, Amount: amount}
	}
	if (purpose.Kind == "") != (purpose.ID == "") {
		return nil, ErrInvalidPurpose{Purpose: purpose}
	}

	now := e.clk.Now()
	reservation := &Reservation{
		ID:        newReservationID(tenantID),
		TenantID:  tenantID,
		Resource:  resource,
		Amount:    amount,
		CreatedAt: now,
		ExpiresAt: now.Add(e.reservationTTL),
		Purpose:   purpose,
	}

	reserve := e.reserveLocal
	if e.records != nil {
		reserve = e.reserveStored
	}
	if err := reserve(ctx, reservation); err != nil {
		return nil, err
	}

	e.logger.Debug("quota reservation created",
		slog.String("reservation_id", reservation.ID),
		slog.String("tenant_id", tenantID),
		slog.String("resource", string(resource)),
		slog.Int64("amount", amount),
	)

	return reservation, nil
}

// newReservationID returns a new reservation ID. It carries the tenant's ID,
// so that any node finds the record that holds the reservation.
func newReservationID(tenantID string) string {
	return uuid.New().String() + "." + tenantID
}

// reservationTenant returns the tenant whose record holds the reservation.
func reservationTenant(reservationID string) (string, bool) {
	_, tenantID, _ := strings.Cut(reservationID, ".")
	return tenantID, tenantID != ""
}

func (e *Enforcer) reserveLocal(ctx context.Context, reservation *Reservation) error {
	e.localMu.Lock()
	defer e.localMu.Unlock()

	if err := e.CheckQuota(ctx, reservation.TenantID, reservation.Resource, reservation.Amount); err != nil {
		return err
	}
	e.pending.Store(reservation.ID, reservation)
	return nil
}

// reserveStored checks the limit and records the reservation in one guarded
// write. When the limit is reached it first decides the tenant's expired
// reservations, and tries again if one of them was decided.
func (e *Enforcer) reserveStored(ctx context.Context, reservation *Reservation) error {
	e.tenants.Store(reservation.TenantID, struct{}{})
	take := func(record *Record) error {
		limit, taken, err := e.standingOf(record, reservation.Resource)
		if err != nil {
			return err
		}
		if err := fits(record.TenantID, reservation.Resource, reservation.Amount, limit, taken); err != nil {
			return err
		}
		held := *reservation
		record.Reservations = append(record.Reservations, &held)
		return nil
	}

	err := e.update(ctx, reservation.TenantID, take)
	var full ErrQuotaExceeded
	if !errors.As(err, &full) {
		return err
	}
	settled, settleErr := e.SettleExpired(ctx, reservation.TenantID)
	if settleErr != nil {
		e.logger.Warn("expired quota reservations not settled",
			slog.String("tenant_id", reservation.TenantID), slog.Any("error", settleErr))
	}
	if settled == 0 {
		return err
	}
	return e.update(ctx, reservation.TenantID, take)
}

// SettleExpired decides the tenant's expired stored reservations and returns
// how many it decided. When the resource a reservation names does not exist,
// or it names none, the amount is given back. When the resource exists, the
// amount becomes use. When this cannot be told, the reservation stays, counts
// against the limit and is asked about again the next time.
//
// A reservation that became use this way stays in the record, marked committed,
// as the one a create committed does: it says what the resource takes until the
// resource is gone. A create that is still running then gets
// ErrReservationAlreadyCommitted from Commit and Release.
//
// With a store that keeps no records it does nothing.
func (e *Enforcer) SettleExpired(ctx context.Context, tenantID string) (int, error) {
	if e.records == nil {
		return 0, nil
	}
	record, err := e.record(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	// The question is asked before the write: the change can run many times.
	inUse := make(map[string]bool)
	for _, held := range record.Reservations {
		if !e.expired(held) {
			continue
		}
		if held.Purpose == (Purpose{}) {
			inUse[held.ID] = false
			continue
		}
		if held.Committed || e.exists == nil {
			continue
		}
		exists, err := e.exists(ctx, tenantID, held.Purpose)
		if err != nil {
			e.logger.Warn("expired quota reservation stays: its resource could not be looked up",
				slog.String("reservation_id", held.ID),
				slog.String("kind", held.Purpose.Kind),
				slog.String("id", held.Purpose.ID),
				slog.Any("error", err))
			continue
		}
		inUse[held.ID] = exists
	}
	if len(inUse) == 0 {
		return 0, nil
	}

	settled := 0
	err = e.update(ctx, tenantID, func(record *Record) error {
		settled = 0
		now := e.clk.Now()
		for _, held := range slices.Clone(record.Reservations) {
			exists, decided := inUse[held.ID]
			if !decided || held.Committed || !e.expired(held) {
				continue
			}
			settled++
			if !exists {
				record.drop(held.ID)
				continue
			}
			record.use(held.Resource, held.Amount, now)
			held.Committed = true
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return settled, nil
}

// Commit finalizes a reservation, updating actual usage. A stored reservation
// that expired but was not settled still holds its amount and is committed.
func (e *Enforcer) Commit(ctx context.Context, reservationID string) error {
	end := e.commitLocal
	if e.records != nil {
		end = func(ctx context.Context, id string) (*Reservation, error) { return e.endStored(ctx, id, true) }
	}
	reservation, err := end(ctx, reservationID)
	if err != nil {
		return err
	}

	e.logger.Debug("quota reservation committed",
		slog.String("reservation_id", reservationID),
		slog.String("tenant_id", reservation.TenantID),
		slog.String("resource", string(reservation.Resource)),
		slog.Int64("amount", reservation.Amount),
	)

	return nil
}

// endStored takes the reservation out of its record in one guarded write and,
// when commit is set, adds its amount to the use. A committed reservation that
// names a resource stays, marked committed: it says what the resource takes.
// It returns the reservation.
func (e *Enforcer) endStored(ctx context.Context, reservationID string, commit bool) (*Reservation, error) {
	tenantID, ok := reservationTenant(reservationID)
	if !ok {
		return nil, ErrReservationNotFound{ID: reservationID}
	}
	var ended Reservation
	err := e.update(ctx, tenantID, func(record *Record) error {
		held := record.reservation(reservationID)
		if held == nil {
			return ErrReservationNotFound{ID: reservationID}
		}
		if held.Committed {
			return ErrReservationAlreadyCommitted{ID: reservationID}
		}
		ended = *held
		if commit {
			record.use(held.Resource, held.Amount, e.clk.Now())
			if held.Purpose != (Purpose{}) {
				held.Committed = true
				return nil
			}
		}
		record.drop(reservationID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &ended, nil
}

func (e *Enforcer) commitLocal(ctx context.Context, reservationID string) (*Reservation, error) {
	e.localMu.Lock()
	defer e.localMu.Unlock()

	value, ok := e.pending.Load(reservationID)
	if !ok {
		return nil, ErrReservationNotFound{ID: reservationID}
	}

	reservation := value.(*Reservation)

	if reservation.Committed {
		return nil, ErrReservationAlreadyCommitted{ID: reservationID}
	}

	if e.expired(reservation) {
		e.pending.Delete(reservationID)
		return nil, ErrReservationExpired{ID: reservationID}
	}

	// Get current usage.
	usage, err := e.store.GetUsage(ctx, reservation.TenantID)
	if err != nil {
		return nil, ErrStoreFailed{Operation: "GetUsage", Err: err}
	}

	if usage == nil {
		usage = &TenantUsage{
			TenantID:  reservation.TenantID,
			Timestamp: e.clk.Now(),
		}
	}

	// Update usage.
	currentUsage := usage.GetUsage(reservation.Resource)
	usage.SetUsage(reservation.Resource, currentUsage+reservation.Amount)
	usage.Timestamp = e.clk.Now()

	if err := e.store.UpdateUsage(ctx, reservation.TenantID, usage); err != nil {
		return nil, ErrStoreFailed{Operation: "UpdateUsage", Err: err}
	}

	// Mark reservation as committed and remove from pending.
	reservation.Committed = true
	e.pending.Delete(reservationID)

	return reservation, nil
}

// Release cancels a reservation without updating usage.
func (e *Enforcer) Release(ctx context.Context, reservationID string) error {
	end := e.releaseLocal
	if e.records != nil {
		end = func(ctx context.Context, id string) (*Reservation, error) { return e.endStored(ctx, id, false) }
	}
	reservation, err := end(ctx, reservationID)
	if err != nil {
		return err
	}

	e.logger.Debug("quota reservation released",
		slog.String("reservation_id", reservationID),
		slog.String("tenant_id", reservation.TenantID),
		slog.String("resource", string(reservation.Resource)),
		slog.Int64("amount", reservation.Amount),
	)

	return nil
}

func (e *Enforcer) releaseLocal(_ context.Context, reservationID string) (*Reservation, error) {
	e.localMu.Lock()
	defer e.localMu.Unlock()

	value, ok := e.pending.Load(reservationID)
	if !ok {
		return nil, ErrReservationNotFound{ID: reservationID}
	}
	reservation := value.(*Reservation)
	if reservation.Committed {
		return nil, ErrReservationAlreadyCommitted{ID: reservationID}
	}
	e.pending.Delete(reservationID)
	return reservation, nil
}

// ReleaseUsage directly releases used quota (for resource deletion). The
// amount in use never goes below zero.
func (e *Enforcer) ReleaseUsage(ctx context.Context, tenantID string, resource ResourceType, amount int64) error {
	if !resource.IsValid() {
		return ErrInvalidResource{Resource: resource}
	}
	if amount <= 0 {
		return ErrInvalidAmount{Resource: resource, Amount: amount}
	}

	release := e.releaseUsageLocal
	if e.records != nil {
		release = e.releaseUsageStored
	}
	newUsage, err := release(ctx, tenantID, resource, amount)
	if err != nil {
		return err
	}

	e.logger.Debug("quota usage released",
		slog.String("tenant_id", tenantID),
		slog.String("resource", string(resource)),
		slog.Int64("amount", amount),
		slog.Int64("new_usage", newUsage),
	)

	return nil
}

func (e *Enforcer) releaseUsageStored(ctx context.Context, tenantID string, resource ResourceType, amount int64) (int64, error) {
	var newUsage int64
	err := e.update(ctx, tenantID, func(record *Record) error {
		if record.Usage == nil {
			return ErrTenantNotFound{TenantID: tenantID}
		}
		record.use(resource, -amount, e.clk.Now())
		newUsage = record.Usage.GetUsage(resource)
		return nil
	})
	return newUsage, err
}

func (e *Enforcer) releaseUsageLocal(ctx context.Context, tenantID string, resource ResourceType, amount int64) (int64, error) {
	e.localMu.Lock()
	defer e.localMu.Unlock()

	usage, err := e.store.GetUsage(ctx, tenantID)
	if err != nil {
		return 0, ErrStoreFailed{Operation: "GetUsage", Err: err}
	}
	if usage == nil {
		return 0, ErrTenantNotFound{TenantID: tenantID}
	}

	newUsage := max(usage.GetUsage(resource)-amount, 0)
	usage.SetUsage(resource, newUsage)
	usage.Timestamp = e.clk.Now()

	if err := e.store.UpdateUsage(ctx, tenantID, usage); err != nil {
		return 0, ErrStoreFailed{Operation: "UpdateUsage", Err: err}
	}
	return newUsage, nil
}

// GetAvailable returns available quota for a resource.
func (e *Enforcer) GetAvailable(ctx context.Context, tenantID string, resource ResourceType) (int64, error) {
	if !resource.IsValid() {
		return 0, ErrInvalidResource{Resource: resource}
	}

	limit, taken, err := e.standing(ctx, tenantID, resource)
	if err != nil {
		return 0, err
	}
	return max(limit-taken, 0), nil
}

// GetUtilization returns quota utilization percentage (0.0 to 1.0).
func (e *Enforcer) GetUtilization(ctx context.Context, tenantID string, resource ResourceType) (float64, error) {
	if !resource.IsValid() {
		return 0, ErrInvalidResource{Resource: resource}
	}

	limit, taken, err := e.standing(ctx, tenantID, resource)
	if err != nil {
		return 0, err
	}
	if limit == 0 {
		return 0, nil
	}
	return min(float64(taken)/float64(limit), 1.0), nil
}

// cleanupTimeout bounds one CleanupExpiredReservations of stored reservations.
const cleanupTimeout = 30 * time.Second

// cleanupStored settles the expired reservations of every tenant this enforcer
// reserved for.
func (e *Enforcer) cleanupStored() int {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()

	count := 0
	e.tenants.Range(func(key, _ any) bool {
		tenantID := key.(string)
		settled, err := e.SettleExpired(ctx, tenantID)
		if err != nil {
			e.logger.Warn("expired quota reservations not settled",
				slog.String("tenant_id", tenantID), slog.Any("error", err))
		}
		count += settled
		return ctx.Err() == nil
	})
	return count
}

// CleanupExpiredReservations removes expired reservations and returns how many.
// Stored ones are settled as SettleExpired says, for the tenants this enforcer
// reserved for; another node's are settled there, or by the next reservation
// that reaches the tenant's limit.
func (e *Enforcer) CleanupExpiredReservations() int {
	if e.records != nil {
		return e.cleanupStored()
	}

	count := 0

	e.pending.Range(func(key, value any) bool {
		reservation := value.(*Reservation)
		if e.expired(reservation) && !reservation.Committed {
			e.pending.Delete(key)
			count++

			e.logger.Debug("expired reservation cleaned up",
				slog.String("reservation_id", reservation.ID),
				slog.String("tenant_id", reservation.TenantID),
			)
		}
		return true
	})

	return count
}

// GetReservation returns a reservation by ID.
func (e *Enforcer) GetReservation(reservationID string) (*Reservation, error) {
	if e.records != nil {
		tenantID, ok := reservationTenant(reservationID)
		if !ok {
			return nil, ErrReservationNotFound{ID: reservationID}
		}
		record, err := e.record(context.Background(), tenantID)
		if err != nil {
			return nil, err
		}
		if held := record.reservation(reservationID); held != nil {
			return held, nil
		}
		return nil, ErrReservationNotFound{ID: reservationID}
	}

	value, ok := e.pending.Load(reservationID)
	if !ok {
		return nil, ErrReservationNotFound{ID: reservationID}
	}

	return value.(*Reservation), nil
}

// GetPendingReservations returns all pending reservations for a tenant. A
// stored one is pending until it is ended or settled, also after its expiry.
func (e *Enforcer) GetPendingReservations(tenantID string) []*Reservation {
	var reservations []*Reservation

	if e.records != nil {
		record, err := e.record(context.Background(), tenantID)
		if err != nil {
			e.logger.Warn("quota reservations not read",
				slog.String("tenant_id", tenantID), slog.Any("error", err))
			return nil
		}
		for _, held := range record.Reservations {
			if !held.Committed {
				reservations = append(reservations, held)
			}
		}
		return reservations
	}

	e.pending.Range(func(_, value any) bool {
		reservation := value.(*Reservation)
		if reservation.TenantID == tenantID && !reservation.Committed && !e.expired(reservation) {
			reservations = append(reservations, reservation)
		}
		return true
	})

	return reservations
}
