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

// Package computequota takes what a machine or a container needs from its
// tenant's quota before it is made, and returns it once it is gone.
//
// What one resource takes is its allocation: the reservations of the tenant's
// stored quota record that carry the allocation's ID in their purpose. They stay
// in the record, marked committed, for as long as the resource exists. The
// record therefore says after a restart and on any node what a delete returns,
// and an allocation that is no longer in it cannot be returned a second time.
package computequota

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// Kinds of resource an allocation is for.
const (
	KindVM        = "vm"
	KindContainer = "container"
)

// settleTimeout bounds one commit or give-back, which also runs when the
// request that caused it is already cancelled.
const settleTimeout = 30 * time.Second

// undoTimeout bounds the removal of what a failed create may have left at a
// provider.
const undoTimeout = 5 * time.Minute

// refTenant separates the allocation ID from the tenant ID in a reference.
const refTenant = " tenant="

// ErrNoTenant refuses a create whose caller names no tenant and is not the
// platform's local operator: there is no quota to take it from.
type ErrNoTenant struct{}

func (ErrNoTenant) Error() string {
	return "caller has no tenant to create a machine or container for"
}

// GRPCStatus gives the refusal its class on every transport.
func (e ErrNoTenant) GRPCStatus() *status.Status {
	return status.New(codes.PermissionDenied, e.Error())
}

// ErrInvalidRef is returned for a stored reference that names no allocation.
type ErrInvalidRef struct{ Ref string }

func (e ErrInvalidRef) Error() string {
	return "quota reference " + strconv.Quote(e.Ref) + " names no allocation"
}

// ErrAmountUnknown refuses a create whose size cannot be determined, so that
// nothing is made that the quota does not count.
type ErrAmountUnknown struct {
	What string
	Err  error
}

func (e ErrAmountUnknown) Error() string {
	msg := "cannot determine the " + e.What + " to take from the tenant's quota"
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e ErrAmountUnknown) Unwrap() error { return e.Err }

// GRPCStatus gives the refusal its class on every transport.
func (e ErrAmountUnknown) GRPCStatus() *status.Status {
	return status.New(codes.FailedPrecondition, e.Error())
}

// IsRefusal reports whether err refuses a create for its tenant's quota: the
// limit is reached, the quota could not be read or written, the caller has no
// tenant, or the amounts are unknown.
func IsRefusal(err error) bool {
	return errors.As(err, new(quota.ErrQuotaExceeded)) ||
		errors.As(err, new(quota.ErrStoreFailed)) ||
		errors.As(err, new(quota.ErrRecordConflict)) ||
		errors.As(err, new(ErrNoTenant)) ||
		errors.As(err, new(ErrAmountUnknown))
}

// Lookup reports whether the resource with the ID exists and belongs to the
// allocation ref names. An error means that this cannot be told now.
type Lookup func(ctx context.Context, id, ref string) (bool, error)

// Guarded is an orchestrator that reserves its creates through a guard.
// SetQuotaGuard is called once, before the orchestrator serves requests.
type Guarded interface {
	SetQuotaGuard(guard *Guard)
}

// Quotas are the tenants' quota records and the enforcer over them.
type Quotas struct {
	Enforcer *quota.Enforcer
	Records  quota.RecordStore
}

// Guard reserves what a create takes from the quota of the caller's tenant. A
// nil guard reserves nothing: an orchestrator that is used as a library,
// without tenants, has none.
type Guard struct {
	quotas   Quotas
	tenantOf func(ctx context.Context) (string, error)
	logger   *logging.Logger

	// scope names where the resources live, and lookup answers for them.
	scope  string
	lookup Lookup

	// live are the references of the allocations this process is making or
	// taking over; they are not looked up.
	live sync.Map
	// gone are the references whose resource is gone but whose amounts the
	// store has not taken back yet.
	gone sync.Map
	// moved are the purposes of the references that were adopted and whose
	// allocation the store does not name this scope for yet.
	moved sync.Map
	// seen are the tenants whose allocations were reconciled since the start.
	seen sync.Map
}

// New returns a guard over quotas. tenantOf names the tenant of the
// authenticated caller; its error refuses the create.
func New(quotas Quotas, tenantOf func(ctx context.Context) (string, error), logger *logging.Logger) *Guard {
	return &Guard{quotas: quotas, tenantOf: tenantOf, logger: logger}
}

// Bind tells the guard where the orchestrator's resources live and how to look
// one up. An allocation is only looked up through a guard with its scope.
func (g *Guard) Bind(scope string, lookup Lookup) {
	if g != nil {
		g.scope, g.lookup = scope, lookup
	}
}

// Hold is the allocation of one machine or container. A nil hold takes nothing.
type Hold struct {
	guard    *Guard
	id       string // the allocation's ID
	tenantID string
	purpose  quota.Purpose

	mu           sync.Mutex
	reservations []string
}

// Reserve takes one unit of the kind's count and the given vCPUs, memory (MB)
// and disk (GB) from the quota of the caller's tenant, for the resource kind
// and id name. Amounts of zero are not reserved. It takes all of them or none.
func (g *Guard) Reserve(ctx context.Context, kind, id string, cpus, memoryMB, diskGB int) (*Hold, error) {
	if g == nil {
		return nil, nil
	}
	tenantID, err := g.tenantOf(ctx)
	if err != nil {
		return nil, err
	}
	g.retryPending(ctx)
	// What an earlier process left behind is settled at the tenant's first
	// create, not only at its limit.
	if _, seen := g.seen.LoadOrStore(tenantID, struct{}{}); !seen {
		g.reconcile(ctx, tenantID)
	}

	allocation := uuid.NewString()
	hold := &Hold{
		guard: g, id: allocation, tenantID: tenantID,
		purpose: quota.Purpose{Kind: kind, ID: allocation + "@" + g.scope + "/" + id},
	}
	g.live.Store(hold.Ref(), struct{}{})
	count := quota.ResourceVMs
	if kind == KindContainer {
		count = quota.ResourceContainers
	}
	for _, want := range []struct {
		resource quota.ResourceType
		amount   int
	}{
		{count, 1},
		{quota.ResourceVCPUs, cpus},
		{quota.ResourceMemory, memoryMB},
		{quota.ResourceDisk, diskGB},
	} {
		if want.amount == 0 {
			continue
		}
		if err := hold.take(ctx, want.resource, int64(want.amount)); err != nil {
			hold.GiveBack(ctx)
			return nil, err
		}
	}
	return hold, nil
}

// take reserves one amount for the hold. At the limit it first returns what
// resources that no longer exist still take, and tries once more.
func (h *Hold) take(ctx context.Context, resource quota.ResourceType, amount int64) error {
	reservation, err := h.guard.quotas.Enforcer.ReserveFor(ctx, h.tenantID, resource, amount, h.purpose)
	if errors.As(err, new(quota.ErrQuotaExceeded)) && h.guard.reconcile(ctx, h.tenantID) {
		reservation, err = h.guard.quotas.Enforcer.ReserveFor(ctx, h.tenantID, resource, amount, h.purpose)
	}
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reservations = append(h.reservations, reservation.ID)
	return nil
}

// Commit makes the reserved amounts use. After an error the caller removes what
// it created and calls GiveBack, or Abandon when it could not remove it.
func (h *Hold) Commit(ctx context.Context) error {
	if h == nil {
		return nil
	}
	ctx, cancel := settleContext(ctx)
	defer cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.reservations) > 0 {
		// Another node may already have counted the amount as use.
		err := h.guard.quotas.Enforcer.Commit(ctx, h.reservations[0])
		if err != nil && !errors.As(err, new(quota.ErrReservationAlreadyCommitted)) {
			return err
		}
		h.reservations = h.reservations[1:]
	}
	// From here on the lookup answers for the resource, also when something
	// else than this process removes it.
	h.guard.live.Delete(h.Ref())
	return nil
}

// Grow reserves more disk (GB) for an existing resource from the quota of the
// tenant that owns it. The caller ends it with settle: grown true makes the
// amount use, false returns it.
func (h *Hold) Grow(ctx context.Context, diskGB int) (settle func(grown bool) error, err error) {
	if h == nil || diskGB <= 0 {
		return func(bool) error { return nil }, nil
	}
	enforcer := h.guard.quotas.Enforcer
	reservation, err := enforcer.ReserveFor(ctx, h.tenantID, quota.ResourceDisk, int64(diskGB), h.purpose)
	if errors.As(err, new(quota.ErrQuotaExceeded)) && h.guard.reconcile(ctx, h.tenantID) {
		reservation, err = enforcer.ReserveFor(ctx, h.tenantID, quota.ResourceDisk, int64(diskGB), h.purpose)
	}
	if err != nil {
		return nil, err
	}
	return func(grown bool) error {
		ctx, cancel := settleContext(ctx)
		defer cancel()
		if !grown {
			return enforcer.Release(ctx, reservation.ID)
		}
		err := enforcer.Commit(ctx, reservation.ID)
		if errors.As(err, new(quota.ErrReservationAlreadyCommitted)) || errors.As(err, new(quota.ErrReservationNotFound)) {
			return nil // settled by another node, or returned with the resource
		}
		return err
	}, nil
}

// GiveBack returns everything the allocation takes, reserved or in use. The
// caller knows that the resource does not exist. A repeated call, here or on
// another node, returns nothing twice. When the store does not answer, the next
// Reserve tries again, and after a restart the lookup finds the resource gone.
func (h *Hold) GiveBack(ctx context.Context) {
	if h == nil {
		return
	}
	ref := h.Ref()
	h.guard.live.Delete(ref)
	h.guard.gone.Store(ref, nil)
	h.guard.retryPending(ctx)
}

// Abandon leaves the amounts taken because it is not known whether the resource
// exists. A later create that reaches the limit looks it up and decides.
func (h *Hold) Abandon() {
	if h != nil {
		h.guard.live.Delete(h.Ref())
	}
}

// End settles the hold of a create or a delete: GiveBack when the resource is
// known not to exist, Abandon when it may exist.
func (h *Hold) End(ctx context.Context, gone bool) {
	if h == nil {
		return
	}
	if gone {
		h.GiveBack(ctx)
		return
	}
	h.guard.logger.Warnf("quota stays taken until its resource is known to be gone: allocation %s", h.id)
	h.Abandon()
}

// Undo settles the hold of a create whose outcome the provider did not report.
// It looks the resource up and, when it exists, runs remove for it, which
// reports whether it is known to be gone. In every other case the amounts stay
// taken: a resource that is not there yet may still appear. Undo also runs when
// ctx is already cancelled.
func (h *Hold) Undo(ctx context.Context, remove func(ctx context.Context) (gone bool, err error)) {
	if h == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), undoTimeout)
	defer cancel()
	h.End(ctx, h.undone(ctx, remove))
}

func (h *Hold) undone(ctx context.Context, remove func(ctx context.Context) (gone bool, err error)) bool {
	if h.guard.lookup == nil {
		return false
	}
	_, place, _ := strings.Cut(h.purpose.ID, "@")
	id := strings.TrimPrefix(place, h.guard.scope+"/")
	found, err := h.guard.lookup(ctx, id, h.Ref())
	if err != nil || !found {
		if err != nil {
			h.guard.logger.Error(err, "the resource of a failed create could not be looked up", "id", id)
		}
		return false
	}
	gone, err := remove(ctx)
	if err != nil {
		h.guard.logger.Error(err, "the resource of a failed create could not be removed", "id", id)
		return false
	}
	return gone
}

// Ref is the reference to the allocation, as text to keep with the resource,
// for example "<allocation ID> tenant=<tenant ID>". It is empty for a hold that
// takes nothing. HoldOf reads it.
func (h *Hold) Ref() string {
	if h == nil {
		return ""
	}
	return h.id + refTenant + h.tenantID
}

// HoldOf is the hold of an existing resource, from the reference kept with it.
// A resource without a reference holds nothing.
func (g *Guard) HoldOf(kind, id, ref string) (*Hold, error) {
	if g == nil || ref == "" {
		return nil, nil
	}
	allocation, tenantID, err := parseRef(ref)
	if err != nil {
		return nil, err
	}
	return &Hold{
		guard: g, id: allocation, tenantID: tenantID,
		purpose: quota.Purpose{Kind: kind, ID: allocation + "@" + g.scope + "/" + id},
	}, nil
}

// Adopt takes over the hold of a resource that moved here from another scope.
// From then on this guard's lookup answers for the allocation. A store that
// does not answer is asked again on the next Reserve or GiveBack.
func (h *Hold) Adopt(ctx context.Context) {
	if h == nil {
		return
	}
	h.guard.live.Store(h.Ref(), struct{}{})
	h.guard.moved.Store(h.Ref(), h.purpose)
	h.guard.retryPending(ctx)
}

// Delete runs remove for the resource and then returns what it takes. stored
// reads the reference kept with the resource, before the resource is gone.
// remove reports whether the resource is known to be gone: a removal that is
// only under way keeps the amounts until a lookup finds it gone. notFound tells
// the error of a resource that does not exist: when a concurrent delete was
// faster than this one, both return the one allocation and both succeed.
func (g *Guard) Delete(ctx context.Context, kind, id string, stored func() (string, error), notFound func(error) bool, remove func() (gone bool, err error)) error {
	if g == nil {
		_, err := remove()
		return err
	}
	ref, err := stored()
	if err != nil && !notFound(err) {
		return err
	}
	hold, refErr := g.HoldOf(kind, id, ref)
	if refErr != nil {
		g.logger.Error(refErr, "quota amount not given back", "id", id)
	}
	gone, err := remove()
	if err != nil {
		if hold == nil || !notFound(err) {
			return err
		}
		gone = true
	}
	hold.End(ctx, gone)
	return nil
}

// retryPending writes what the store has not taken yet: the new scope of the
// adopted allocations, and the return of those whose resource is gone.
func (g *Guard) retryPending(ctx context.Context) {
	ctx, cancel := settleContext(ctx)
	defer cancel()
	g.settleAll(ctx, &g.moved, func(record *quota.Record, held []*quota.Reservation, purpose any) {
		for _, r := range held {
			r.Purpose = purpose.(quota.Purpose)
		}
	})
	g.settleAll(ctx, &g.gone, func(record *quota.Record, held []*quota.Reservation, _ any) {
		giveBack(record, held)
	})
}

// settleAll applies settle to the allocation of every pending reference and
// drops the references the store took it for.
func (g *Guard) settleAll(ctx context.Context, pending *sync.Map, settle func(record *quota.Record, held []*quota.Reservation, value any)) {
	pending.Range(func(key, value any) bool {
		allocation, tenantID, err := parseRef(key.(string))
		if err == nil {
			err = g.change(ctx, tenantID, func(record *quota.Record) bool {
				held := allocationOf(record, allocation)
				settle(record, held, value)
				return len(held) > 0
			})
		}
		if err != nil {
			g.logger.Error(err, "quota allocation not settled yet", "tenant_id", tenantID, "allocation", allocation)
			return true
		}
		pending.Delete(key)
		return true
	})
}

// reconcile decides the tenant's allocations in this guard's scope that no
// running operation here accounts for: the ones whose resource does not exist
// are returned, a reservation whose resource exists becomes use. The resource of
// one that has not expired may still be made by another node, so it stays, as
// does one whose lookup fails. It reports whether it changed anything.
func (g *Guard) reconcile(ctx context.Context, tenantID string) bool {
	if g.lookup == nil {
		return false
	}
	ctx, cancel := settleContext(ctx)
	defer cancel()
	record, err := g.quotas.Records.GetRecord(ctx, tenantID)
	if errors.As(err, new(quota.ErrTenantNotFound)) {
		return false
	}
	if err != nil {
		g.logger.Error(err, "quota allocations not reconciled", "tenant_id", tenantID)
		return false
	}
	exists := map[quota.Purpose]bool{}
	for _, held := range record.Reservations {
		if _, known := exists[held.Purpose]; known || !decidable(held) {
			continue
		}
		allocation, place, ok := strings.Cut(held.Purpose.ID, "@")
		id, here := strings.CutPrefix(place, g.scope+"/")
		if !ok || !here {
			continue
		}
		ref := allocation + refTenant + tenantID
		if _, live := g.live.Load(ref); live {
			continue
		}
		found, err := g.lookup(ctx, id, ref)
		if err != nil {
			g.logger.Error(err, "quota allocation stays: its resource could not be looked up", "id", id)
			continue
		}
		exists[held.Purpose] = found
	}

	changed := false
	err = g.change(ctx, tenantID, func(record *quota.Record) bool {
		changed = false
		for _, held := range slices.Clone(record.Reservations) {
			found, decided := exists[held.Purpose]
			switch {
			case !decided || !decidable(held) || (found && held.Committed):
				continue
			case found:
				use(record, held.Resource, held.Amount)
				held.Committed = true
			default:
				giveBack(record, []*quota.Reservation{held})
			}
			changed = true
		}
		return changed
	})
	if err != nil {
		g.logger.Error(err, "quota allocations not reconciled", "tenant_id", tenantID)
		return false
	}
	return changed
}

// decidable reports whether no create can still be running for the reservation,
// and a lookup that is behind the create has caught up. A committed reservation
// keeps the expiry it was made with.
func decidable(held *quota.Reservation) bool { return held.IsExpired() }

// errUnchanged ends an update that has nothing to write.
type errUnchanged struct{}

func (errUnchanged) Error() string { return "quota record unchanged" }

// change writes the tenant's record when apply reports a change.
func (g *Guard) change(ctx context.Context, tenantID string, apply func(*quota.Record) bool) error {
	err := g.quotas.Records.UpdateRecord(ctx, tenantID, func(record *quota.Record) error {
		if !apply(record) {
			return errUnchanged{}
		}
		return nil
	})
	if errors.As(err, new(errUnchanged)) {
		return nil
	}
	return err
}

// allocationOf are the record's reservations of the allocation.
func allocationOf(record *quota.Record, allocation string) []*quota.Reservation {
	var held []*quota.Reservation
	for _, r := range record.Reservations {
		if strings.HasPrefix(r.Purpose.ID, allocation+"@") {
			held = append(held, r)
		}
	}
	return held
}

// giveBack takes the reservations out of the record, and what is in use of them
// out of the use.
func giveBack(record *quota.Record, held []*quota.Reservation) {
	for _, r := range held {
		if r.Committed {
			use(record, r.Resource, -r.Amount)
		}
	}
	record.Reservations = slices.DeleteFunc(record.Reservations, func(r *quota.Reservation) bool { return slices.Contains(held, r) })
}

func use(record *quota.Record, resource quota.ResourceType, amount int64) {
	if record.Usage == nil {
		record.Usage = &quota.TenantUsage{TenantID: record.TenantID}
	}
	record.Usage.SetUsage(resource, max(record.Usage.GetUsage(resource)+amount, 0))
	record.Usage.Timestamp = time.Now()
}

func parseRef(ref string) (allocation, tenantID string, err error) {
	allocation, tenantID, ok := strings.Cut(ref, refTenant)
	if !ok || tenantID == "" || uuid.Validate(allocation) != nil {
		return "", "", ErrInvalidRef{Ref: ref}
	}
	return allocation, tenantID, nil
}

func settleContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
}
