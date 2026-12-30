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
//
// A create commits all its reservations in one write as its last step. One that
// is not committed belongs to a create that has not finished.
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

// extendEvery and extendBy keep the reservations of a create standing while its
// provider works on it. A request ends leaseMargin before its reservations do,
// so more than one extension can fail before they expire.
const (
	extendEvery = 30 * time.Second
	extendBy    = 5 * time.Minute
)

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
// tenant, or the amounts are unknown. It also reports the refusals of a delete,
// a disk's growth and a migration.
func IsRefusal(err error) bool {
	return errors.As(err, new(quota.ErrQuotaExceeded)) ||
		errors.As(err, new(quota.ErrStoreFailed)) ||
		errors.As(err, new(quota.ErrRecordConflict)) ||
		errors.As(err, new(ErrNoTenant)) ||
		errors.As(err, new(ErrAmountUnknown)) ||
		errors.As(err, new(ErrNotTransferable)) ||
		errors.As(err, new(ErrDeleteRunning)) ||
		errors.As(err, new(ErrGrowthOpen))
}

// Lookup reports whether the resource with the ID exists and belongs to the
// allocation ref names. It also reports true while a create the provider has
// accepted may still make it. An error means that this cannot be told now.
type Lookup func(ctx context.Context, id, ref string) (bool, error)

// Resources tells a guard where an orchestrator's resources live and how to
// look at them.
type Resources struct {
	// Scope names the one inventory Exists looks in, the same on every node
	// that uses it. An error refuses the create.
	Scope func(ctx context.Context) (string, error)
	// Local is set when only this node can look at the resources.
	Local bool
	// Exists answers for a resource.
	Exists Lookup
	// Discard removes what an unfinished create of this node left. It is nil
	// where Exists alone tells what a create has made.
	Discard func(ctx context.Context, id, ref string) error
	// DiskGB is the virtual size of a disk image, for disks that can grow.
	DiskGB func(ctx context.Context, path string) (int, error)
	// DiskAtRest reports whether no earlier request can still change the disk
	// image at path of the resource id. Without it a growth whose disk does not
	// have its new size stays reserved.
	DiskAtRest func(ctx context.Context, id, path string) bool
}

// localScope begins the scope of resources only their own node can look at.
const localScope = "local:"

// foreignGrace is how long after its expiry an unfinished create of another node
// is left to that node.
const foreignGrace = time.Hour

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

	resources Resources
	mu        sync.Mutex
	scope     string // empty until it was resolved

	// live are the references of the allocations this process is making, and
	// the IDs of the growth reservations it has not settled; they are not
	// looked up.
	live sync.Map
	// gone are the references whose resource is gone but whose amounts the
	// store has not taken back yet.
	gone sync.Map
	// moved are the references of the transfers whose end the store has not
	// taken yet, with their homeward or arrived.
	moved sync.Map
	// seen are the tenants whose allocations were reconciled since the start.
	seen sync.Map
}

// New returns a guard over quotas. tenantOf names the tenant of the
// authenticated caller; its error refuses the create.
func New(quotas Quotas, tenantOf func(ctx context.Context) (string, error), logger *logging.Logger) *Guard {
	return &Guard{quotas: quotas, tenantOf: tenantOf, logger: logger}
}

// Bind tells the guard about the orchestrator's resources. An allocation is
// only looked up through a guard with its scope.
func (g *Guard) Bind(resources Resources) {
	if g == nil {
		return
	}
	g.resources = resources
	if resources.Local {
		if _, err := g.place(context.Background()); err != nil {
			g.logger.Error(err, "the scope of the quota allocations is not known yet")
		}
	}
}

// place is the guard's scope. It is resolved once.
func (g *Guard) place(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.scope != "" || g.resources.Scope == nil {
		return g.scope, nil
	}
	scope, err := g.resources.Scope(ctx)
	if err != nil {
		return "", err
	}
	if g.resources.Local {
		scope = localScope + scope
	}
	g.scope = scope
	return scope, nil
}

// known is the guard's scope, or empty when it was not resolved yet.
func (g *Guard) known() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.scope
}

// Hold is the allocation of one machine or container. A nil hold takes nothing.
type Hold struct {
	guard    *Guard
	id       string // the allocation's ID
	tenantID string
	resource string // the resource's ID in the guard's scope
	purpose  quota.Purpose

	// claim is the receiver's token of an allocation that is taken over, and
	// source the place it comes from.
	claim, source string
	// adopted is the place the receiver asked the store to move it to.
	adopted string

	mu       sync.Mutex
	reserved int       // reservations that are not committed yet
	expires  time.Time // of the first one that expires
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
	scope, err := g.place(ctx)
	if err != nil {
		return nil, ErrAmountUnknown{What: "place of the resource", Err: err}
	}
	g.retryPending(ctx)
	// What an earlier process left behind is settled at the tenant's first
	// create, not only at its limit.
	if _, seen := g.seen.LoadOrStore(tenantID, struct{}{}); !seen {
		g.reconcile(ctx, tenantID)
	}

	allocation := uuid.NewString()
	hold := &Hold{
		guard: g, id: allocation, tenantID: tenantID, resource: id,
		purpose: quota.Purpose{Kind: kind, ID: allocation + "@" + scope + "/" + id},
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
	h.reserved++
	if h.expires.IsZero() || reservation.ExpiresAt.Before(h.expires) {
		h.expires = reservation.ExpiresAt
	}
	return nil
}

// Sending bounds the requests of a create to its provider: they end while the
// reservations still stand, so what was accepted is visible to a lookup before
// another node may decide the allocation. The wait for what the provider has
// accepted is not bounded by it: see Accepted.
func (h *Hold) Sending(ctx context.Context) (context.Context, context.CancelFunc) {
	if h == nil {
		return context.WithCancel(ctx)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.expires.IsZero() {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, h.expires.Add(-leaseMargin))
}

// Accepted waits for the operation with which the provider accepted a create.
// It may take longer than a reservation stands, so the hold's reservations are
// extended until wait returns.
func Accepted[T any](ctx context.Context, h *Hold, wait func(context.Context) (T, error)) (T, error) {
	if h == nil {
		return wait(ctx)
	}
	extending, stop := context.WithCancel(context.WithoutCancel(ctx))
	var extender sync.WaitGroup
	extender.Go(func() {
		again := time.NewTicker(extendEvery)
		defer again.Stop()
		for {
			select {
			case <-extending.Done():
				return
			case <-again.C:
				h.extend(extending)
			}
		}
	})
	defer extender.Wait()
	defer stop()
	return wait(ctx)
}

// extend has the reservations stand for extendBy from now. When the store does
// not take that, the next turn tries again.
func (h *Hold) extend(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, settleTimeout)
	defer cancel()
	until := time.Now().Add(extendBy)
	err := h.guard.change(ctx, h.tenantID, func(record *quota.Record) bool {
		changed := false
		for _, r := range allocationOf(record, h.id) {
			if !r.Committed && r.Purpose == h.purpose && r.ExpiresAt.Before(until) {
				r.ExpiresAt, changed = until, true
			}
		}
		return changed
	})
	if err != nil {
		if ctx.Err() == nil {
			h.guard.logger.Error(err, "the reservations of a running create are not extended yet", "id", h.resource)
		}
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.expires.Before(until) {
		h.expires = until
	}
}

// Commit makes the reserved amounts use, all of them in one write. After an
// error the caller removes what it created and calls GiveBack, or Abandon when
// it could not remove it.
func (h *Hold) Commit(ctx context.Context) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.reserved > 0 {
		err := h.mark(ctx, "commit allocation", func(record *quota.Record, held []*quota.Reservation) error {
			if len(held) < h.reserved {
				return errNoAllocation{} // another node returned it
			}
			for _, r := range held {
				if _, discarding := markOf(r.Purpose.Kind, markDiscarding); discarding {
					return errDiscarded{}
				}
			}
			commit(record, held)
			return nil
		})
		if err != nil {
			return err
		}
		h.reserved = 0
	}
	// From here on the lookup answers for the resource, also when something
	// else than this process removes it.
	h.guard.live.Delete(h.Ref())
	return nil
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
	log := h.guard.logger
	found := func() bool {
		found, err := h.guard.resources.Exists(ctx, h.resource, h.Ref())
		if err != nil {
			log.Error(err, "the resource of a failed create could not be looked up", "id", h.resource)
		}
		return found && err == nil
	}
	if h.guard.resources.Exists == nil || !found() {
		return false
	}
	// A delete by the tenant may free the name for another create, so only the
	// holder of the lease removes, and only what is still this allocation's.
	leased, end, err := h.lease(ctx)
	byName := errors.As(err, new(errNoAllocation))
	if byName { // another node returned it
		leased, end, err = h.guard.leaseName(ctx, h.purpose.Kind, h.resource)
	}
	if err != nil {
		log.Error(err, "the resource of a failed create could not be claimed for its removal", "id", h.resource)
		return false
	}
	if !found() {
		end()
		return false
	}
	gone, err := remove(leased)
	if err != nil {
		log.Error(err, "the resource of a failed create could not be removed", "id", h.resource)
	}
	gone = gone && err == nil
	if !gone || byName {
		end()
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
		guard: g, id: allocation, tenantID: tenantID, resource: id,
		purpose: quota.Purpose{Kind: kind, ID: allocation + "@" + g.known() + "/" + id},
	}, nil
}

// retryPending writes what the store has not taken yet: the way back of the
// allocations whose transfer did not happen, and the return of those whose resource is gone.
func (g *Guard) retryPending(ctx context.Context) {
	ctx, cancel := settleContext(ctx)
	defer cancel()
	g.settleAll(ctx, &g.moved, func(_ *quota.Record, held []*quota.Reservation, back any) {
		back.(interface{ apply([]*quota.Reservation) }).apply(held)
	})
	g.settleAll(ctx, &g.gone, func(record *quota.Record, held []*quota.Reservation, _ any) {
		giveBack(record, g.own(held))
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

// own are the reservations for a resource in the guard's scope. An allocation
// that moved to another node with its VM is that node's to change, also while
// this one still has a copy of the VM. A guard without a scope owns all.
func (g *Guard) own(held []*quota.Reservation) []*quota.Reservation {
	scope := g.known()
	if scope == "" {
		return held
	}
	return slices.DeleteFunc(slices.Clone(held), func(r *quota.Reservation) bool {
		_, place, _, _, _ := location(r.Purpose.ID)
		return !strings.HasPrefix(place, scope+"/")
	})
}

// verdict is what reconcile found for a reservation.
type verdict int

const (
	keep verdict = iota
	release
	inUse
	// discard: what an unfinished create left is removed first.
	discard
	// home: the resource was received but not kept here. Its allocation is the
	// source's again.
	home
)

// reconcile decides the tenant's reservations that no running operation
// accounts for: those whose resource does not exist are returned, those of a
// resource that exists become use. The resource of one that has not expired may
// still be made or removed by another node, so it stays, as does one whose
// lookup fails. It reports whether it changed anything.
func (g *Guard) reconcile(ctx context.Context, tenantID string) bool {
	if g.resources.Exists == nil {
		return false
	}
	scope, err := g.place(ctx)
	if err != nil {
		g.logger.Error(err, "quota allocations not reconciled", "tenant_id", tenantID)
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

	// The reservations of one resource share their answer.
	type question struct {
		purpose   quota.Purpose
		committed bool
	}
	type answer struct {
		verdict verdict
		purpose quota.Purpose // the reservation has when the answer is written
	}
	answers := map[question]answer{}
	verdicts := map[string]verdict{}
	asked := map[string]quota.Reservation{}
	for _, held := range record.Reservations {
		if !held.IsExpired() {
			continue
		}
		if _, live := g.live.Load(held.ID); live {
			continue
		}
		about := question{purpose: held.Purpose, committed: held.Committed}
		found, known := answers[about]
		if !known {
			found = answer{verdict: g.decide(ctx, scope, tenantID, held), purpose: held.Purpose}
			if found.verdict == discard {
				found.verdict, found.purpose.Kind = g.discard(ctx, scope, tenantID, held)
			}
			answers[about] = found
		}
		if found.verdict != keep {
			was := *held
			was.Purpose = found.purpose
			verdicts[held.ID], asked[held.ID] = found.verdict, was
		}
	}
	if len(verdicts) == 0 {
		return false
	}

	changed := false
	err = g.change(ctx, tenantID, func(record *quota.Record) bool {
		changed = false
		for _, held := range slices.Clone(record.Reservations) {
			was := asked[held.ID]
			// One that changed since is another operation's.
			if held.Purpose != was.Purpose || held.Committed != was.Committed || !held.ExpiresAt.Equal(was.ExpiresAt) {
				continue
			}
			switch verdicts[held.ID] {
			case release:
				giveBack(record, []*quota.Reservation{held})
			case inUse:
				commit(record, []*quota.Reservation{held})
			case home:
				allocation, _, _, _, _ := location(held.Purpose.ID)
				_, source, _ := adoptedFrom(held.Purpose.Kind)
				held.Purpose = quota.Purpose{Kind: kindOf(held.Purpose.Kind), ID: allocation + "@" + source}
			default:
				continue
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

// decide finds out what an expired reservation still stands for.
func (g *Guard) decide(ctx context.Context, scope, tenantID string, held *quota.Reservation) verdict {
	allocation, place, path, sizeGB, ok := location(held.Purpose.ID)
	if !ok {
		return keep
	}
	id, here := strings.CutPrefix(place, scope+"/")
	if !here {
		// Only its own node can look, and it may never come back. A create that
		// did not commit made nothing that can be used. Anything else, also
		// what was being deleted, may exist until that node says otherwise.
		if strings.HasPrefix(place, localScope) && time.Since(held.ExpiresAt) > foreignGrace &&
			!held.Committed && path == "" {
			return release
		}
		return keep
	}
	ref := allocation + refTenant + tenantID
	if _, live := g.live.Load(ref); live {
		return keep
	}
	if !held.Committed && path == "" && g.resources.Discard != nil {
		return discard
	}
	found, err := g.resources.Exists(ctx, id, ref)
	switch {
	case err != nil:
		g.logger.Error(err, "quota allocation stays: its resource could not be looked up", "id", id)
		return keep
	case !found:
		if _, _, received := adoptedFrom(held.Purpose.Kind); received {
			return home
		}
		return release
	case held.Committed:
		return keep
	case path == "":
		return inUse
	}
	// Its size only tells that the disk did not grow when nothing changes it any
	// more, which is asked first.
	atRest := g.resources.DiskAtRest != nil && g.resources.DiskAtRest(ctx, id, path)
	size, err := g.diskGB(ctx, path)
	switch {
	case err != nil:
		g.logger.Error(err, "quota reservation stays: its disk could not be looked at", "id", id)
		return keep
	case size >= sizeGB:
		return inUse
	case !atRest:
		return keep
	}
	return release
}

// discard removes what the unfinished create of a reservation left. The create
// may have committed since the reservation was read, so its allocation is
// claimed first: either the commit is in the record and the resource stays, or
// the claim is and the create cannot commit any more. It returns the kind the
// reservation has with the claim. After a failure the next pass claims again.
func (g *Guard) discard(ctx context.Context, scope, tenantID string, held *quota.Reservation) (verdict, string) {
	allocation, place, _, _, _ := location(held.Purpose.ID)
	id := strings.TrimPrefix(place, scope+"/")
	hold := &Hold{guard: g, id: allocation, tenantID: tenantID, resource: id}
	kind, err := hold.claimAbandoned(ctx)
	if errors.As(err, new(errNotAbandoned)) || errors.As(err, new(errNoAllocation)) {
		return keep, held.Purpose.Kind
	}
	if err != nil {
		g.logger.Error(err, "quota allocation stays: its unfinished create could not be claimed", "id", id)
		return keep, held.Purpose.Kind
	}
	if err := g.resources.Discard(ctx, id, hold.Ref()); err != nil {
		g.logger.Error(err, "quota allocation stays: what its create left could not be removed", "id", id)
		return keep, kind
	}
	return release, kind
}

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

// commit makes the reservations use. One that is use already stays so.
func commit(record *quota.Record, held []*quota.Reservation) {
	for _, r := range held {
		if !r.Committed {
			use(record, r.Resource, r.Amount)
			r.Committed = true
		}
	}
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
