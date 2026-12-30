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

package computequota

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// The marks a stored allocation carries behind the kind of its purpose. A mark
// is written before the step it announces, so any node can finish or refuse
// that step.
const (
	// markDeleting is followed by the token of the one delete that may remove
	// the resource until the reservations expire.
	markDeleting = "/deleting/"
	// markMoving is followed by the token of the migration attempt and the ID
	// of the VM: "<attempt>/<VM ID>".
	markMoving = "/moving/"
	// markReceiving is followed by the token of the one receiver that may take
	// the allocation over, and the attempt it answers: "<receiver>/<attempt>".
	markReceiving = "/receiving/"
	// markAdopted stands from the moment a receiver has the allocation until it
	// keeps the VM. It is followed by the receiver's claim and the place the
	// allocation goes back to when the VM is not there:
	// "<receiver>/<attempt>/<place>".
	markAdopted = "/adopted/"
	// markDiscarding is followed by the token of the pass that removes what an
	// unfinished create left. The create can no longer commit.
	markDiscarding = "/discarding/"
)

const (
	// leaseTime is how long one delete may take. No other delete of the
	// resource starts before it has passed.
	leaseTime = 10 * time.Minute
	// leaseMargin is how long before the end of its lease, or of its
	// reservations, an operation stops sending requests to its provider: what
	// was sent before is then visible to a lookup.
	leaseMargin = 2 * time.Minute
	// deletePoll is how often a delete looks whether a concurrent one is done.
	deletePoll = 200 * time.Millisecond
)

// ErrNotTransferable refuses a migrating VM that brings no allocation this
// daemon may take over.
type ErrNotTransferable struct{ Reason string }

func (e ErrNotTransferable) Error() string {
	return "the quota allocation of the migrating VM cannot be taken over: " + e.Reason
}

// GRPCStatus gives the refusal its class on every transport.
func (e ErrNotTransferable) GRPCStatus() *status.Status {
	return status.New(codes.PermissionDenied, e.Error())
}

// ErrDeleteRunning is returned when a concurrent delete of the resource did not
// end while the caller waited.
type ErrDeleteRunning struct{ ID string }

func (e ErrDeleteRunning) Error() string {
	return "another delete of " + strconv.Quote(e.ID) + " is still running"
}

// GRPCStatus gives the refusal its class on every transport.
func (e ErrDeleteRunning) GRPCStatus() *status.Status {
	return status.New(codes.Aborted, e.Error())
}

// errNoAllocation tells that the record holds nothing of the allocation.
type errNoAllocation struct{}

func (errNoAllocation) Error() string { return "the quota record has no such allocation" }

// errDiscarded refuses the commit of a create that was taken for abandoned.
type errDiscarded struct{}

func (errDiscarded) Error() string {
	return "the create did not finish in time and what it made is being removed"
}

// GRPCStatus gives the refusal its class on every transport.
func (e errDiscarded) GRPCStatus() *status.Status {
	return status.New(codes.Aborted, e.Error())
}

// errNotAbandoned tells that a create has committed or still has time to.
type errNotAbandoned struct{}

func (errNotAbandoned) Error() string { return "the create is not abandoned" }

// storeError classes an error of the record store, so that a store that does
// not answer refuses the operation as unavailable. Refusals stay as they are.
func storeError(operation string, err error) error {
	if err == nil || errors.As(err, new(errNoAllocation)) || errors.As(err, new(ErrDeleteRunning)) ||
		errors.As(err, new(ErrNotTransferable)) || errors.As(err, new(quota.ErrStoreFailed)) ||
		errors.As(err, new(errDiscarded)) || errors.As(err, new(errNotAbandoned)) ||
		errors.As(err, new(quota.ErrRecordConflict)) {
		return err
	}
	return quota.ErrStoreFailed{Operation: operation, Err: err}
}

// kindOf is the kind of a purpose without its mark.
func kindOf(kind string) string {
	base, _, _ := strings.Cut(kind, "/")
	return base
}

// markOf is what follows mark in a purpose's kind, and empty without it.
func markOf(kind, mark string) (string, bool) {
	value, ok := strings.CutPrefix(kind, kindOf(kind)+mark)
	if !ok {
		return "", false
	}
	return value, true
}

// mark changes the reservations of the hold in one write.
func (h *Hold) mark(ctx context.Context, operation string, apply func(record *quota.Record, held []*quota.Reservation) error) error {
	ctx, cancel := settleContext(ctx)
	defer cancel()
	return storeError(operation, h.guard.quotas.Records.UpdateRecord(ctx, h.tenantID, func(record *quota.Record) error {
		held := allocationOf(record, h.id)
		if len(held) == 0 {
			return errNoAllocation{}
		}
		return apply(record, held)
	}))
}

// claimAbandoned claims the allocation of a create that did not commit in time,
// so that it no longer can, and returns the kind the reservations then have. A
// claim whose pass did not finish is taken over.
func (h *Hold) claimAbandoned(ctx context.Context) (kind string, err error) {
	token := uuid.NewString()
	err = h.mark(ctx, "claim abandoned create", func(_ *quota.Record, held []*quota.Reservation) error {
		for _, r := range held {
			if r.Committed || !r.IsExpired() {
				return errNotAbandoned{}
			}
		}
		for _, r := range held {
			kind = kindOf(r.Purpose.Kind) + markDiscarding + token
			r.Purpose.Kind = kind
		}
		return nil
	})
	return kind, err
}

// lease makes this the one delete that may remove the hold's resource. end
// gives the lease up, for a resource that is not gone. The returned context
// ends while the lease still stands.
func (h *Hold) lease(ctx context.Context) (leased context.Context, end func(), err error) {
	if h == nil {
		return nil, nil, errNoAllocation{}
	}
	token := uuid.NewString()
	until := time.Now().Add(leaseTime)
	before := map[string]quota.Reservation{}
	err = h.mark(ctx, "mark delete", func(_ *quota.Record, held []*quota.Reservation) error {
		clear(before)
		if held = h.guard.own(held); len(held) == 0 {
			return errNoAllocation{}
		}
		for _, r := range held {
			if _, deleting := markOf(r.Purpose.Kind, markDeleting); deleting && !r.IsExpired() {
				return ErrDeleteRunning{ID: h.resource}
			}
		}
		for _, r := range held {
			before[r.ID] = *r
			r.Purpose.Kind = kindOf(r.Purpose.Kind) + markDeleting + token
			r.ExpiresAt = until
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	leased, cancel := context.WithDeadline(ctx, until.Add(-leaseMargin))
	return leased, func() {
		cancel()
		err := h.mark(ctx, "end delete", func(_ *quota.Record, held []*quota.Reservation) error {
			for _, r := range held {
				if owner, _ := markOf(r.Purpose.Kind, markDeleting); owner == token {
					r.Purpose.Kind = kindOf(r.Purpose.Kind)
					r.ExpiresAt = before[r.ID].ExpiresAt
				}
			}
			return nil
		})
		if err != nil && !errors.As(err, new(errNoAllocation)) {
			h.guard.logger.Error(err, "a delete of the resource is possible again when its lease has ended", "id", h.resource)
		}
	}, nil
}

// StartDelete records that the hold's resource is being deleted, before
// anything of it is stopped or removed. A store that does not answer refuses
// the delete, and so does a delete that runs already. The amounts stay taken
// until the resource is known to be gone: when this delete is held up, the next
// look at the resource decides, for a local resource one of its own node. keep
// takes the record back when the resource was not removed.
func (h *Hold) StartDelete(ctx context.Context) (keep func(), err error) {
	if h == nil {
		return func() {}, nil
	}
	_, end, err := h.lease(ctx)
	if errors.As(err, new(errNoAllocation)) {
		return func() {}, nil
	}
	return end, err
}

// Observed is what a delete saw of a resource.
type Observed struct {
	// Ref is the quota reference kept with the resource, or empty.
	Ref string
	// Generation is an ID the provider gives no other resource, also not one
	// that has the same name later.
	Generation string
}

// Delete runs remove for the resource and then returns what it takes. observe
// looks the resource up; its error, also that there is none, ends the delete.
// remove acts on the observed generation only and reports whether the resource
// is known to be gone: a removal that is only under way keeps the amounts until
// a lookup finds it gone. notFound tells the error of a resource that does not
// exist.
//
// A provider may remove by a name that another create can use again once it is
// free. So one delete at a time holds the allocation, or the name when there is
// no allocation, looks again and only then removes. A delete that finds
// another generation then removes nothing: what it was for is gone.
func (g *Guard) Delete(ctx context.Context, kind, id string, observe func(ctx context.Context) (Observed, error), notFound func(error) bool, remove func(ctx context.Context, generation string) (gone bool, err error)) error {
	seen, err := observe(ctx)
	if err != nil {
		return err
	}
	if g == nil {
		_, err := remove(ctx, seen.Generation)
		return err
	}
	if _, err := g.place(ctx); err != nil {
		return err
	}
	hold, err := g.HoldOf(kind, id, seen.Ref)
	if err != nil {
		g.logger.Error(err, "quota amount not given back", "id", id)
	}

	leased, end, err := hold.lease(ctx)
	if errors.As(err, new(ErrDeleteRunning)) {
		return hold.awaitDelete(ctx)
	}
	byName := errors.As(err, new(errNoAllocation))
	if byName {
		leased, end, err = g.leaseName(ctx, kind, id)
	}
	if err != nil {
		return err
	}

	now, err := observe(leased)
	switch {
	case err != nil && !notFound(err):
		end()
		return err
	case err != nil || now.Generation != seen.Generation:
		end()
		hold.GiveBack(ctx)
		return nil
	}
	gone, err := remove(leased, seen.Generation)
	if err != nil && !notFound(err) {
		end()
		return err
	}
	// The lease of an allocation that is returned ends with it. When the store
	// does not take that now, the mark tells another node that it may.
	if gone = gone || err != nil; !gone || byName {
		end()
	}
	hold.End(ctx, gone)
	return nil
}

// leaseName makes this the one delete that may remove the resource with the ID,
// for a resource no allocation accounts for. The lease is a reservation of
// nothing in the platform's record, where every node sees it. It waits for a
// delete that has the lease.
func (g *Guard) leaseName(ctx context.Context, kind, id string) (leased context.Context, end func(), err error) {
	platform, err := g.tenantOf(WithOperator(ctx))
	if err != nil {
		return nil, nil, err
	}
	place := g.known() + "/" + id
	lease := &quota.Reservation{
		ID: uuid.NewString(), TenantID: platform, Resource: quota.ResourceVMs,
		Purpose: quota.Purpose{Kind: kind + markDeleting + uuid.NewString(), ID: uuid.NewString() + "@" + place},
	}
	take := func(record *quota.Record) error {
		var ended []*quota.Reservation
		for _, r := range record.Reservations {
			_, deleting := markOf(r.Purpose.Kind, markDeleting)
			if _, at, _, _, _ := location(r.Purpose.ID); !deleting || at != place {
				continue
			}
			if !r.IsExpired() {
				return ErrDeleteRunning{ID: id}
			}
			if r.Amount == 0 {
				ended = append(ended, r)
			}
		}
		giveBack(record, ended)
		lease.CreatedAt = time.Now()
		lease.ExpiresAt = lease.CreatedAt.Add(leaseTime)
		record.Reservations = append(record.Reservations, lease)
		return nil
	}
	tick := time.NewTicker(deletePoll)
	defer tick.Stop()
	for {
		err := storeError("mark delete", g.quotas.Records.UpdateRecord(ctx, platform, take))
		if err == nil {
			break
		}
		if !errors.As(err, new(ErrDeleteRunning)) {
			return nil, nil, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, err
		case <-tick.C:
		}
	}
	leased, cancel := context.WithDeadline(ctx, lease.ExpiresAt.Add(-leaseMargin))
	return leased, func() {
		cancel()
		settle, done := settleContext(ctx)
		defer done()
		err := g.change(settle, platform, func(record *quota.Record) bool {
			before := len(record.Reservations)
			record.Reservations = slices.DeleteFunc(record.Reservations, func(r *quota.Reservation) bool { return r.ID == lease.ID })
			return len(record.Reservations) != before
		})
		if err != nil {
			g.logger.Error(err, "a delete of the resource is possible again when its lease has ended", "id", id)
		}
	}, nil
}

// awaitDelete waits until the delete that holds the allocation has returned it.
func (h *Hold) awaitDelete(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, leaseTime)
	defer cancel()
	tick := time.NewTicker(deletePoll)
	defer tick.Stop()
	for {
		record, err := h.guard.quotas.Records.GetRecord(ctx, h.tenantID)
		if err != nil {
			return storeError("await delete", err)
		}
		held := allocationOf(record, h.id)
		if len(held) == 0 {
			return nil
		}
		// The other delete gave up, or its removal is under way.
		if _, deleting := markOf(held[0].Purpose.Kind, markDeleting); !deleting {
			if h.guard.resources.Exists == nil {
				return ErrDeleteRunning{ID: h.resource}
			}
			if found, err := h.guard.resources.Exists(ctx, h.resource, h.Ref()); err != nil || found {
				return errors.Join(ErrDeleteRunning{ID: h.resource}, err)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrDeleteRunning{ID: h.resource}
		case <-tick.C:
		}
	}
}

// StartMove records that the VM vmID leaves this node with its allocation. Only
// then a receiver may take the allocation over. An allocation that carries a
// mark is refused, so one attempt at a time has it. end withdraws this attempt
// when the VM stays; it changes nothing once a receiver has the allocation or
// another attempt has started.
func (h *Hold) StartMove(ctx context.Context, vmID string) (end func(), err error) {
	if h == nil {
		return func() {}, nil
	}
	// The end of an earlier transfer may still wait for the store.
	h.guard.retryPending(ctx)
	if _, waits := h.guard.moved.Load(h.Ref()); waits {
		return nil, ErrNotTransferable{Reason: "its last transfer is not in the quota store yet"}
	}
	attempt := uuid.NewString()
	withdraw := func() { h.guard.moved.Store(h.Ref(), homeward{purposeID: h.purpose.ID, attempt: attempt}) }
	err = h.mark(ctx, "mark move", func(_ *quota.Record, held []*quota.Reservation) error {
		if held = h.guard.own(held); len(held) == 0 {
			return errNoAllocation{}
		}
		for _, r := range held {
			if r.Purpose.Kind != kindOf(r.Purpose.Kind) || !r.Committed {
				return ErrNotTransferable{Reason: "it is being changed, migrated or deleted"}
			}
		}
		for _, r := range held {
			r.Purpose.Kind += markMoving + attempt + "/" + vmID
		}
		return nil
	})
	switch {
	case errors.As(err, new(errNoAllocation)):
		return nil, ErrNotTransferable{Reason: err.Error()}
	case errors.As(err, new(ErrNotTransferable)):
		return nil, err
	case err != nil:
		// The store may have written the mark and lost its answer.
		withdraw()
		return nil, err
	}
	return func() {
		withdraw()
		h.guard.retryPending(ctx)
	}, nil
}

// Receive takes what an arriving VM needs before anything is made for it: the
// allocation ref names, which the VM's own node marked as moving, which must
// cover the amounts and can be taken by one receiver only. A VM without one is
// refused. The hold ends with Adopt or Refuse.
func (g *Guard) Receive(ctx context.Context, vmID, ref string, cpus, memoryMB, diskGB int) (*Hold, error) {
	if g == nil {
		return nil, nil
	}
	if ref == "" {
		return nil, ErrNotTransferable{Reason: "the VM brings none"}
	}
	hold, err := g.HoldOf(KindVM, vmID, ref)
	if err != nil {
		return nil, ErrNotTransferable{Reason: err.Error()}
	}
	if !g.mayReceive(ctx, hold.tenantID) {
		return nil, ErrNotTransferable{Reason: "it belongs to another tenant"}
	}
	token := uuid.NewString()
	err = hold.mark(ctx, "receive allocation", func(_ *quota.Record, held []*quota.Reservation) error {
		amounts := map[quota.ResourceType]int64{}
		attempt := ""
		for _, r := range held {
			mark, ok := markOf(r.Purpose.Kind, markMoving)
			var moving string
			if attempt, moving, _ = strings.Cut(mark, "/"); !ok || moving != vmID || kindOf(r.Purpose.Kind) != KindVM || !r.Committed {
				return ErrNotTransferable{Reason: "its node is not migrating this VM"}
			}
			amounts[r.Resource] += r.Amount
		}
		if amounts[quota.ResourceVMs] < 1 || amounts[quota.ResourceVCPUs] < int64(cpus) ||
			amounts[quota.ResourceMemory] < int64(memoryMB) || amounts[quota.ResourceDisk] < int64(diskGB) {
			return ErrNotTransferable{Reason: "it is smaller than the VM"}
		}
		hold.claim = token + "/" + attempt
		for _, r := range held {
			_, hold.source, _, _, _ = location(r.Purpose.ID)
			r.Purpose.Kind = KindVM + markReceiving + hold.claim
		}
		return nil
	})
	if errors.As(err, new(errNoAllocation)) {
		return nil, ErrNotTransferable{Reason: err.Error()}
	}
	if err != nil {
		return nil, err
	}
	return hold, nil
}

// mayReceive reports whether the caller may bring the tenant's VM here: it is
// authenticated for that tenant or the platform's, or is the local operator.
func (g *Guard) mayReceive(ctx context.Context, tenantID string) bool {
	who, _ := ctx.Value(callerKey{}).(caller)
	if who.tenantID == "" && !who.operator {
		return false
	}
	if who.operator || who.tenantID == tenantID {
		return true
	}
	platform, err := g.tenantOf(WithOperator(ctx))
	return err == nil && who.tenantID == platform
}

// Adopt makes the received allocation the one of the resource id in this
// guard's scope. The VM's own node may only drop its copy after Adopt has
// succeeded: from then on the lookup here answers for the allocation. The hold
// ends with Kept, or with Refuse. Until then the store has the way back, so an
// allocation whose VM is not here returns to that node after a restart too.
func (h *Hold) Adopt(ctx context.Context, id string) error {
	if h == nil {
		return nil
	}
	scope, err := h.guard.place(ctx)
	if err != nil {
		return err
	}
	place := scope + "/" + id
	h.adopted = place
	err = h.mark(ctx, "adopt allocation", func(_ *quota.Record, held []*quota.Reservation) error {
		for _, r := range held {
			if claim, _ := markOf(r.Purpose.Kind, markReceiving); claim != h.claim {
				return ErrNotTransferable{Reason: "another receiver has it"}
			}
		}
		for _, r := range held {
			r.Purpose = quota.Purpose{Kind: KindVM + markAdopted + h.claim + "/" + h.source, ID: h.id + "@" + place}
		}
		return nil
	})
	if err != nil {
		return err
	}
	h.resource, h.purpose = id, quota.Purpose{Kind: KindVM, ID: h.id + "@" + place}
	return h.Commit(ctx)
}

// Kept ends the transfer of a received hold whose VM stays here.
func (h *Hold) Kept(ctx context.Context) {
	if h == nil {
		return
	}
	h.guard.moved.Store(h.Ref(), arrived{claim: h.claim})
	h.guard.retryPending(ctx)
}

// arrived is a transfer that is complete: the way back is dropped.
type arrived struct{ claim string }

func (a arrived) apply(held []*quota.Reservation) {
	for _, r := range held {
		if claim, _, ok := adoptedFrom(r.Purpose.Kind); ok && claim == a.claim {
			r.Purpose.Kind = kindOf(r.Purpose.Kind)
		}
	}
}

// adoptedFrom reads markAdopted: the receiver's claim and the place the
// allocation came from.
func adoptedFrom(kind string) (claim, source string, ok bool) {
	value, _ := markOf(kind, markAdopted)
	parts := strings.SplitN(value, "/", 3)
	if len(parts) < 3 || parts[2] == "" {
		return "", "", false
	}
	return parts[0] + "/" + parts[1], parts[2], true
}

// Refuse ends a received hold whose VM was not kept here: the allocation goes
// back to the VM's own node.
func (h *Hold) Refuse(ctx context.Context) {
	if h == nil {
		return
	}
	h.guard.moved.Store(h.Ref(), homeward{purposeID: h.id + "@" + h.source, claim: h.claim, adopted: h.adopted})
	h.guard.retryPending(ctx)
}

// homeward is a transfer that did not happen: the allocation goes back to the
// purpose it had. claim is that of the receiver that refused the VM. It is
// empty when the VM's own node withdraws its migration attempt.
type homeward struct{ purposeID, attempt, claim, adopted string }

// apply writes the allocation back, unless another attempt or another receiver
// has it since.
func (w homeward) apply(held []*quota.Reservation) {
	for _, r := range held {
		claim, claimed := markOf(r.Purpose.Kind, markReceiving)
		moving, _ := markOf(r.Purpose.Kind, markMoving)
		allocation, place, _, _, _ := location(r.Purpose.ID)
		var back bool
		if w.claim != "" {
			// An Adopt whose answer was lost may have moved it here. The VM
			// may also have come since with a later receiver, which keeps it.
			back = (claimed && claim == w.claim) || (w.adopted != "" && place == w.adopted)
		} else {
			back = allocation+"@"+place == w.purposeID &&
				(strings.HasPrefix(moving, w.attempt+"/") || strings.HasSuffix(claim, "/"+w.attempt))
		}
		if back {
			r.Purpose = quota.Purpose{Kind: kindOf(r.Purpose.Kind), ID: w.purposeID}
		}
	}
}

// allocationOf are the record's reservations of the allocation.
func allocationOf(record *quota.Record, allocation string) []*quota.Reservation {
	return slices.DeleteFunc(slices.Clone(record.Reservations), func(r *quota.Reservation) bool {
		return !strings.HasPrefix(r.Purpose.ID, allocation+"@")
	})
}
