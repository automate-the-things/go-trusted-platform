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
	// markMoving is followed by the ID of the VM its node is migrating.
	markMoving = "/moving/"
	// markReceiving is followed by the token of the one receiver that may take
	// the allocation over.
	markReceiving = "/receiving/"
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

// storeError classes an error of the record store, so that a store that does
// not answer refuses the operation as unavailable. Refusals stay as they are.
func storeError(operation string, err error) error {
	if err == nil || errors.As(err, new(errNoAllocation)) || errors.As(err, new(ErrDeleteRunning)) ||
		errors.As(err, new(ErrNotTransferable)) || errors.As(err, new(quota.ErrStoreFailed)) ||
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

// lease makes this the one delete that may remove the hold's resource. end
// gives the lease up, for a resource that is not gone. The returned context
// ends while the lease still stands.
func (h *Hold) lease(ctx context.Context) (leased context.Context, end func(), err error) {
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
// anything of it is removed. From then on another node can return the amounts
// when this one does not come back. A store that does not answer refuses the
// delete. keep takes the record back when the resource was not removed.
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

// Delete runs remove for the resource and then returns what it takes. stored
// reads the reference kept with the resource. remove reports whether the
// resource is known to be gone: a removal that is only under way keeps the
// amounts until a lookup finds it gone. notFound tells the error of a resource
// that does not exist.
//
// Providers remove by a name that another create can use again once it is free.
// So one delete at a time holds the allocation, reads the reference again and
// only then removes; a concurrent delete waits for it and removes nothing.
func (g *Guard) Delete(ctx context.Context, kind, id string, stored func() (string, error), notFound func(error) bool, remove func(ctx context.Context) (gone bool, err error)) error {
	if g == nil {
		_, err := remove(ctx)
		return err
	}
	ref, err := stored()
	if err != nil {
		return err // also when it does not exist: a later create may use the name
	}
	if _, err := g.place(ctx); err != nil && ref != "" {
		return err
	}
	hold, refErr := g.HoldOf(kind, id, ref)
	if refErr != nil {
		g.logger.Error(refErr, "quota amount not given back", "id", id)
	}
	if hold == nil {
		_, err := remove(ctx)
		return err
	}

	leased, end, err := hold.lease(ctx)
	if errors.As(err, new(ErrDeleteRunning)) {
		return hold.awaitDelete(ctx)
	}
	unaccounted := errors.As(err, new(errNoAllocation))
	switch {
	case unaccounted:
		leased, end = ctx, func() {}
	case err != nil:
		return err
	}

	now, err := stored()
	switch {
	case err != nil && !notFound(err):
		end()
		return err
	case err != nil || now != ref:
		// The resource this delete is for is gone; the name may be another's.
		hold.GiveBack(ctx)
		return nil
	}
	gone, err := remove(leased)
	if err != nil && !notFound(err) {
		end()
		return err
	}
	if gone = gone || err != nil; !gone {
		end()
	}
	hold.End(ctx, gone)
	return nil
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
// then a receiver may take the allocation over. end withdraws it when the VM
// stays; it changes nothing once a receiver has the allocation.
func (h *Hold) StartMove(ctx context.Context, vmID string) (end func(), err error) {
	if h == nil {
		return func() {}, nil
	}
	err = h.mark(ctx, "mark move", func(_ *quota.Record, held []*quota.Reservation) error {
		if held = h.guard.own(held); len(held) == 0 {
			return errNoAllocation{}
		}
		for _, r := range held {
			if _, deleting := markOf(r.Purpose.Kind, markDeleting); deleting || !r.Committed {
				return ErrNotTransferable{Reason: "it is being changed or deleted"}
			}
		}
		for _, r := range held {
			r.Purpose.Kind = kindOf(r.Purpose.Kind) + markMoving + vmID
		}
		return nil
	})
	if errors.As(err, new(errNoAllocation)) {
		return nil, ErrNotTransferable{Reason: err.Error()}
	}
	if err != nil {
		return nil, err
	}
	return func() {
		h.guard.moved.Store(h.Ref(), homeward{purposeID: h.purpose.ID})
		h.guard.retryPending(ctx)
	}, nil
}

// Receive takes what an arriving VM needs before anything is made for it. With
// a reference it takes over the allocation the VM's own node marked as moving,
// which must cover the amounts and can be taken by one receiver only. Without
// one it reserves from the caller's tenant. The hold ends with Adopt or Refuse.
func (g *Guard) Receive(ctx context.Context, vmID, ref string, cpus, memoryMB, diskGB int) (*Hold, error) {
	if g == nil {
		return nil, nil
	}
	if ref == "" {
		return g.Reserve(ctx, KindVM, "incoming-"+uuid.NewString(), cpus, memoryMB, diskGB)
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
		for _, r := range held {
			if moving, ok := markOf(r.Purpose.Kind, markMoving); !ok || moving != vmID || kindOf(r.Purpose.Kind) != KindVM || !r.Committed {
				return ErrNotTransferable{Reason: "its node is not migrating this VM"}
			}
			amounts[r.Resource] += r.Amount
		}
		if amounts[quota.ResourceVMs] < 1 || amounts[quota.ResourceVCPUs] < int64(cpus) ||
			amounts[quota.ResourceMemory] < int64(memoryMB) || amounts[quota.ResourceDisk] < int64(diskGB) {
			return ErrNotTransferable{Reason: "it is smaller than the VM"}
		}
		for _, r := range held {
			_, hold.source, _, _, _ = location(r.Purpose.ID)
			r.Purpose.Kind = KindVM + markReceiving + token
		}
		return nil
	})
	if errors.As(err, new(errNoAllocation)) {
		return nil, ErrNotTransferable{Reason: err.Error()}
	}
	if err != nil {
		return nil, err
	}
	hold.claim = token
	return hold, nil
}

// mayReceive reports whether the caller may bring the tenant's VM here: it is
// not authenticated for another tenant than that one or the platform's.
func (g *Guard) mayReceive(ctx context.Context, tenantID string) bool {
	who, _ := ctx.Value(callerKey{}).(caller)
	if who.operator || who.tenantID == "" || who.tenantID == tenantID {
		return true
	}
	platform, err := g.tenantOf(WithOperator(ctx))
	return err == nil && who.tenantID == platform
}

// Adopt makes the received allocation the one of the resource id in this
// guard's scope. The VM's own node may only drop its copy after Adopt has
// succeeded: from then on the lookup here answers for the allocation.
func (h *Hold) Adopt(ctx context.Context, id string) error {
	if h == nil {
		return nil
	}
	scope, err := h.guard.place(ctx)
	if err != nil {
		return err
	}
	place := scope + "/" + id
	err = h.mark(ctx, "adopt allocation", func(_ *quota.Record, held []*quota.Reservation) error {
		for _, r := range held {
			if token, _ := markOf(r.Purpose.Kind, markReceiving); token != h.claim {
				return ErrNotTransferable{Reason: "another receiver has it"}
			}
		}
		for _, r := range held {
			r.Purpose = quota.Purpose{Kind: KindVM, ID: h.id + "@" + place}
		}
		return nil
	})
	if err != nil {
		return err
	}
	h.resource, h.purpose = id, quota.Purpose{Kind: KindVM, ID: h.id + "@" + place}
	return h.Commit(ctx)
}

// Refuse ends a received hold whose VM was not kept here: an allocation that
// was taken over goes back to the VM's own node, a reserved one is returned.
func (h *Hold) Refuse(ctx context.Context) {
	if h == nil {
		return
	}
	if h.claim == "" {
		h.GiveBack(ctx)
		return
	}
	h.guard.moved.Store(h.Ref(), homeward{purposeID: h.id + "@" + h.source, claim: h.claim})
	h.guard.retryPending(ctx)
}

// homeward is a transfer that did not happen: the allocation goes back to the
// purpose it had. claim is the token of the receiver that refused the VM, and
// empty when the VM's own node withdraws the transfer.
type homeward struct{ purposeID, claim string }

// apply writes the allocation back, unless another receiver has it since.
func (w homeward) apply(scope string, held []*quota.Reservation) {
	for _, r := range held {
		token, claimed := markOf(r.Purpose.Kind, markReceiving)
		_, moving := markOf(r.Purpose.Kind, markMoving)
		allocation, place, _, _, _ := location(r.Purpose.ID)
		back := allocation+"@"+place == w.purposeID && (moving || claimed)
		if w.claim != "" {
			// An Adopt whose answer was lost may have moved it here.
			back = (claimed && token == w.claim) || strings.HasPrefix(place, scope+"/")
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
