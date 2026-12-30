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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// diskMark separates the resource's ID in a purpose from the disk that grows.
const diskMark = "|disk|"

// Outcome is what is known of a disk that was to grow.
type Outcome int

const (
	// Unknown: the request may have been carried out, or still be.
	Unknown Outcome = iota
	// Grown: the disk has its new size.
	Grown
	// NotGrown: the disk has its old size and will keep it.
	NotGrown
)

// ErrGrowthOpen refuses a further change of a disk whose last one may still
// take place.
type ErrGrowthOpen struct{ Path string }

func (e ErrGrowthOpen) Error() string {
	return "it is not known yet whether the last resize of " + strconv.Quote(e.Path) + " took place"
}

// GRPCStatus gives the refusal its class on every transport.
func (e ErrGrowthOpen) GRPCStatus() *status.Status {
	return status.New(codes.Unavailable, e.Error())
}

// Growth is the reservation for a disk that grows. A nil growth takes nothing.
type Growth struct {
	hold          *Hold
	reservationID string
	path          string
	sizeGB        int
}

// Grow reserves diskGB more for the image at path, which is to have sizeGB,
// from the quota of the tenant that owns the resource. The disk and its size
// stand in the reservation, so it can be settled from what the disk shows. The
// caller ends it with Settle.
func (h *Hold) Grow(ctx context.Context, path string, sizeGB, diskGB int) (*Growth, error) {
	if h == nil || diskGB <= 0 {
		return nil, nil
	}
	enforcer := h.guard.quotas.Enforcer
	purpose := quota.Purpose{Kind: h.purpose.Kind, ID: h.purpose.ID + diskMark + strconv.Itoa(sizeGB) + "|" + path}
	reservation, err := enforcer.ReserveFor(ctx, h.tenantID, quota.ResourceDisk, int64(diskGB), purpose)
	if errors.As(err, new(quota.ErrQuotaExceeded)) && h.guard.reconcile(ctx, h.tenantID) {
		reservation, err = enforcer.ReserveFor(ctx, h.tenantID, quota.ResourceDisk, int64(diskGB), purpose)
	}
	if err != nil {
		return nil, err
	}
	h.guard.live.Store(reservation.ID, struct{}{})
	return &Growth{hold: h, reservationID: reservation.ID, path: path, sizeGB: sizeGB}, nil
}

// Settle makes the growth use or returns it. For an unknown outcome it looks at
// the disk: one that has the new size has grown, and one that has not may still
// grow until the reservation expires. It returns what is known then; an
// Unknown growth stays taken, and Settle is called again for it.
func (w *Growth) Settle(ctx context.Context, outcome Outcome) (Outcome, error) {
	if w == nil {
		return outcome, nil
	}
	ctx, cancel := settleContext(ctx)
	defer cancel()
	g := w.hold.guard
	// The caller is done with the disk: from here on reconcile may settle the
	// reservation as well, by what the disk shows.
	defer g.live.Delete(w.reservationID)

	record, err := g.quotas.Records.GetRecord(ctx, w.hold.tenantID)
	if err != nil {
		return outcome, storeError("settle growth", err)
	}
	at := slices.IndexFunc(record.Reservations, func(r *quota.Reservation) bool { return r.ID == w.reservationID })
	switch {
	case at < 0:
		return NotGrown, nil // returned by reconcile
	case record.Reservations[at].Committed:
		return Grown, nil
	}
	if outcome == Unknown {
		size, err := g.diskGB(ctx, w.path)
		switch {
		case err != nil:
			return Unknown, err
		case size >= w.sizeGB:
			outcome = Grown
		case record.Reservations[at].IsExpired():
			outcome = NotGrown
		default:
			return Unknown, nil
		}
	}
	return outcome, storeError("settle growth", g.change(ctx, w.hold.tenantID, func(record *quota.Record) bool {
		held := slices.DeleteFunc(slices.Clone(record.Reservations), func(r *quota.Reservation) bool { return r.ID != w.reservationID })
		if outcome == Grown {
			commit(record, held)
		} else {
			giveBack(record, held)
		}
		return len(held) > 0
	}))
}

// errNoDiskSize is returned by a guard that cannot look at a disk.
type errNoDiskSize struct{}

func (errNoDiskSize) Error() string { return "the size of a disk cannot be looked up" }

func (g *Guard) diskGB(ctx context.Context, path string) (int, error) {
	if g.resources.DiskGB == nil {
		return 0, errNoDiskSize{}
	}
	return g.resources.DiskGB(ctx, path)
}

// location splits a purpose's ID into the allocation, the scope and ID of the
// resource, and for a growth the disk and the size it is to have.
func location(purposeID string) (allocation, place, path string, sizeGB int, ok bool) {
	allocation, place, ok = strings.Cut(purposeID, "@")
	place, disk, grows := strings.Cut(place, diskMark)
	if !ok || !grows {
		return allocation, place, "", 0, ok
	}
	size, path, _ := strings.Cut(disk, "|")
	sizeGB, err := strconv.Atoi(size)
	return allocation, place, path, sizeGB, err == nil && path != ""
}
