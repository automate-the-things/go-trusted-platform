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

package servicevip

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

// The delay before a failed snapshot is applied again, and before a source
// is watched again, starts at retryMin and doubles up to retryMax.
const (
	retryMin = time.Second
	retryMax = 30 * time.Second
)

// Snapshot is every service there is at one moment.
type Snapshot struct {
	// Services have no address, and get one from Addresses, unless the
	// address was decided elsewhere: that one is programmed as given.
	Services []Service
}

// Source tells which services there are.
type Source interface {
	// Watch returns a channel that carries the present snapshot and then
	// one after every change. It does not wait for the first snapshot. The
	// source closes the channel when the watch breaks, stops when ctx
	// ends, and does not change a snapshot it has sent.
	Watch(ctx context.Context) (<-chan Snapshot, error)
}

// Addresses allocates the addresses of services. Every node calls it for
// every service, so both methods can be repeated.
type Addresses interface {
	// Ensure returns the address of the service, which it allocates when
	// there is none.
	Ensure(ctx context.Context, key Key) (netip.Addr, error)

	// Release frees the address of the service. It is no error when there
	// is none.
	Release(ctx context.Context, key Key) error
}

// NameWriter writes the names of services. Every node calls it for every
// service, so both methods can be repeated.
type NameWriter interface {
	// Set makes the name of the service resolve to exactly the addresses.
	// A headless service with no ready instance has none.
	Set(ctx context.Context, key Key, addresses []netip.Addr) error

	// Delete removes the name of the service. It is no error when there
	// is none.
	Delete(ctx context.Context, key Key) error
}

// VRFs knows the VRFs of the tenants.
type VRFs interface {
	// Number returns the number of the tenant's VRF, and ErrUnknownVRF for
	// a tenant that has none.
	Number(tenant string) (uint32, error)
}

// syncer is the Programmer.
type syncer interface {
	Sync(ctx context.Context, desired []Bound) error
}

// ReconcilerDeps are what a Reconciler works with.
type ReconcilerDeps struct {
	Source     Source
	Programmer syncer
	Addresses  Addresses
	Names      NameWriter
	VRFs       VRFs

	// Logger is slog.Default() when nil.
	Logger *slog.Logger
}

// Reconciler makes the addresses, flows and names of services follow a
// Source. It is the only caller of the Programmer, Addresses and NameWriter.
type Reconciler struct {
	deps ReconcilerDeps

	// records has every service something was done for that is not undone.
	records map[Key]*record
}

// record is what the Reconciler did for one service.
type record struct {
	// vrf is the last known VRF number, when bound.
	vrf   uint32
	bound bool

	// reserved is set while Addresses may have an address for the service.
	// The address is invalid when it is not known.
	reserved bool
	address  netip.Addr

	// named is set while the name may exist. It resolves to names when
	// written is set too.
	named   bool
	written bool
	names   []netip.Addr
}

// NewReconciler returns a Reconciler. It does nothing until Run.
func NewReconciler(deps ReconcilerDeps) (*Reconciler, error) {
	switch {
	case deps.Source == nil:
		return nil, fmt.Errorf("%w: source", ErrMissingDependency)
	case deps.Programmer == nil:
		return nil, fmt.Errorf("%w: programmer", ErrMissingDependency)
	case deps.Addresses == nil:
		return nil, fmt.Errorf("%w: addresses", ErrMissingDependency)
	case deps.Names == nil:
		return nil, fmt.Errorf("%w: name writer", ErrMissingDependency)
	case deps.VRFs == nil:
		return nil, fmt.Errorf("%w: VRF numbers", ErrMissingDependency)
	}
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	return &Reconciler{deps: deps, records: make(map[Key]*record)}, nil
}

// Run follows the source until ctx ends and returns the error of ctx. Only
// one Run may be active.
//
// A snapshot that was not applied whole is applied again until it is, or
// until the next one arrives. A source that closes or cannot be watched is
// watched again; the last snapshot stays programmed meanwhile. It also stays
// programmed when Run returns, so that a restart does not cut connections.
func (r *Reconciler) Run(ctx context.Context) error {
	var (
		last      Snapshot
		updates   <-chan Snapshot // nil while there is no watch
		stopWatch context.CancelFunc
	)
	defer func() {
		if stopWatch != nil {
			stopWatch()
		}
	}()

	watch, watchDelay := time.NewTimer(0), retryMin
	defer watch.Stop()
	retry, retryDelay := time.NewTimer(retryMax), retryMin
	defer retry.Stop()
	retry.Stop() // nothing to retry yet

	apply := func() {
		retry.Stop()
		err := r.apply(ctx, last)
		if err == nil || ctx.Err() != nil {
			return
		}
		r.deps.Logger.Warn("service addresses not fully applied",
			slog.Duration("retry_in", retryDelay), slog.Any("error", err))
		retry.Reset(retryDelay)
		retryDelay = min(2*retryDelay, retryMax)
	}
	watchAgain := func(reason error) {
		r.deps.Logger.Warn("no watch on services, keeping the last snapshot",
			slog.Duration("retry_in", watchDelay), slog.Any("error", reason))
		watch.Reset(watchDelay)
		watchDelay = min(2*watchDelay, retryMax)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-watch.C:
			watchCtx, cancel := context.WithCancel(ctx)
			ch, err := r.deps.Source.Watch(watchCtx)
			if err != nil {
				cancel()
				watchAgain(err)
				continue
			}
			updates, stopWatch = ch, cancel

		case snapshot, open := <-updates:
			if !open {
				stopWatch()
				updates = nil
				watchAgain(errSourceClosed)
				continue
			}
			watchDelay, retryDelay = retryMin, retryMin
			last = snapshot
			apply()

		case <-retry.C:
			apply()
		}
	}
}

// errSourceClosed is logged when a source closes its channel.
var errSourceClosed = errors.New("servicevip: source closed")

// apply makes the addresses, flows and names those of the snapshot. An error
// with one service does not hold up the others; the errors are returned
// together, and applying the snapshot again does what is left.
//
// A name appears after the flows of its address and disappears before them.
// An address is released last, but also when Sync failed: the error may be
// about any service, one that can never be installed included, and the other
// nodes release the address without regard to this one.
func (r *Reconciler) apply(ctx context.Context, snapshot Snapshot) error {
	var errs []error
	fail := func(key Key, err error) {
		errs = append(errs, fmt.Errorf("servicevip: service %s: %w", keyName(key), err))
	}

	type naming struct {
		key       Key
		addresses []netip.Addr
	}
	var (
		desired  = make([]Bound, 0, len(snapshot.Services))
		namings  = make([]naming, 0, len(snapshot.Services))
		listed   = make(map[Key]struct{}, len(snapshot.Services))
		reserved = make(map[Key]struct{}, len(snapshot.Services)) // keep their allocation
	)
	for _, svc := range snapshot.Services {
		if _, dup := listed[svc.Key]; dup {
			fail(svc.Key, fmt.Errorf("%w: listed twice", ErrConflict))
			continue
		}
		listed[svc.Key] = struct{}{}

		switch svc.Kind {
		case KindHeadless:
			addresses, err := instanceAddresses(svc.Endpoints)
			if err != nil {
				fail(svc.Key, err)
			}
			namings = append(namings, naming{svc.Key, addresses})

		case KindCluster:
			if !svc.Address.IsValid() {
				reserved[svc.Key] = struct{}{}
			}
			bound, ok, err := r.bind(ctx, svc)
			if err != nil {
				fail(svc.Key, err)
			}
			if ok {
				desired = append(desired, bound)
				namings = append(namings, naming{svc.Key, []netip.Addr{bound.Service.Address}})
			}

		default:
			reserved[svc.Key] = struct{}{}
			fail(svc.Key, fmt.Errorf("%w: %q", ErrKind, svc.Kind))
		}
	}

	known := r.sortedKeys()
	for _, key := range known {
		if _, ok := listed[key]; ok {
			continue
		}
		if err := r.deleteName(ctx, key); err != nil {
			fail(key, err)
		}
	}
	if err := r.deps.Programmer.Sync(ctx, desired); err != nil {
		errs = append(errs, err)
	}
	for _, n := range namings {
		if err := r.setName(ctx, n.key, n.addresses); err != nil {
			fail(n.key, err)
		}
	}
	for _, key := range known {
		if _, keep := reserved[key]; keep {
			continue
		}
		if err := r.release(ctx, key); err != nil {
			fail(key, err)
		}
	}
	for key, rec := range r.records {
		if _, ok := listed[key]; !ok && !rec.named && !rec.reserved {
			delete(r.records, key)
		}
	}
	return errors.Join(errs...)
}

// bind returns a cluster service with its address and VRF number, and
// whether it has both. It can have both and an error: when the VRF number
// cannot be read, the last one is used, so that the service stays on the
// bridge. A tenant that no longer has a VRF loses its flows, because the
// number may become another tenant's.
func (r *Reconciler) bind(ctx context.Context, svc Service) (Bound, bool, error) {
	rec := r.record(svc.Key)
	vrf, vrfErr := r.deps.VRFs.Number(svc.Key.Tenant)
	switch {
	case vrfErr == nil:
		rec.vrf, rec.bound = vrf, true
	case errors.Is(vrfErr, ErrUnknownVRF):
		rec.bound = false
	}
	if vrfErr != nil {
		vrfErr = fmt.Errorf("VRF of tenant %q: %w", svc.Key.Tenant, vrfErr)
	}
	if !rec.bound {
		return Bound{}, false, vrfErr
	}

	if !svc.Address.IsValid() {
		if !rec.address.IsValid() {
			// Reserved first: a call that fails may have allocated.
			rec.reserved = true
			address, err := r.deps.Addresses.Ensure(ctx, svc.Key)
			if err == nil && !address.IsValid() {
				err = ErrNoAddress
			}
			if err != nil {
				return Bound{}, false, errors.Join(vrfErr, fmt.Errorf("ensure address: %w", err))
			}
			rec.address = address
		}
		svc.Address = rec.address
	}
	return Bound{VRF: rec.vrf, Service: svc}, true, vrfErr
}

// setName writes the name of a service unless it is known to be right.
func (r *Reconciler) setName(ctx context.Context, key Key, addresses []netip.Addr) error {
	rec := r.record(key)
	if rec.written && slices.Equal(rec.names, addresses) {
		return nil
	}
	rec.named, rec.written = true, false
	if err := r.deps.Names.Set(ctx, key, addresses); err != nil {
		return fmt.Errorf("set name: %w", err)
	}
	rec.written, rec.names = true, addresses
	return nil
}

// deleteName removes the name of a service if there may be one.
func (r *Reconciler) deleteName(ctx context.Context, key Key) error {
	rec := r.record(key)
	if !rec.named {
		return nil
	}
	rec.written = false
	if err := r.deps.Names.Delete(ctx, key); err != nil {
		return fmt.Errorf("delete name: %w", err)
	}
	rec.named = false
	return nil
}

// release frees the allocated address of a service if there may be one.
func (r *Reconciler) release(ctx context.Context, key Key) error {
	rec := r.record(key)
	if !rec.reserved {
		return nil
	}
	rec.address = netip.Addr{}
	if err := r.deps.Addresses.Release(ctx, key); err != nil {
		return fmt.Errorf("release address: %w", err)
	}
	rec.reserved = false
	return nil
}

// record returns the record of a service, a new one if there is none.
func (r *Reconciler) record(key Key) *record {
	rec, ok := r.records[key]
	if !ok {
		rec = &record{}
		r.records[key] = rec
	}
	return rec
}

// sortedKeys returns the keys of the records in order.
func (r *Reconciler) sortedKeys() []Key {
	keys := make([]Key, 0, len(r.records))
	for key := range r.records {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b Key) int {
		return cmp.Or(cmp.Compare(a.Tenant, b.Tenant), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	return keys
}

// instanceAddresses returns the addresses of the endpoints in order, each
// once. An endpoint without an address is left out and reported.
func instanceAddresses(endpoints []Endpoint) ([]netip.Addr, error) {
	var errs []error
	addresses := make([]netip.Addr, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if !endpoint.Address.IsValid() {
			errs = append(errs, fmt.Errorf("%w: instance %q", ErrNoAddress, endpoint.Instance))
			continue
		}
		addresses = append(addresses, endpoint.Address.Unmap())
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses), errors.Join(errs...)
}
