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

package pxe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// pxeSystemTenant is the tenant a PXE device carries until enrolment. The
// owner/TA answer on system-tenant families (row #2424) may replace it with a
// tenant carried from discovery; until then every device is system-tenant.
const pxeSystemTenant = "system"

// NewKVStateManager returns a StateManager whose devices live on a
// durable qrdb KV store. Every device on the store is loaded at construction,
// so a manager rebuilt on the same store (a restart, or another cluster
// member) sees each device with its state and version. Register, Transition,
// UpdateDevice and Unregister write through the store, and a state change is
// a store CompareAndSwap on the device version: on a conflict the manager
// re-reads the stored record and re-validates the transition.
//
// NewStateManager keeps the in-memory map only; NewStateManagerWithStore
// writes through a DeviceStore instead (#2028).
func NewKVStateManager(ctx context.Context, kv DeviceKV) (*StateManager, error) {
	store, err := newDeviceStore(kv)
	if err != nil {
		return nil, err
	}
	sm := newStateManager(time.Now)
	sm.kv = store
	recs, err := store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("pxe: load devices: %w", err)
	}
	for _, rec := range recs {
		entry, err := entryFromRecord(rec)
		if err != nil {
			return nil, err
		}
		sm.devices.Store(rec.ID, entry)
		sm.byMAC.Store(entry.device.MACAddress.String(), rec.ID)
		if entry.device.PortID != "" {
			sm.byPort.Store(entry.device.PortID, rec.ID)
		}
	}
	return sm, nil
}

// entryFromRecord turns a stored record into a cache entry.
func entryFromRecord(rec *PXEDevice) (*deviceEntry, error) {
	dev := rec.Device
	if dev == nil {
		dev = &DeviceInfo{ID: rec.ID}
	}
	dev.ID = rec.ID
	dev.State = rec.State
	if len(dev.MACAddress) == 0 {
		hw, err := net.ParseMAC(rec.MAC)
		if err != nil {
			return nil, ErrInvalidMACAddress{MACAddress: rec.MAC, Reason: err.Error()}
		}
		dev.MACAddress = hw
	}
	return &deviceEntry{device: dev, version: uint64(rec.Version), tenantID: rec.TenantID}, nil
}

// recordFromEntry turns a cache entry into the record the store keeps.
func recordFromEntry(e *deviceEntry) *PXEDevice {
	tenant := e.tenantID
	if tenant == "" {
		tenant = pxeSystemTenant
	}
	return &PXEDevice{
		ID:       e.device.ID,
		MAC:      e.device.MACAddress.String(),
		State:    e.device.State,
		TenantID: tenant,
		Version:  int64(e.version),
		Device:   e.device,
	}
}

// tenant returns the entry's owning tenant, the system tenant when unset.
func (e *deviceEntry) tenant() string {
	if e.tenantID == "" {
		return pxeSystemTenant
	}
	return e.tenantID
}

// SetTenant assigns deviceID to tenantID (enrolment moves a device off the
// system tenant). The change is a versioned compare-and-swap like any other
// device write, so it is durable on a store-backed manager.
func (sm *StateManager) SetTenant(deviceID, tenantID string) error {
	if tenantID == "" {
		return ErrInvalidConfiguration{Field: "tenant", Reason: "tenant ID is empty"}
	}
	if deviceID == "" {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}
	const maxRetries = 10
	for attempt := 0; attempt < maxRetries; attempt++ {
		entry, err := sm.loadEntry(deviceID)
		if err != nil {
			return err
		}
		if entry.tenant() == tenantID {
			return nil
		}
		updated := copyDeviceInfo(entry.device)
		updated.UpdatedAt = sm.now()
		next := &deviceEntry{device: updated, version: entry.version + 1, tenantID: tenantID}
		swapped, err := sm.swapEntry(deviceID, entry, next)
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
	}
	return ErrMaxRetriesExceeded{
		Operation:  "SetTenant",
		MaxRetries: maxRetries,
		Reason:     "concurrent modification prevented update",
	}
}

// storedAnyway turns the error of a write whose record is stored into
// success, so the change is not reported failed and repeated, and logs the
// step that failed: an index entry left behind is dropped by Query, and the
// device's next write puts its entries in again. A create that cannot vouch
// for its MAC keeps its error.
func storedAnyway(err error) error {
	var stored errDeviceStored
	if !errors.As(err, &stored) || stored.MACUnverified {
		return err
	}
	logging.DefaultLogger().Warn("PXE device record stored, but a later step failed",
		"device_id", stored.DeviceID, "version", stored.Version, "error", stored.Cause)
	return nil
}

// swapEntry replaces cur with next for deviceID. Without a KV store it is
// commit: the DeviceStore write, if any, then the in-memory CompareAndSwap. With a store the store's version CAS decides:
// on a version conflict the cache is refreshed from the store and swapEntry
// reports false so the caller re-reads and retries.
func (sm *StateManager) swapEntry(deviceID string, cur, next *deviceEntry) (bool, error) {
	if next.tenantID == "" {
		next.tenantID = cur.tenantID
	}
	if sm.kv == nil {
		// No KV store: main's write-through commit (#2028), which is the
		// plain in-memory CompareAndSwap when no DeviceStore is set either.
		return sm.commit(deviceID, cur, next)
	}
	ctx := context.Background()
	rec := recordFromEntry(next)
	err := storedAnyway(sm.kv.CompareAndSwap(ctx, rec, int64(cur.version)))
	var conflict ErrVersionConflict
	switch {
	case err == nil:
		next.version = uint64(rec.Version)
		sm.cacheNewer(deviceID, next)
		return true, nil
	case errors.As(err, &conflict):
		return false, sm.refresh(ctx, deviceID)
	default:
		var nf ErrDeviceNotFound
		if errors.As(err, &nf) {
			sm.dropCached(deviceID)
		}
		return false, err
	}
}

// refresh re-reads deviceID from the store into the cache. A device gone from
// the store is dropped from the cache.
func (sm *StateManager) refresh(ctx context.Context, deviceID string) error {
	rec, err := sm.kv.Get(ctx, deviceID)
	if err != nil {
		var nf ErrDeviceNotFound
		if errors.As(err, &nf) {
			sm.dropCached(deviceID)
			return nil
		}
		return err
	}
	entry, err := entryFromRecord(rec)
	if err != nil {
		return err
	}
	sm.cacheNewer(deviceID, entry)
	return nil
}

// loadEntry returns the device's current entry for a write. A store-backed
// manager reads it from the shared store, so a peer manager that never cached
// the device still finds it (and a device deleted by a peer is not found); the
// in-memory manager reads its map.
func (sm *StateManager) loadEntry(deviceID string) (*deviceEntry, error) {
	if sm.kv == nil {
		val, ok := sm.devices.Load(deviceID)
		if !ok {
			return nil, ErrDeviceNotFound{DeviceID: deviceID}
		}
		return val.(*deviceEntry), nil
	}
	rec, err := sm.kv.Get(context.Background(), deviceID)
	if err != nil {
		var nf ErrDeviceNotFound
		if errors.As(err, &nf) {
			sm.dropCached(deviceID)
			return nil, ErrDeviceNotFound{DeviceID: deviceID}
		}
		return nil, err
	}
	entry, err := entryFromRecord(rec)
	if err != nil {
		return nil, err
	}
	sm.cacheNewer(deviceID, entry)
	return entry, nil
}

// listStored answers List from the store's state and tenant indexes, so a
// manager lists every device on the shared store, not only those it has
// cached. Newer records refresh the cache. stored is false only without a
// store; a failed query is returned as err, and the caller must not answer
// from the cache then.
func (sm *StateManager) listStored(filter *DeviceFilter) (matched []*DeviceInfo, stored bool, err error) {
	if sm.kv == nil {
		return nil, false, nil
	}
	var state ProvisioningState
	var tenant string
	if filter != nil {
		state, tenant = filter.State, filter.TenantID
	}
	recs, err := sm.kv.Query(context.Background(), state, tenant)
	if err != nil {
		return nil, true, err
	}
	matched = make([]*DeviceInfo, 0, len(recs))
	for _, rec := range recs {
		entry, err := entryFromRecord(rec)
		if err != nil {
			return nil, true, err
		}
		sm.cacheNewer(rec.ID, entry)
		if filter != nil && !filter.Matches(entry.device) {
			continue
		}
		matched = append(matched, entry.device)
	}
	return matched, true, nil
}

// portStored resolves a switch port to a device ID from the shared store, so
// a peer manager or a restarted process sees ports registered elsewhere and
// drops ports of devices unregistered elsewhere. stored is false only for
// an in-memory manager, whose caller reads its port index; a store that
// cannot be read is returned as err, never answered from that index.
func (sm *StateManager) portStored(portID string) (id string, ok, stored bool, err error) {
	if sm.kv == nil {
		return "", false, false, nil
	}
	recs, err := sm.kv.List(context.Background())
	if err != nil {
		return "", false, true, err
	}
	for _, rec := range recs {
		if rec.Device == nil || rec.Device.PortID != portID {
			continue
		}
		if entry, err := entryFromRecord(rec); err == nil {
			sm.cacheNewer(rec.ID, entry)
		}
		return rec.ID, true, true, nil
	}
	return "", false, true, nil
}

// getStored reads one device from the durable store, so a peer manager or one
// rebuilt after a restart sees devices another manager registered or changed.
// stored is false only when the manager has no store, and the caller reads
// its cache; a failed read is returned as err, never answered from the
// cache; a device the store does not hold is dropped
// from the cache and reported not found.
func (sm *StateManager) getStored(read func(ctx context.Context) (*PXEDevice, error), deviceID string) (dev *DeviceInfo, stored bool, err error) {
	if sm.kv == nil {
		return nil, false, nil
	}
	rec, err := read(context.Background())
	if err != nil {
		var nf ErrDeviceNotFound
		if errors.As(err, &nf) {
			if deviceID != "" {
				sm.dropCached(deviceID)
			}
			return nil, true, nf
		}
		return nil, true, err
	}
	entry, err := entryFromRecord(rec)
	if err != nil {
		return nil, true, err
	}
	sm.cacheNewer(rec.ID, entry)
	return copyDeviceInfo(entry.device), true, nil
}

// cacheNewer stores e for id unless the cache already holds that version or a
// newer one. It never re-adds a device the cache no longer has.
func (sm *StateManager) cacheNewer(id string, e *deviceEntry) {
	for {
		cur, ok := sm.devices.Load(id)
		if !ok || cur.(*deviceEntry).version >= e.version {
			return
		}
		if sm.devices.CompareAndSwap(id, cur, e) {
			return
		}
	}
}

// dropCached removes id and its indexes from the cache.
func (sm *StateManager) dropCached(id string) {
	val, ok := sm.devices.LoadAndDelete(id)
	if !ok {
		return
	}
	dev := val.(*deviceEntry).device
	sm.byMAC.CompareAndDelete(dev.MACAddress.String(), id)
	if dev.PortID != "" {
		sm.byPort.CompareAndDelete(dev.PortID, id)
	}
}
