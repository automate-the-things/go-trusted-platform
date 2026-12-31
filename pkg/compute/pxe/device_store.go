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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PXEDevice is the durable record of one PXE device (#2424): it lets a
// device's state survive a restart and be shared by every service on the same
// store. It replaces the in-memory deviceEntry of StateManager once the state
// manager is wired to a store.
//
// The index tags name the qrdb indexes a DAO-backed store registers. The
// pinned go-quicbaas SDK re-exports neither qrdb's VersionedEntity nor its
// AtomicKVStore, and qrdb's DAO SaveWithCondition is a read-then-write, not a
// compare-and-swap. So deviceStore keeps the record and the unique MAC index
// itself on the KV store's atomic primitives, and Version mirrors qrdb's
// VersionedEntity field until the SDK bump lets the record embed it.
type PXEDevice struct {
	// ID is the device ID (DeviceInfo.ID).
	ID string `json:"id"`

	// MAC is the canonical (net.HardwareAddr.String) MAC address.
	MAC string `json:"mac" index:"unique"`

	// State is the provisioning state.
	State ProvisioningState `json:"state" index:"true"`

	// TenantID is the owning tenant: the system tenant until enrolment, or
	// the tenant carried from discovery.
	TenantID string `json:"tenant_id" index:"true"`

	// Version increases by one on every successful write; 1 after Create.
	Version int64 `json:"version"`

	// Device is the full device record.
	Device *DeviceInfo `json:"device,omitempty"`
}

// DeviceKV is the part of a qrdb KV store the durable device store needs.
// A qrdb AtomicKVStore (memory, Pebble or Raft backed) satisfies it as is;
// a store without the atomic writes cannot, so the store fails closed rather
// than falling back to a racy read-then-write.
type DeviceKV interface {
	// Get returns the value at key. A missing key returns (nil, nil), not
	// an error.
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
}

// ErrVersionConflict reports a write whose expected version is no longer
// the stored one: another writer got there first.
type ErrVersionConflict struct {
	DeviceID string
	Expected int64
	Actual   int64
}

func (e ErrVersionConflict) Error() string {
	return fmt.Sprintf("device %s: version conflict: expected %d, stored %d", e.DeviceID, e.Expected, e.Actual)
}

// errDeviceStored reports a write whose record is stored although a step
// after the write failed. The record holds Version; repeating the write
// would only meet it again.
type errDeviceStored struct {
	DeviceID string
	Version  int64
	// MACUnverified is set when the writer outlived the lease of its MAC
	// claim and could not read the claim back, so another device may hold
	// the MAC.
	MACUnverified bool
	Cause         error
}

func (e errDeviceStored) Error() string {
	return fmt.Sprintf("device %s: stored at version %d, but a later step failed: %v", e.DeviceID, e.Version, e.Cause)
}

func (e errDeviceStored) Unwrap() error { return e.Cause }

const (
	pxeDeviceKeyPrefix = "pxe/devices/"
	pxeMACKeyPrefix    = "pxe/devices_by_mac/"
	pxeStateKeyPrefix  = "pxe/devices_by_state/"
	pxeTenantKeyPrefix = "pxe/devices_by_tenant/"
)

// stateIndexKey and tenantIndexKey are the secondary index entries of the
// State and TenantID fields: <prefix><value>/<device ID>, valued with the ID.
func stateIndexKey(state ProvisioningState, id string) string {
	return pxeStateKeyPrefix + string(state) + "/" + id
}

func tenantIndexKey(tenant, id string) string {
	return pxeTenantKeyPrefix + recordTenant(tenant) + "/" + id
}

// recordTenant is the tenant a record is indexed under: the system tenant
// when it carries none.
func recordTenant(tenant string) string {
	if tenant == "" {
		return pxeSystemTenant
	}
	return tenant
}

// indexKeys returns the state and tenant index keys of rec.
func indexKeys(rec *PXEDevice) []string {
	return []string{stateIndexKey(rec.State, rec.ID), tenantIndexKey(rec.TenantID, rec.ID)}
}

// deviceStore keeps PXE devices durably on a qrdb KV store.
type deviceStore struct {
	kv DeviceKV
	// now stamps MAC claims; tests inject a clock.
	now func() time.Time
	// macClaimLease is how long a MAC claim with no device record counts
	// as in flight. Only an older claim is reclaimed.
	macClaimLease time.Duration
}

// defaultMACClaimLease is the lease of a MAC claim whose device record is
// not written yet: a writer that has not written its record within it is
// taken for crashed, and its claim may be reclaimed.
const defaultMACClaimLease = 30 * time.Second

// claimValue is the value of a MAC claim: the owning device ID and the
// claim's creation time, "<id>@<unix nanoseconds>".
func claimValue(id string, at time.Time) []byte {
	return []byte(id + "@" + strconv.FormatInt(at.UnixNano(), 10))
}

// parseClaim splits a MAC claim value on its last '@'. A value that does
// not parse (a claim written before claims carried a lease) gives ok=false.
func parseClaim(v []byte) (id string, at time.Time, ok bool) {
	s := string(v)
	i := strings.LastIndexByte(s, '@')
	if i <= 0 {
		return "", time.Time{}, false
	}
	ns, err := strconv.ParseInt(s[i+1:], 10, 64)
	if err != nil {
		return "", time.Time{}, false
	}
	return s[:i], time.Unix(0, ns), true
}

// newDeviceStore returns a device store on kv. Two stores on the same kv see
// the same devices, which is what makes the state survive a restart.
func newDeviceStore(kv DeviceKV) (*deviceStore, error) {
	if kv == nil {
		return nil, ErrInvalidConfiguration{Field: "device store", Reason: "KV store is nil"}
	}
	return &deviceStore{kv: kv, now: time.Now, macClaimLease: defaultMACClaimLease}, nil
}

func deviceKey(id string) string { return pxeDeviceKeyPrefix + id }
func macKey(mac string) string   { return pxeMACKeyPrefix + mac }

// canonicalMAC parses mac and returns its net.HardwareAddr form, so every
// spelling of one address claims the same index key.
func canonicalMAC(mac string) (string, error) {
	if mac == "" {
		return "", ErrInvalidMACAddress{Reason: "MAC address is empty"}
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return "", ErrInvalidMACAddress{MACAddress: mac, Reason: err.Error()}
	}
	return hw.String(), nil
}

// Create stores dev at version 1. A device whose ID or MAC is already stored
// is refused with ErrDeviceAlreadyExists, and a refused create leaves no MAC
// claim behind. On success dev.MAC is canonical and dev.Version is 1. When
// the record is stored but the MAC claim cannot be read back, they are set
// too and the error is errDeviceStored.
func (s *deviceStore) Create(ctx context.Context, dev *PXEDevice) error {
	if dev == nil {
		return ErrInvalidMACAddress{Reason: "device is nil"}
	}
	if dev.ID == "" {
		return ErrInvalidMACAddress{Reason: "device ID is empty"}
	}
	mac, err := canonicalMAC(dev.MAC)
	if err != nil {
		return err
	}
	rec := *dev
	rec.MAC = mac
	rec.Version = 1
	body, err := json.Marshal(&rec)
	if err != nil {
		return fmt.Errorf("pxe: encode device %s: %w", rec.ID, err)
	}

	claim, err := s.claimMAC(ctx, mac, rec.ID)
	if err != nil {
		return err
	}
	// Index entries go in before the record, so a writer that stops in
	// between leaves a stale entry (Query drops it), never a record the
	// indexes miss. A refused create leaves its entries to that filter too:
	// another writer of the same ID may own them.
	if err := s.putIndexes(ctx, &rec); err != nil {
		if _, relErr := s.kv.CompareAndDelete(ctx, macKey(mac), claim); relErr != nil {
			err = errors.Join(err, fmt.Errorf("pxe: release MAC %s: %w", mac, relErr))
		}
		return err
	}
	stored, err := s.kv.PutIfAbsent(ctx, deviceKey(rec.ID), body)
	if err != nil || !stored {
		if _, relErr := s.kv.CompareAndDelete(ctx, macKey(mac), claim); relErr != nil {
			err = errors.Join(err, fmt.Errorf("pxe: release MAC %s: %w", mac, relErr))
		}
		if err != nil {
			return fmt.Errorf("pxe: store device %s: %w", rec.ID, err)
		}
		return ErrDeviceAlreadyExists{DeviceID: rec.ID}
	}
	// A writer slower than the claim lease may have lost its claim to a
	// reclaim: the MAC then belongs to the other writer, and this record
	// goes.
	current, err := s.kv.Get(ctx, macKey(mac))
	if err != nil {
		// Within the lease no other writer could reclaim the MAC, and
		// from here on the stored record protects the claim.
		_, claimedAt, _ := parseClaim(claim)
		dev.MAC = mac
		dev.Version = rec.Version
		return errDeviceStored{
			DeviceID:      rec.ID,
			Version:       rec.Version,
			MACUnverified: s.now().Sub(claimedAt) >= s.macClaimLease,
			Cause:         fmt.Errorf("pxe: read MAC claim %s: %w", mac, err),
		}
	}
	if !bytes.Equal(current, claim) {
		var errs []error
		if _, err := s.kv.CompareAndDelete(ctx, deviceKey(rec.ID), body); err != nil {
			errs = append(errs, fmt.Errorf("pxe: remove device %s: %w", rec.ID, err))
		}
		for _, key := range indexKeys(&rec) {
			if err := s.releaseIndex(ctx, key, rec.ID); err != nil {
				errs = append(errs, err)
			}
		}
		errs = append(errs, ErrDeviceAlreadyExists{MACAddress: mac})
		return errors.Join(errs...)
	}
	dev.MAC = mac
	dev.Version = rec.Version
	return nil
}

// claimMAC claims mac for id and returns the claim value it wrote. A claim
// held by an ID with no device record is stale once it is older than the
// lease: a writer stopped between claim and record, or a Delete removed the
// record but failed to release the claim. A younger claim with no record is
// live (its writer may not have written the record yet) and is refused.
// claimMAC removes a stale claim (only if it still holds the bytes read) and
// retries the claim once, so a crash never leaves a MAC unregisterable on a
// durable store.
func (s *deviceStore) claimMAC(ctx context.Context, mac, id string) ([]byte, error) {
	key := macKey(mac)
	for attempt := 0; ; attempt++ {
		claim := claimValue(id, s.now())
		claimed, err := s.kv.PutIfAbsent(ctx, key, claim)
		if err != nil {
			return nil, fmt.Errorf("pxe: claim MAC %s: %w", mac, err)
		}
		if claimed {
			return claim, nil
		}
		if attempt > 0 {
			return nil, ErrDeviceAlreadyExists{MACAddress: mac}
		}
		current, err := s.kv.Get(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("pxe: read MAC claim %s: %w", mac, err)
		}
		if current == nil {
			continue // released since the claim attempt
		}
		owner, at, ok := parseClaim(current)
		if !ok {
			owner = string(current) // a pre-lease claim: the bare device ID
		} else if s.now().Sub(at) < s.macClaimLease {
			// Young and maybe without a record yet: its writer may be
			// between the claim and the record write.
			return nil, ErrDeviceAlreadyExists{MACAddress: mac}
		}
		body, err := s.kv.Get(ctx, deviceKey(owner))
		if err != nil {
			return nil, fmt.Errorf("pxe: read device %s: %w", owner, err)
		}
		if body != nil {
			return nil, ErrDeviceAlreadyExists{MACAddress: mac}
		}
		if _, err := s.kv.CompareAndDelete(ctx, key, current); err != nil {
			return nil, fmt.Errorf("pxe: release stale MAC claim %s: %w", mac, err)
		}
	}
}

// load returns the stored bytes and the decoded record for id.
func (s *deviceStore) load(ctx context.Context, id string) ([]byte, *PXEDevice, error) {
	body, err := s.kv.Get(ctx, deviceKey(id))
	if err != nil {
		return nil, nil, fmt.Errorf("pxe: read device %s: %w", id, err)
	}
	if body == nil {
		return nil, nil, ErrDeviceNotFound{DeviceID: id}
	}
	var rec PXEDevice
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, nil, fmt.Errorf("pxe: decode device %s: %w", id, err)
	}
	return body, &rec, nil
}

// Get returns the device with the given ID, or ErrDeviceNotFound.
func (s *deviceStore) Get(ctx context.Context, id string) (*PXEDevice, error) {
	if id == "" {
		return nil, ErrDeviceNotFound{DeviceID: id}
	}
	_, rec, err := s.load(ctx, id)
	return rec, err
}

// GetByMAC looks the device up through the unique MAC index.
func (s *deviceStore) GetByMAC(ctx context.Context, mac string) (*PXEDevice, error) {
	canon, err := canonicalMAC(mac)
	if err != nil {
		return nil, err
	}
	claim, err := s.kv.Get(ctx, macKey(canon))
	if err != nil {
		return nil, fmt.Errorf("pxe: read MAC index %s: %w", canon, err)
	}
	if claim == nil {
		return nil, ErrDeviceNotFound{MACAddress: canon}
	}
	id, _, ok := parseClaim(claim)
	if !ok {
		id = string(claim) // a pre-lease claim: the bare device ID
	}
	rec, err := s.Get(ctx, id)
	var nf ErrDeviceNotFound
	if errors.As(err, &nf) {
		return nil, ErrDeviceNotFound{MACAddress: canon}
	}
	return rec, err
}

// CompareAndSwap replaces the stored device with next if the stored version
// is still expectedVersion, in one atomic KV compare-and-swap. A stale
// version, or a writer that wins between the read and the swap, gives
// ErrVersionConflict. The MAC cannot change. On success next.Version is the
// new version. When the record is swapped but its index entries could not be
// updated, the error is errDeviceStored and next.Version is the new version.
func (s *deviceStore) CompareAndSwap(ctx context.Context, next *PXEDevice, expectedVersion int64) error {
	if next == nil || next.ID == "" {
		return ErrDeviceNotFound{}
	}
	curBody, cur, err := s.load(ctx, next.ID)
	if err != nil {
		return err
	}
	if cur.Version != expectedVersion {
		return ErrVersionConflict{DeviceID: next.ID, Expected: expectedVersion, Actual: cur.Version}
	}
	if next.MAC != "" {
		mac, err := canonicalMAC(next.MAC)
		if err != nil {
			return err
		}
		if mac != cur.MAC {
			return ErrInvalidConfiguration{Field: "MAC", Reason: "a stored device's MAC cannot change"}
		}
	}
	rec := *next
	rec.MAC = cur.MAC
	rec.Version = expectedVersion + 1
	body, err := json.Marshal(&rec)
	if err != nil {
		return fmt.Errorf("pxe: encode device %s: %w", rec.ID, err)
	}
	if err := s.putIndexes(ctx, &rec); err != nil {
		return err
	}
	swapped, err := s.kv.CompareAndSwap(ctx, deviceKey(rec.ID), curBody, body)
	if err != nil {
		return fmt.Errorf("pxe: swap device %s: %w", rec.ID, err)
	}
	if !swapped {
		actual := int64(-1)
		if _, now, loadErr := s.load(ctx, rec.ID); loadErr == nil {
			actual = now.Version
		}
		return ErrVersionConflict{DeviceID: rec.ID, Expected: expectedVersion, Actual: actual}
	}
	next.MAC = rec.MAC
	next.Version = rec.Version
	// Re-assert the new entries after the swap: a writer releasing them
	// for an older version may have removed them in between.
	var errs []error
	if err := s.putIndexes(ctx, &rec); err != nil {
		errs = append(errs, err)
	}
	newKeys := indexKeys(&rec)
	for i, old := range indexKeys(cur) {
		if old != newKeys[i] {
			if err := s.releaseIndex(ctx, old, rec.ID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return errDeviceStored{DeviceID: rec.ID, Version: rec.Version, Cause: errors.Join(errs...)}
	}
	return nil
}

// Delete removes the device and releases its MAC. Deleting an absent
// device gives ErrDeviceNotFound.
func (s *deviceStore) Delete(ctx context.Context, id string) error {
	_, rec, err := s.load(ctx, id)
	if err != nil {
		return err
	}
	// The record goes first: a claim left behind when the release below
	// fails (or the writer stops here) points at a missing record, and
	// Create reclaims such a claim. Releasing the claim first would instead
	// risk a record outliving its claim, so a second device could take the
	// MAC while the first still holds it.
	if err := s.kv.Delete(ctx, deviceKey(id)); err != nil {
		return fmt.Errorf("pxe: delete device %s: %w", id, err)
	}
	var errs []error
	if err := s.releaseMAC(ctx, rec.MAC, id); err != nil {
		errs = append(errs, err)
	}
	for _, key := range indexKeys(rec) {
		if err := s.releaseIndex(ctx, key, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// releaseMAC removes the claim on mac if device id holds it, comparing the
// exact claim bytes read so a claim taken since is left alone.
func (s *deviceStore) releaseMAC(ctx context.Context, mac, id string) error {
	key := macKey(mac)
	claim, err := s.kv.Get(ctx, key)
	if err != nil {
		return fmt.Errorf("pxe: read MAC claim %s: %w", mac, err)
	}
	if claim == nil {
		return nil
	}
	owner, _, ok := parseClaim(claim)
	if !ok {
		owner = string(claim) // a pre-lease claim: the bare device ID
	}
	if owner != id {
		return nil
	}
	if _, err := s.kv.CompareAndDelete(ctx, key, claim); err != nil {
		return fmt.Errorf("pxe: release MAC %s: %w", mac, err)
	}
	return nil
}

// putIndexes adds rec's state and tenant index entries if absent.
func (s *deviceStore) putIndexes(ctx context.Context, rec *PXEDevice) error {
	for _, key := range indexKeys(rec) {
		if _, err := s.kv.PutIfAbsent(ctx, key, []byte(rec.ID)); err != nil {
			return fmt.Errorf("pxe: index device %s: %w", rec.ID, err)
		}
	}
	return nil
}

// releaseIndex removes the index entry key of device id, then re-reads the
// record: if a concurrent write moved the device back to the value key
// indexes, the entry is put back, so a live record never loses its entry.
func (s *deviceStore) releaseIndex(ctx context.Context, key, id string) error {
	if _, err := s.kv.CompareAndDelete(ctx, key, []byte(id)); err != nil {
		return fmt.Errorf("pxe: release index %s: %w", key, err)
	}
	_, now, err := s.load(ctx, id)
	if err != nil {
		var nf ErrDeviceNotFound
		if errors.As(err, &nf) {
			return nil
		}
		return err
	}
	for _, live := range indexKeys(now) {
		if live == key {
			return s.putIndexes(ctx, now)
		}
	}
	return nil
}

// Query returns the stored devices in state and owned by tenant; an empty
// argument does not filter. It reads the state index when state is set,
// else the tenant index, and lists every device only with neither. Each
// index entry is checked against its record, so stale entries are dropped.
// The result is sorted by device ID.
func (s *deviceStore) Query(ctx context.Context, state ProvisioningState, tenant string) ([]*PXEDevice, error) {
	var prefix string
	switch {
	case state != "":
		prefix = pxeStateKeyPrefix + string(state) + "/"
	case tenant != "":
		prefix = pxeTenantKeyPrefix + tenant + "/"
	default:
		out, err := s.List(ctx)
		if err != nil {
			return nil, err
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return out, nil
	}
	var ids []string
	err := s.kv.Scan(ctx, prefix, func(_ string, value []byte) error {
		ids = append(ids, string(value))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("pxe: query index %s: %w", prefix, err)
	}
	sort.Strings(ids)
	out := make([]*PXEDevice, 0, len(ids))
	for i, id := range ids {
		if i > 0 && ids[i-1] == id {
			continue
		}
		_, rec, err := s.load(ctx, id)
		if err != nil {
			var nf ErrDeviceNotFound
			if errors.As(err, &nf) {
				continue
			}
			return nil, err
		}
		if state != "" && rec.State != state {
			continue
		}
		if tenant != "" && recordTenant(rec.TenantID) != tenant {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

// List returns every stored device.
func (s *deviceStore) List(ctx context.Context) ([]*PXEDevice, error) {
	var out []*PXEDevice
	err := s.kv.Scan(ctx, pxeDeviceKeyPrefix, func(key string, value []byte) error {
		var rec PXEDevice
		if err := json.Unmarshal(value, &rec); err != nil {
			return fmt.Errorf("pxe: decode %s: %w", key, err)
		}
		out = append(out, &rec)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
