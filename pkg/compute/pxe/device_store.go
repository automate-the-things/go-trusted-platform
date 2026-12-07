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
	"encoding/json"
	"errors"
	"fmt"
	"net"
)

// PXEDevice is the durable record of one PXE device (ruling 1372 data-store
// row 13, #2424). It replaces the in-memory deviceEntry of StateManager once
// the state manager is wired to a store.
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

const (
	pxeDeviceKeyPrefix = "pxe/devices/"
	pxeMACKeyPrefix    = "pxe/devices_by_mac/"
)

// deviceStore keeps PXE devices durably on a qrdb KV store.
type deviceStore struct {
	kv DeviceKV
}

// newDeviceStore returns a device store on kv. Two stores on the same kv see
// the same devices, which is what makes the state survive a restart.
func newDeviceStore(kv DeviceKV) (*deviceStore, error) {
	if kv == nil {
		return nil, ErrInvalidConfiguration{Field: "device store", Reason: "KV store is nil"}
	}
	return &deviceStore{kv: kv}, nil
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
// claim behind. On success dev.MAC is canonical and dev.Version is 1.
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

	claimed, err := s.kv.PutIfAbsent(ctx, macKey(mac), []byte(rec.ID))
	if err != nil {
		return fmt.Errorf("pxe: claim MAC %s: %w", mac, err)
	}
	if !claimed {
		return ErrDeviceAlreadyExists{MACAddress: mac}
	}
	stored, err := s.kv.PutIfAbsent(ctx, deviceKey(rec.ID), body)
	if err != nil || !stored {
		if _, relErr := s.kv.CompareAndDelete(ctx, macKey(mac), []byte(rec.ID)); relErr != nil {
			err = errors.Join(err, fmt.Errorf("pxe: release MAC %s: %w", mac, relErr))
		}
		if err != nil {
			return fmt.Errorf("pxe: store device %s: %w", rec.ID, err)
		}
		return ErrDeviceAlreadyExists{DeviceID: rec.ID}
	}
	dev.MAC = mac
	dev.Version = rec.Version
	return nil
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
	id, err := s.kv.Get(ctx, macKey(canon))
	if err != nil {
		return nil, fmt.Errorf("pxe: read MAC index %s: %w", canon, err)
	}
	if id == nil {
		return nil, ErrDeviceNotFound{MACAddress: canon}
	}
	rec, err := s.Get(ctx, string(id))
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
// new version.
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
	return nil
}

// Delete removes the device and releases its MAC. Deleting an absent
// device gives ErrDeviceNotFound.
func (s *deviceStore) Delete(ctx context.Context, id string) error {
	_, rec, err := s.load(ctx, id)
	if err != nil {
		return err
	}
	if err := s.kv.Delete(ctx, deviceKey(id)); err != nil {
		return fmt.Errorf("pxe: delete device %s: %w", id, err)
	}
	if _, err := s.kv.CompareAndDelete(ctx, macKey(rec.MAC), []byte(id)); err != nil {
		return fmt.Errorf("pxe: release MAC %s: %w", rec.MAC, err)
	}
	return nil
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
