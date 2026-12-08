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
	"fmt"
	"time"
)

// DeviceStore persists PXE device records so they outlive the process
// (docs/SPEC.md:23: platform state lives in the deployment datastore, #2028).
// A record is the whole DeviceInfo: lifecycle state, retry count, event
// history and the identity binding (certificate serial) travel together.
type DeviceStore interface {
	// SaveDevice writes the device record, replacing any record with its ID.
	SaveDevice(device *DeviceInfo) error
	// DeleteDevice removes the record with deviceID; a missing record is no error.
	DeleteDevice(deviceID string) error
	// LoadDevices returns every stored record.
	LoadDevices() ([]*DeviceInfo, error)
}

// NewStateManagerWithStore creates a StateManager that writes every device
// change through to store and starts from the records already in it. A nil
// store gives the in-memory manager of NewStateManager.
func NewStateManagerWithStore(store DeviceStore) (*StateManager, error) {
	sm := newStateManager(time.Now)
	if store == nil {
		return sm, nil
	}
	devices, err := store.LoadDevices()
	if err != nil {
		return nil, fmt.Errorf("pxe: load device records: %w", err)
	}
	for _, device := range devices {
		if err := sm.restore(device); err != nil {
			return nil, fmt.Errorf("pxe: restore device record: %w", err)
		}
	}
	sm.store = store
	return sm, nil
}

// restore puts a stored record back in the maps as it was saved: no
// timestamps are stamped and no event is recorded.
func (sm *StateManager) restore(device *DeviceInfo) error {
	if device == nil || device.ID == "" || len(device.MACAddress) == 0 {
		return ErrInvalidConfiguration{Field: "device record", Reason: "record has no ID or MAC address"}
	}
	macKey := device.MACAddress.String()
	if _, loaded := sm.devices.LoadOrStore(device.ID, &deviceEntry{device: copyDeviceInfo(device), version: 1}); loaded {
		return ErrDeviceAlreadyExists{DeviceID: device.ID}
	}
	if holder, loaded := sm.byMAC.LoadOrStore(macKey, device.ID); loaded {
		return ErrDeviceAlreadyExists{DeviceID: holder.(string), MACAddress: macKey}
	}
	if device.PortID != "" {
		if holder, loaded := sm.byPort.LoadOrStore(device.PortID, device.ID); loaded {
			return ErrPortInUse{PortID: device.PortID, DeviceID: holder.(string)}
		}
	}
	return nil
}

// persistStore writes next, the record deviceID is about to publish, to
// the store, or deletes the record when next is nil. persist calls it under
// saveMu before memory publishes the change, so a failed write changes
// nothing and the store's order is memory's order.
func (sm *StateManager) persistStore(deviceID string, next *DeviceInfo) error {
	if sm.store == nil {
		return nil
	}
	if next == nil {
		if err := sm.store.DeleteDevice(deviceID); err != nil {
			return fmt.Errorf("pxe: delete device record %s: %w", deviceID, err)
		}
		return nil
	}
	if err := sm.store.SaveDevice(copyDeviceInfo(next)); err != nil {
		return fmt.Errorf("pxe: save device record %s: %w", deviceID, err)
	}
	return nil
}
