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
	"fmt"
	"hash/fnv"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

const (
	// pxeDeviceEntityType is the datastore entity type of PXE device records.
	pxeDeviceEntityType = "pxe_device"

	// datastoreOpTimeout bounds one datastore call; the DeviceStore methods
	// take no context because the StateManager calls them under its locks.
	datastoreOpTimeout = 30 * time.Second

	datastoreListPageSize = 1000
)

// DatastoreDeviceStore is the DeviceStore over the deployment datastore
// (docs/SPEC.md:23, #2028). Each device is one JSON record of entity type
// pxe_device, keyed by the FNV-64a hash of its device ID; the record carries
// the ID, so a load needs no key mapping.
type DatastoreDeviceStore struct {
	storage quicbaas.Storage
	shardID uint64
}

var _ DeviceStore = (*DatastoreDeviceStore)(nil)

// NewDatastoreDeviceStore returns a DeviceStore that keeps PXE device records
// in storage, on the default shard. storage must be started.
func NewDatastoreDeviceStore(storage quicbaas.Storage) *DatastoreDeviceStore {
	return &DatastoreDeviceStore{storage: storage}
}

// pxeDeviceKey maps a device ID to its datastore key.
func pxeDeviceKey(deviceID string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(deviceID))
	return h.Sum64()
}

// heldByOther reports whether the record at deviceID's key belongs to a
// different device ID (a key collision), so a save or delete would destroy
// another device's record.
func (s *DatastoreDeviceStore) heldByOther(ctx context.Context, deviceID string, key uint64) (bool, error) {
	data, found, err := s.storage.Get(ctx, pxeDeviceEntityType, key, s.shardID)
	if err != nil || !found {
		return false, err
	}
	var held DeviceInfo
	if err := json.Unmarshal(data, &held); err != nil {
		return false, fmt.Errorf("decode pxe device record %d: %w", key, err)
	}
	return held.ID != deviceID, nil
}

// SaveDevice writes device as the record of its ID.
func (s *DatastoreDeviceStore) SaveDevice(device *DeviceInfo) error {
	if device == nil || device.ID == "" {
		return ErrInvalidConfiguration{Field: "device record", Reason: "record has no ID"}
	}
	data, err := json.Marshal(device)
	if err != nil {
		return fmt.Errorf("encode pxe device %s: %w", device.ID, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), datastoreOpTimeout)
	defer cancel()
	key := pxeDeviceKey(device.ID)
	other, err := s.heldByOther(ctx, device.ID, key)
	if err != nil {
		return err
	}
	if other {
		return fmt.Errorf("pxe device %s: datastore key %d holds another device's record", device.ID, key)
	}
	return s.storage.Put(ctx, pxeDeviceEntityType, key, data, s.shardID)
}

// DeleteDevice removes the record of deviceID. A missing record, or a key
// that holds another device's record, is no error and deletes nothing.
func (s *DatastoreDeviceStore) DeleteDevice(deviceID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), datastoreOpTimeout)
	defer cancel()
	key := pxeDeviceKey(deviceID)
	data, found, err := s.storage.Get(ctx, pxeDeviceEntityType, key, s.shardID)
	if err != nil || !found {
		return err
	}
	var held DeviceInfo
	if err := json.Unmarshal(data, &held); err == nil && held.ID != deviceID {
		return nil
	}
	return s.storage.Delete(ctx, pxeDeviceEntityType, key, s.shardID)
}

// LoadDevices returns every PXE device record. A record that does not decode
// fails the load rather than dropping a device and its identity binding.
func (s *DatastoreDeviceStore) LoadDevices() ([]*DeviceInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), datastoreOpTimeout)
	defer cancel()
	var devices []*DeviceInfo
	pageToken := ""
	for {
		entities, next, err := s.storage.List(ctx, pxeDeviceEntityType, datastoreListPageSize, pageToken, s.shardID)
		if err != nil {
			return nil, fmt.Errorf("list pxe device records: %w", err)
		}
		for _, entity := range entities {
			var device DeviceInfo
			if err := json.Unmarshal(entity.Data, &device); err != nil {
				return nil, fmt.Errorf("decode pxe device record %v: %w", entity.ID, err)
			}
			devices = append(devices, &device)
		}
		if next == "" {
			return devices, nil
		}
		pageToken = next
	}
}
