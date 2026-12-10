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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

func startedMockStorage(t *testing.T) *quicbaas.MockStorage {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	t.Cleanup(func() { _ = storage.Stop(context.Background()) })
	return storage
}

// A backend restart over the same deployment datastore finds every device in
// the state it was in, bound to the same identity, and a completion report
// for a device enrolled before the restart succeeds (#2028).
func TestDatastoreDeviceStore_RestartOverSameDatastore(t *testing.T) {
	storage := startedMockStorage(t)

	sm, err := NewStateManagerWithStore(NewDatastoreDeviceStore(storage))
	require.NoError(t, err)

	require.NoError(t, sm.Register(&DeviceInfo{ID: "dev-a", MACAddress: mustMAC(t, "02:00:00:00:01:0a"), PortID: "port-a", State: StateUnknown}))
	require.NoError(t, sm.Register(&DeviceInfo{ID: "dev-b", MACAddress: mustMAC(t, "02:00:00:00:01:0b"), State: StateUnknown}))
	require.NoError(t, sm.Register(&DeviceInfo{ID: "dev-c", MACAddress: mustMAC(t, "02:00:00:00:01:0c"), State: StateUnknown}))
	for _, st := range []ProvisioningState{StateDiscovered, StateBooting, StateInstalling, StateInstallComplete, StateEnrolling} {
		require.NoError(t, sm.Transition("dev-a", st, "step"))
	}
	require.NoError(t, sm.UpdateDevice("dev-a", func(d *DeviceInfo) error {
		d.CertificateSerial = "0a:0b:0c"
		return nil
	}))
	require.NoError(t, sm.Transition("dev-b", StateDiscovered, ""))
	require.NoError(t, sm.Transition("dev-b", StateFailed, "boot timeout"))
	require.NoError(t, sm.UpdateDevice("dev-b", func(d *DeviceInfo) error {
		d.RetryCount = 2
		return nil
	}))
	require.NoError(t, sm.Unregister("dev-c"))
	before := sm.List(nil)

	// Restart: a new store and state manager over the same datastore.
	restarted, err := NewStateManagerWithStore(NewDatastoreDeviceStore(storage))
	require.NoError(t, err)
	after := restarted.List(nil)
	require.Len(t, after, 2, "the unregistered device must not come back")
	for i, want := range before {
		got := after[i]
		assert.Equal(t, want.ID, got.ID)
		assert.Equal(t, want.MACAddress.String(), got.MACAddress.String())
		assert.Equal(t, want.PortID, got.PortID)
		assert.Equal(t, want.State, got.State)
		assert.Equal(t, want.StateReason, got.StateReason)
		assert.Equal(t, want.RetryCount, got.RetryCount)
		assert.Equal(t, want.CertificateSerial, got.CertificateSerial)
		assert.Len(t, got.Events, len(want.Events), "events of %s", want.ID)
	}

	require.NoError(t, restarted.Transition("dev-a", StateEnrolled, "completion report"))
	require.NoError(t, restarted.Transition("dev-b", StateDiscovered, "retry"))

	third, err := NewStateManagerWithStore(NewDatastoreDeviceStore(storage))
	require.NoError(t, err)
	got, err := third.Get("dev-a")
	require.NoError(t, err)
	assert.Equal(t, StateEnrolled, got.State)
	assert.Equal(t, "0a:0b:0c", got.CertificateSerial)
}

// A record that does not decode stops the load: dropping it would lose the
// device and its identity binding without a trace.
func TestDatastoreDeviceStore_LoadRejectsCorruptRecord(t *testing.T) {
	storage := startedMockStorage(t)
	require.NoError(t, storage.Put(context.Background(), pxeDeviceEntityType, 7, []byte("{not json"), 0))

	_, err := NewDatastoreDeviceStore(storage).LoadDevices()
	assert.Error(t, err)
}

// Two device IDs that land on one datastore key must not overwrite each
// other: the save of the second fails and the first record survives.
func TestDatastoreDeviceStore_SaveRefusesKeyHeldByOtherDevice(t *testing.T) {
	storage := startedMockStorage(t)
	store := NewDatastoreDeviceStore(storage)

	other, err := json.Marshal(&DeviceInfo{ID: "other", MACAddress: mustMAC(t, "02:00:00:00:01:ff")})
	require.NoError(t, err)
	require.NoError(t, storage.Put(context.Background(), pxeDeviceEntityType, pxeDeviceKey("dev-a"), other, 0))

	err = store.SaveDevice(&DeviceInfo{ID: "dev-a", MACAddress: mustMAC(t, "02:00:00:00:01:0a")})
	assert.Error(t, err)

	devices, err := store.LoadDevices()
	require.NoError(t, err)
	require.Len(t, devices, 1)
	assert.Equal(t, "other", devices[0].ID)

	// Deleting dev-a must not delete the record of the device holding the key.
	require.NoError(t, store.DeleteDevice("dev-a"))
	devices, err = store.LoadDevices()
	require.NoError(t, err)
	assert.Len(t, devices, 1)
}

func TestDatastoreDeviceStore_DeleteMissingIsNoError(t *testing.T) {
	store := NewDatastoreDeviceStore(startedMockStorage(t))
	assert.NoError(t, store.DeleteDevice("never-saved"))
}
