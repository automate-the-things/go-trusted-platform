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
	"encoding/json"
	"errors"
	"net"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// jsonDeviceStore is a DeviceStore that keeps each record as JSON, the way
// a datastore serialises it, so a field that does not survive the round
// trip fails the restart test (#2028).
type jsonDeviceStore struct {
	mu      sync.Mutex
	records map[string][]byte
	saveErr error
	loadErr error
}

func newJSONDeviceStore() *jsonDeviceStore {
	return &jsonDeviceStore{records: make(map[string][]byte)}
}

func (s *jsonDeviceStore) SaveDevice(device *DeviceInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	data, err := json.Marshal(device)
	if err != nil {
		return err
	}
	s.records[device.ID] = data
	return nil
}

func (s *jsonDeviceStore) DeleteDevice(deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, deviceID)
	return nil
}

func (s *jsonDeviceStore) LoadDevices() ([]*DeviceInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	ids := make([]string, 0, len(s.records))
	for id := range s.records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	devices := make([]*DeviceInfo, 0, len(ids))
	for _, id := range ids {
		var d DeviceInfo
		if err := json.Unmarshal(s.records[id], &d); err != nil {
			return nil, err
		}
		devices = append(devices, &d)
	}
	return devices, nil
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	require.NoError(t, err)
	return mac
}

// TestStateManager_RestartOverSameStore drives devices through registration,
// transitions, a retry and an identity binding, then starts a second state
// manager over the same store and finds every device as it was (#2028).
func TestStateManager_RestartOverSameStore(t *testing.T) {
	store := newJSONDeviceStore()

	sm, err := NewStateManagerWithStore(store)
	require.NoError(t, err)

	enrolled := &DeviceInfo{ID: "dev-a", MACAddress: mustMAC(t, "02:00:00:00:00:0a"), PortID: "port-a", State: StateUnknown}
	retried := &DeviceInfo{ID: "dev-b", MACAddress: mustMAC(t, "02:00:00:00:00:0b"), PortID: "port-b", State: StateUnknown}
	gone := &DeviceInfo{ID: "dev-c", MACAddress: mustMAC(t, "02:00:00:00:00:0c"), State: StateUnknown}
	for _, d := range []*DeviceInfo{enrolled, retried, gone} {
		require.NoError(t, sm.Register(d))
	}

	for _, st := range []ProvisioningState{StateDiscovered, StateBooting, StateInstalling, StateInstallComplete, StateEnrolling} {
		require.NoError(t, sm.Transition("dev-a", st, "step"))
	}
	require.NoError(t, sm.UpdateDevice("dev-a", func(d *DeviceInfo) error {
		d.CertificateSerial = "1f:2e:3d"
		d.CurrentVLAN = 42
		return nil
	}))

	require.NoError(t, sm.Transition("dev-b", StateDiscovered, ""))
	require.NoError(t, sm.Transition("dev-b", StateFailed, "boot timeout"))
	require.NoError(t, sm.UpdateDevice("dev-b", func(d *DeviceInfo) error {
		d.RetryCount++
		return nil
	}))
	require.NoError(t, sm.Transition("dev-b", StateQuarantined, "too many retries"))

	require.NoError(t, sm.Unregister("dev-c"))

	before := sm.List(nil)
	require.Len(t, before, 2)

	// Restart: a fresh state manager over the same store.
	restarted, err := NewStateManagerWithStore(store)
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
		assert.Equal(t, want.CurrentVLAN, got.CurrentVLAN)
		assert.True(t, want.StateChangedAt.Equal(got.StateChangedAt), "StateChangedAt of %s", want.ID)
		require.Len(t, got.Events, len(want.Events), "events of %s", want.ID)
		for j := range want.Events {
			assert.Equal(t, want.Events[j].ID, got.Events[j].ID)
			assert.Equal(t, want.Events[j].FromState, got.Events[j].FromState)
			assert.Equal(t, want.Events[j].ToState, got.Events[j].ToState)
			assert.Equal(t, want.Events[j].EventType, got.Events[j].EventType)
		}
	}

	// The MAC and port indexes are rebuilt with the devices.
	byMAC, err := restarted.GetByMAC(mustMAC(t, "02:00:00:00:00:0a"))
	require.NoError(t, err)
	assert.Equal(t, "dev-a", byMAC.ID)
	holder, ok := restarted.DeviceIDByPort("port-b")
	require.True(t, ok)
	assert.Equal(t, "dev-b", holder)
	_, err = restarted.Get("dev-c")
	assert.Error(t, err)

	// The reloaded state machine carries on from the persisted state.
	require.NoError(t, restarted.Transition("dev-a", StateEnrolled, "completion report"))
	require.NoError(t, restarted.Transition("dev-b", StateDiscovered, "retry"))
	err = restarted.Register(&DeviceInfo{ID: "dev-d", MACAddress: mustMAC(t, "02:00:00:00:00:0a")})
	assert.Error(t, err, "a reloaded MAC is still owned by its device")

	third, err := NewStateManagerWithStore(store)
	require.NoError(t, err)
	got, err := third.Get("dev-a")
	require.NoError(t, err)
	assert.Equal(t, StateEnrolled, got.State)
	assert.Equal(t, "1f:2e:3d", got.CertificateSerial)
}

// TestStateManager_StoreErrors: a load failure stops the start, and a save
// failure at registration leaves no device behind.
func TestStateManager_StoreErrors(t *testing.T) {
	store := newJSONDeviceStore()
	store.loadErr = errors.New("datastore down")
	_, err := NewStateManagerWithStore(store)
	require.Error(t, err)

	store.loadErr = nil
	sm, err := NewStateManagerWithStore(store)
	require.NoError(t, err)

	store.saveErr = errors.New("disk full")
	err = sm.Register(&DeviceInfo{ID: "dev-x", MACAddress: mustMAC(t, "02:00:00:00:00:1a"), PortID: "port-x"})
	require.Error(t, err)
	assert.ErrorIs(t, err, store.saveErr)
	assert.Equal(t, 0, sm.Count())
	_, ok := sm.DeviceIDByPort("port-x")
	assert.False(t, ok)

	store.saveErr = nil
	require.NoError(t, sm.Register(&DeviceInfo{ID: "dev-x", MACAddress: mustMAC(t, "02:00:00:00:00:1a"), PortID: "port-x", State: StateUnknown}))

	store.saveErr = errors.New("disk full")
	assert.ErrorIs(t, sm.Transition("dev-x", StateDiscovered, ""), store.saveErr)
	assert.ErrorIs(t, sm.UpdateDevice("dev-x", func(d *DeviceInfo) error { d.RetryCount = 1; return nil }), store.saveErr)
	// A failed save leaves memory as it was: the store is written first,
	// so memory never holds a state the store does not.
	got, err := sm.Get("dev-x")
	require.NoError(t, err)
	assert.Equal(t, StateUnknown, got.State)
	assert.Equal(t, 0, got.RetryCount)
	assert.Empty(t, got.Events)

	// NewStateManagerWithStore(nil) is the in-memory manager.
	mem, err := NewStateManagerWithStore(nil)
	require.NoError(t, err)
	require.NoError(t, mem.Register(&DeviceInfo{ID: "m", MACAddress: mustMAC(t, "02:00:00:00:00:2a")}))
}
