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
	"testing"
)

func newStoreTestDeviceInfo(t *testing.T, id, mac string) *DeviceInfo {
	t.Helper()
	hw, err := net.ParseMAC(mac)
	if err != nil {
		t.Fatalf("ParseMAC(%q): %v", mac, err)
	}
	return &DeviceInfo{ID: id, MACAddress: hw, State: StateDiscovered}
}

func newStoreBackedManager(t *testing.T, kv DeviceKV) *StateManager {
	t.Helper()
	sm, err := NewKVStateManager(context.Background(), kv)
	if err != nil {
		t.Fatalf("NewStateManager: %v", err)
	}
	return sm
}

func managerVersion(t *testing.T, sm *StateManager, id string) uint64 {
	t.Helper()
	v, ok := sm.devices.Load(id)
	if !ok {
		t.Fatalf("device %s not in the manager", id)
	}
	return v.(*deviceEntry).version
}

// TestStateManagerStore_SurvivesRestart registers and transitions a device on
// a store-backed manager, rebuilds a manager on the same store (a simulated
// restart) and expects the device with the same state and version.
func TestStateManagerStore_SurvivesRestart(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	if err := sm1.Register(newStoreTestDeviceInfo(t, "dev-r1", "aa:bb:cc:00:00:01")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sm1.Transition("dev-r1", StateBooting, "pxe request"); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if err := sm1.UpdateDevice("dev-r1", func(d *DeviceInfo) error {
		d.CertificateSerial = "node-r1"
		return nil
	}); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	want := managerVersion(t, sm1, "dev-r1")
	if want != 3 {
		t.Fatalf("version before restart = %d, want 3", want)
	}

	sm2 := newStoreBackedManager(t, kv)
	got, err := sm2.Get("dev-r1")
	if err != nil {
		t.Fatalf("Get after restart: %v", err)
	}
	if got.State != StateBooting || got.CertificateSerial != "node-r1" {
		t.Fatalf("after restart: state=%q serial=%q, want %q node-r1", got.State, got.CertificateSerial, StateBooting)
	}
	if v := managerVersion(t, sm2, "dev-r1"); v != want {
		t.Fatalf("version after restart = %d, want %d", v, want)
	}
	hw, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	if byMAC, err := sm2.GetByMAC(hw); err != nil || byMAC.ID != "dev-r1" {
		t.Fatalf("GetByMAC after restart: %v, %v", byMAC, err)
	}
	if sm2.Count() != 1 {
		t.Fatalf("Count after restart = %d, want 1", sm2.Count())
	}
}

// TestStateManagerStore_StaleManagerRevalidates runs two managers on one store
// (two cluster members). Both see the device at version 1; the first
// transition wins, and the second manager's same transition re-reads the store
// and is refused as no longer valid instead of overwriting it.
func TestStateManagerStore_StaleManagerRevalidates(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	if err := sm1.Register(newStoreTestDeviceInfo(t, "dev-r2", "aa:bb:cc:00:00:02")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	sm2 := newStoreBackedManager(t, kv)

	if err := sm1.Transition("dev-r2", StateBooting, "first"); err != nil {
		t.Fatalf("first Transition: %v", err)
	}
	err := sm2.Transition("dev-r2", StateBooting, "second")
	var bad ErrInvalidStateTransition
	if !errors.As(err, &bad) {
		t.Fatalf("stale Transition: got %v, want ErrInvalidStateTransition", err)
	}
	// The stale manager picked up the stored record.
	if v := managerVersion(t, sm2, "dev-r2"); v != 2 {
		t.Fatalf("stale manager version = %d, want 2", v)
	}
	// A valid transition from the stale manager now succeeds on version 2.
	if err := sm2.Transition("dev-r2", StateInstalling, "third"); err != nil {
		t.Fatalf("Transition after refresh: %v", err)
	}
	sm3 := newStoreBackedManager(t, kv)
	got, err := sm3.Get("dev-r2")
	if err != nil || got.State != StateInstalling {
		t.Fatalf("stored device: %v, %v; want %q", got, err, StateInstalling)
	}
}

// TestStateManagerStore_DuplicateMACAcrossManagers expects a MAC claimed
// through one manager to be refused through another on the same store.
func TestStateManagerStore_DuplicateMACAcrossManagers(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	sm2 := newStoreBackedManager(t, kv)
	if err := sm1.Register(newStoreTestDeviceInfo(t, "dev-r3", "aa:bb:cc:00:00:03")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	err := sm2.Register(newStoreTestDeviceInfo(t, "dev-r4", "aa:bb:cc:00:00:03"))
	var exists ErrDeviceAlreadyExists
	if !errors.As(err, &exists) {
		t.Fatalf("duplicate MAC: got %v, want ErrDeviceAlreadyExists", err)
	}
	if _, err := sm2.Get("dev-r4"); err == nil {
		t.Fatal("refused device left in the manager")
	}
}

// TestStateManagerStore_UnregisterIsDurable expects an unregistered device to
// stay gone after a restart and its MAC to be free again.
func TestStateManagerStore_UnregisterIsDurable(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	if err := sm1.Register(newStoreTestDeviceInfo(t, "dev-r5", "aa:bb:cc:00:00:05")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sm1.Unregister("dev-r5"); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	sm2 := newStoreBackedManager(t, kv)
	if sm2.Count() != 0 {
		t.Fatalf("Count after restart = %d, want 0", sm2.Count())
	}
	if err := sm2.Register(newStoreTestDeviceInfo(t, "dev-r6", "aa:bb:cc:00:00:05")); err != nil {
		t.Fatalf("Register on released MAC: %v", err)
	}
}

func TestNewStateManager_NilKV(t *testing.T) {
	if _, err := NewKVStateManager(context.Background(), nil); err == nil {
		t.Fatal("NewKVStateManager(nil) returned no error")
	}
}

// TestNewStateManager_TakesTheDAO expects the state manager constructor to
// keep its devices on the DAO it is given: a device registered through it is
// on the store, so a second manager on the same store sees it.
func TestNewStateManager_TakesTheDAO(t *testing.T) {
	ctx := context.Background()
	kv := newMemDeviceKV()
	sm, err := NewKVStateManager(ctx, kv)
	if err != nil {
		t.Fatalf("NewStateManager: %v", err)
	}
	if err := sm.Register(newStoreTestDeviceInfo(t, "dev-dao", "aa:bb:cc:00:0d:a0")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	stored := 0
	if err := kv.Scan(ctx, "", func(string, []byte) error { stored++; return nil }); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if stored == 0 {
		t.Fatal("Register through NewStateManager wrote nothing to the DAO")
	}
	other, err := NewKVStateManager(ctx, kv)
	if err != nil {
		t.Fatalf("NewStateManager (restart): %v", err)
	}
	if _, err := other.Get("dev-dao"); err != nil {
		t.Fatalf("Get through a second manager on the same DAO: %v", err)
	}
}

// listIDs returns the device IDs List gives for filter, in List order.
func listIDs(sm *StateManager, filter *DeviceFilter) []string {
	var ids []string
	for _, d := range sm.List(filter) {
		ids = append(ids, d.ID)
	}
	return ids
}

func TestStateManagerStore_ListTenantScoped(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	for i, id := range []string{"dev-t1", "dev-t2", "dev-t3"} {
		mac := fmt.Sprintf("aa:bb:cc:00:01:%02x", i+1)
		if err := sm1.Register(newStoreTestDeviceInfo(t, id, mac)); err != nil {
			t.Fatalf("Register %s: %v", id, err)
		}
	}
	if err := sm1.SetTenant("dev-t2", "tenant-a"); err != nil {
		t.Fatalf("SetTenant: %v", err)
	}
	if err := sm1.SetTenant("dev-t3", "tenant-b"); err != nil {
		t.Fatalf("SetTenant: %v", err)
	}
	// A later transition keeps the tenant.
	if err := sm1.Transition("dev-t2", StateBooting, "pxe request"); err != nil {
		t.Fatalf("Transition: %v", err)
	}

	sm2 := newStoreBackedManager(t, kv)
	for _, sm := range []*StateManager{sm1, sm2} {
		if got := listIDs(sm, &DeviceFilter{TenantID: "tenant-a"}); len(got) != 1 || got[0] != "dev-t2" {
			t.Fatalf("tenant-a = %v, want [dev-t2]", got)
		}
		if got := listIDs(sm, &DeviceFilter{TenantID: pxeSystemTenant}); len(got) != 1 || got[0] != "dev-t1" {
			t.Fatalf("system = %v, want [dev-t1]", got)
		}
		if got := listIDs(sm, &DeviceFilter{TenantID: "tenant-b", State: StateBooting}); len(got) != 0 {
			t.Fatalf("tenant-b booting = %v, want none", got)
		}
		if got := listIDs(sm, nil); len(got) != 3 {
			t.Fatalf("unfiltered = %v, want 3 devices", got)
		}
	}
	if v := managerVersion(t, sm2, "dev-t2"); v != 3 {
		t.Fatalf("dev-t2 version = %d, want 3", v)
	}
}

func TestStateManager_SetTenantInMemory(t *testing.T) {
	sm := NewStateManager()
	if err := sm.Register(newStoreTestDeviceInfo(t, "dev-m1", "aa:bb:cc:00:02:01")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sm.SetTenant("dev-m1", ""); err == nil {
		t.Fatal("SetTenant with an empty tenant succeeded")
	}
	if err := sm.SetTenant("missing", "tenant-a"); err == nil {
		t.Fatal("SetTenant on a missing device succeeded")
	}
	if err := sm.SetTenant("dev-m1", "tenant-a"); err != nil {
		t.Fatalf("SetTenant: %v", err)
	}
	if err := sm.UpdateDevice("dev-m1", func(d *DeviceInfo) error { d.CertificateSerial = "s"; return nil }); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	if got := listIDs(sm, &DeviceFilter{TenantID: "tenant-a"}); len(got) != 1 {
		t.Fatalf("tenant-a = %v, want [dev-m1]", got)
	}
	if got := listIDs(sm, &DeviceFilter{TenantID: pxeSystemTenant}); len(got) != 0 {
		t.Fatalf("system = %v, want none", got)
	}
}
