package pxe

import (
	"errors"
	"testing"
)

// TestStateManagerStore_PeerWritesReadStore checks that a store-backed
// manager that never cached a device (built before another manager over the
// same store registered it) can still transition, update, re-tenant and
// unregister it: each write reads the device from the shared store.
func TestStateManagerStore_PeerWritesReadStore(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	sm2 := newStoreBackedManager(t, kv)

	if err := sm1.Register(newStoreTestDeviceInfo(t, "dev-p1", "aa:bb:cc:00:06:01")); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if err := sm2.Transition("dev-p1", StateBooting, "pxe request"); err != nil {
		t.Fatalf("sm2 Transition: %v", err)
	}
	if got, err := sm1.Get("dev-p1"); err != nil || got.State != StateBooting {
		t.Fatalf("sm1 Get after sm2 transition = %v, %v; want %s", got, err, StateBooting)
	}

	if err := sm2.UpdateDevice("dev-p1", func(d *DeviceInfo) error {
		d.StateReason = "peer update"
		return nil
	}); err != nil {
		t.Fatalf("sm2 UpdateDevice: %v", err)
	}
	if got, err := sm1.Get("dev-p1"); err != nil || got.StateReason != "peer update" {
		t.Fatalf("sm1 Get after sm2 update = %v, %v; want reason %q", got, err, "peer update")
	}

	if err := sm2.SetTenant("dev-p1", "tenant-a"); err != nil {
		t.Fatalf("sm2 SetTenant: %v", err)
	}
	if got := sm1.List(&DeviceFilter{TenantID: "tenant-a"}); len(got) != 1 || got[0].ID != "dev-p1" {
		t.Fatalf("sm1 List tenant-a = %v; want [dev-p1]", got)
	}

	if err := sm2.Unregister("dev-p1"); err != nil {
		t.Fatalf("sm2 Unregister: %v", err)
	}
	var nf ErrDeviceNotFound
	if got, err := sm1.Get("dev-p1"); !errors.As(err, &nf) {
		t.Fatalf("sm1 Get after sm2 unregister = %v, %v; want ErrDeviceNotFound", got, err)
	}
	if err := sm2.Transition("dev-p1", StateBooting, "gone"); !errors.As(err, &nf) {
		t.Fatalf("sm2 Transition after unregister = %v; want ErrDeviceNotFound", err)
	}
}
