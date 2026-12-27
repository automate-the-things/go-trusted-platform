package pxe

import "testing"

// TestStateManagerStore_DeviceIDByPortReadsStore checks that a store-backed
// manager resolves a switch port from the shared store, not only from its own
// in-memory port index: a peer manager (or a restarted process built before
// the registration) sees the port of a device registered by another manager,
// and stops seeing it once that device is unregistered.
func TestStateManagerStore_DeviceIDByPortReadsStore(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	sm2 := newStoreBackedManager(t, kv)

	dev := newStoreTestDeviceInfo(t, "dev-p1", "aa:bb:cc:00:04:01")
	dev.PortID = "port-7"
	if err := sm1.Register(dev); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if id, ok := sm2.DeviceIDByPort("port-7"); !ok || id != "dev-p1" {
		t.Fatalf("sm2 DeviceIDByPort = %q, %v; want dev-p1, true", id, ok)
	}
	if _, ok := sm2.DeviceIDByPort("port-unknown"); ok {
		t.Fatal("sm2 DeviceIDByPort(unknown) = true, want false")
	}

	restarted := newStoreBackedManager(t, kv)
	if id, ok := restarted.DeviceIDByPort("port-7"); !ok || id != "dev-p1" {
		t.Fatalf("restarted DeviceIDByPort = %q, %v; want dev-p1, true", id, ok)
	}

	if err := sm1.Unregister("dev-p1"); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	if id, ok := restarted.DeviceIDByPort("port-7"); ok {
		t.Fatalf("restarted DeviceIDByPort after unregister = %q, true; want false", id)
	}
}
