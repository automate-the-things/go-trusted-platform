package pxe

import "testing"

// TestStateManagerStore_CountReadsStore checks that a store-backed manager
// counts the devices on the shared store, not only those in its own cache:
// a second manager on the same store (a peer or a restarted process) sees
// every device and every state change made by the first.
func TestStateManagerStore_CountReadsStore(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	sm2 := newStoreBackedManager(t, kv)

	for _, d := range []struct{ id, mac string }{
		{"dev-c1", "aa:bb:cc:00:03:01"},
		{"dev-c2", "aa:bb:cc:00:03:02"},
		{"dev-c3", "aa:bb:cc:00:03:03"},
	} {
		if err := sm1.Register(newStoreTestDeviceInfo(t, d.id, d.mac)); err != nil {
			t.Fatalf("Register %s: %v", d.id, err)
		}
	}
	if got := sm2.Count(); got != 3 {
		t.Fatalf("sm2 Count = %d, want 3", got)
	}

	if err := sm1.Transition("dev-c2", StateBooting, "pxe request"); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if got := sm2.CountByState(StateBooting); got != 1 {
		t.Fatalf("sm2 CountByState(booting) = %d, want 1", got)
	}

	if err := sm1.Unregister("dev-c1"); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	if got := sm2.Count(); got != 2 {
		t.Fatalf("sm2 Count after unregister = %d, want 2", got)
	}

	restarted := newStoreBackedManager(t, kv)
	if got := restarted.Count(); got != 2 {
		t.Fatalf("restarted Count = %d, want 2", got)
	}
	if got := restarted.CountByState(StateBooting); got != 1 {
		t.Fatalf("restarted CountByState(booting) = %d, want 1", got)
	}
}
