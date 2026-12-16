package pxe

import (
	"testing"
)

// A store-backed List is an index query on the shared store: a manager
// sees devices another manager registered, moved or removed after it was
// built, not only its own cache.
func TestStateManagerStore_ListQueriesStore(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	sm2 := newStoreBackedManager(t, kv)

	for _, d := range []struct{ id, mac string }{
		{"dev-q1", "aa:bb:cc:00:02:01"},
		{"dev-q2", "aa:bb:cc:00:02:02"},
		{"dev-q3", "aa:bb:cc:00:02:03"},
	} {
		if err := sm1.Register(newStoreTestDeviceInfo(t, d.id, d.mac)); err != nil {
			t.Fatalf("Register %s: %v", d.id, err)
		}
	}
	if got := listIDs(sm2, nil); len(got) != 3 {
		t.Fatalf("sm2 unfiltered = %v, want 3 devices", got)
	}

	if err := sm1.Transition("dev-q2", StateBooting, "pxe request"); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if err := sm1.SetTenant("dev-q3", "tenant-q"); err != nil {
		t.Fatalf("SetTenant: %v", err)
	}

	if got := listIDs(sm2, &DeviceFilter{State: StateBooting}); len(got) != 1 || got[0] != "dev-q2" {
		t.Fatalf("sm2 booting = %v, want [dev-q2]", got)
	}
	got := sm2.List(&DeviceFilter{State: StateBooting})
	if got[0].State != StateBooting {
		t.Fatalf("sm2 dev-q2 state = %s, want %s", got[0].State, StateBooting)
	}
	if got := listIDs(sm2, &DeviceFilter{TenantID: "tenant-q"}); len(got) != 1 || got[0] != "dev-q3" {
		t.Fatalf("sm2 tenant-q = %v, want [dev-q3]", got)
	}
	if got := listIDs(sm2, &DeviceFilter{Offset: 1, Limit: 1}); len(got) != 1 || got[0] != "dev-q2" {
		t.Fatalf("sm2 page = %v, want [dev-q2]", got)
	}

	if err := sm1.Unregister("dev-q1"); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	if got := listIDs(sm2, nil); len(got) != 2 || got[0] != "dev-q2" || got[1] != "dev-q3" {
		t.Fatalf("sm2 after unregister = %v, want [dev-q2 dev-q3]", got)
	}
}
