package pxe

import (
	"errors"
	"net"
	"testing"
)

// TestStateManagerStore_GetReadsStore runs two managers and a restarted one
// on one store: Get and GetByMAC on each see the device another manager
// registered and its latest state, and report it not found once the other
// manager unregisters it, even where it is still cached (#2424).
func TestStateManagerStore_GetReadsStore(t *testing.T) {
	kv := newMemDeviceKV()
	sm1 := newStoreBackedManager(t, kv)
	sm2 := newStoreBackedManager(t, kv)

	const mac = "aa:bb:cc:00:05:01"
	hw, err := net.ParseMAC(mac)
	if err != nil {
		t.Fatalf("ParseMAC: %v", err)
	}
	if err := sm1.Register(newStoreTestDeviceInfo(t, "dev-g1", mac)); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if got, err := sm2.Get("dev-g1"); err != nil || got.ID != "dev-g1" {
		t.Fatalf("sm2 Get = %v, %v; want dev-g1", got, err)
	}
	if got, err := sm2.GetByMAC(hw); err != nil || got.ID != "dev-g1" {
		t.Fatalf("sm2 GetByMAC = %v, %v; want dev-g1", got, err)
	}

	if err := sm1.Transition("dev-g1", StateBooting, "pxe request"); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if got, err := sm2.Get("dev-g1"); err != nil || got.State != StateBooting {
		t.Fatalf("sm2 Get after transition = %v, %v; want %s", got, err, StateBooting)
	}
	if got, err := sm2.GetByMAC(hw); err != nil || got.State != StateBooting {
		t.Fatalf("sm2 GetByMAC after transition = %v, %v; want %s", got, err, StateBooting)
	}

	restarted := newStoreBackedManager(t, kv)
	if got, err := restarted.Get("dev-g1"); err != nil || got.State != StateBooting {
		t.Fatalf("restarted Get = %v, %v; want %s", got, err, StateBooting)
	}

	if err := sm1.Unregister("dev-g1"); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	var nf ErrDeviceNotFound
	for name, sm := range map[string]*StateManager{"sm2": sm2, "restarted": restarted} {
		if got, err := sm.Get("dev-g1"); !errors.As(err, &nf) {
			t.Fatalf("%s Get after unregister = %v, %v; want ErrDeviceNotFound", name, got, err)
		}
		if got, err := sm.GetByMAC(hw); !errors.As(err, &nf) {
			t.Fatalf("%s GetByMAC after unregister = %v, %v; want ErrDeviceNotFound", name, got, err)
		}
	}
}
