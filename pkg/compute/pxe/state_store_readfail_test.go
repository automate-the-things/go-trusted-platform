package pxe

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
)

var errStoreDown = errors.New("store down")

// failingReadKV is a memDeviceKV whose reads (Get and Scan) fail while
// failing is set.
type failingReadKV struct {
	*memDeviceKV
	failing atomic.Bool
}

func (f *failingReadKV) Get(ctx context.Context, key string) ([]byte, error) {
	if f.failing.Load() {
		return nil, errStoreDown
	}
	return f.memDeviceKV.Get(ctx, key)
}

func (f *failingReadKV) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if f.failing.Load() {
		return errStoreDown
	}
	return f.memDeviceKV.Scan(ctx, prefix, fn)
}

// TestStateManager_StoreReadFailureIsReturned checks that a store-backed
// manager never answers a read from its cache once the store fails: every
// read returns the store's error, though the device is cached.
func TestStateManager_StoreReadFailureIsReturned(t *testing.T) {
	ctx := context.Background()
	kv := &failingReadKV{memDeviceKV: newMemDeviceKV()}
	sm, err := NewKVStateManager(ctx, kv)
	if err != nil {
		t.Fatalf("NewStateManager: %v", err)
	}
	mac, _ := net.ParseMAC("02:00:00:00:24:24")
	dev := &DeviceInfo{ID: "dev-2424", MACAddress: mac, PortID: "port-2424", State: StateDiscovered}
	if err := sm.Register(dev); err != nil {
		t.Fatalf("Register: %v", err)
	}
	kv.failing.Store(true)

	if _, err := sm.Get("dev-2424"); !errors.Is(err, errStoreDown) {
		t.Errorf("Get: err = %v, want the store error", err)
	}
	if _, err := sm.GetByMAC(mac); !errors.Is(err, errStoreDown) {
		t.Errorf("GetByMAC: err = %v, want the store error", err)
	}
	if devs, err := sm.ListDevices(nil); !errors.Is(err, errStoreDown) || devs != nil {
		t.Errorf("ListDevices: devs = %v, err = %v, want nil and the store error", devs, err)
	}
	if devs, err := sm.ListDevices(&DeviceFilter{State: StateDiscovered}); !errors.Is(err, errStoreDown) || devs != nil {
		t.Errorf("ListDevices(state): devs = %v, err = %v, want nil and the store error", devs, err)
	}
	if devs := sm.List(nil); devs != nil {
		t.Errorf("List: %d devices from the cache, want none on a store failure", len(devs))
	}
	if n := sm.Count(); n != 0 {
		t.Errorf("Count = %d from the cache, want 0 on a store failure", n)
	}
	if n := sm.CountByState(StateDiscovered); n != 0 {
		t.Errorf("CountByState = %d from the cache, want 0 on a store failure", n)
	}
	if _, _, err := sm.lookupPort("port-2424"); !errors.Is(err, errStoreDown) {
		t.Errorf("lookupPort: err = %v, want the store error", err)
	}
	if id, ok := sm.DeviceIDByPort("port-2424"); ok || id != "" {
		t.Errorf("DeviceIDByPort = %q, %v from the cache, want nothing on a store failure", id, ok)
	}

	kv.failing.Store(false)
	if got, err := sm.Get("dev-2424"); err != nil || got.ID != "dev-2424" {
		t.Errorf("Get after recovery: %v, %v", got, err)
	}
}

// TestService_ListDevicesStoreFailure checks the service returns the
// store's error from ListDevices rather than the cached devices.
func TestService_ListDevicesStoreFailure(t *testing.T) {
	ctx := context.Background()
	kv := &failingReadKV{memDeviceKV: newMemDeviceKV()}
	sm, err := NewKVStateManager(ctx, kv)
	if err != nil {
		t.Fatalf("NewStateManager: %v", err)
	}
	svc := &service{stateManager: sm}
	svc.initialized.Store(true)
	kv.failing.Store(true)
	if _, err := svc.ListDevices(ctx, nil); !errors.Is(err, errStoreDown) {
		t.Errorf("ListDevices: err = %v, want the store error", err)
	}
}
