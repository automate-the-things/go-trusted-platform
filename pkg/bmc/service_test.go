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

package bmc

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// mockProfileStore implements ProfileStore for testing.
type mockProfileStore struct {
	configs map[uint64]*Config
	err     error
}

func (m *mockProfileStore) Get(_ context.Context, id uint64) (*Config, error) {
	if m.err != nil {
		return nil, m.err
	}
	cfg, ok := m.configs[id]
	if !ok {
		return nil, ErrProfileNotFound{ProfileID: id}
	}
	return cfg, nil
}

func newTestService(t *testing.T, mock *MockClient, profiles map[uint64]*Config) *Service {
	t.Helper()
	factory := &MockClientFactory{Client: mock}
	store := &mockProfileStore{configs: profiles}
	svc, err := NewService(ServiceParams{
		Factory:  factory,
		Profiles: store,
		Logger:   slog.Default(),
	})
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}
	return svc
}

func TestNewService_ValidParams(t *testing.T) {
	factory := &MockClientFactory{Client: NewMockClient()}
	store := &mockProfileStore{configs: map[uint64]*Config{}}
	svc, err := NewService(ServiceParams{
		Factory:  factory,
		Profiles: store,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if svc == nil {
		t.Fatal("expected non-nil service")
	}
}

func TestNewService_MissingFactory(t *testing.T) {
	store := &mockProfileStore{configs: map[uint64]*Config{}}
	_, err := NewService(ServiceParams{
		Profiles: store,
	})
	if err == nil {
		t.Fatal("expected error for missing factory")
	}
	var target ErrInvalidConfig
	if !errors.As(err, &target) {
		t.Errorf("expected ErrInvalidConfig, got %T", err)
	}
}

func TestNewService_OptionalProfileStore(t *testing.T) {
	factory := &MockClientFactory{Client: NewMockClient()}
	svc, err := NewService(ServiceParams{
		Factory: factory,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Service should be created — profiles are optional.
	// Methods that need profiles will fail at call time, not at creation time.
	if svc == nil {
		t.Fatal("expected non-nil service")
	}
}

func TestService_PowerStatus_NilProfileStore(t *testing.T) {
	// Regression: a profile-based call on a service constructed without a
	// profile store must return ErrProfileNotFound, never panic on a nil
	// store dereference (see pkg/bmc/service.go clientFor).
	ctx := context.Background()
	svc, err := NewService(ServiceParams{
		Factory: &MockClientFactory{Client: NewMockClient()},
		Logger:  slog.Default(),
	})
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}
	t.Cleanup(func() { svc.Close() })

	_, err = svc.PowerStatus(ctx, 1)
	if err == nil {
		t.Fatal("expected error for missing profile store")
	}
	var target ErrProfileNotFound
	if !errors.As(err, &target) {
		t.Errorf("expected ErrProfileNotFound, got %T: %v", err, err)
	}
}

func TestService_PowerOn(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	if err := svc.PowerOn(ctx, 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.PowerOnCalls() != 1 {
		t.Errorf("PowerOnCalls() = %d, want 1", mock.PowerOnCalls())
	}
	if mock.Power != PowerStateOn {
		t.Errorf("Power = %q, want %q", mock.Power, PowerStateOn)
	}
}

func TestService_PowerOn_ProfileNotFound(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	profiles := map[uint64]*Config{} // empty
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	err := svc.PowerOn(ctx, 999)
	if err == nil {
		t.Fatal("expected error for missing profile")
	}
	var target ErrProfileNotFound
	if !errors.As(err, &target) {
		t.Errorf("expected ErrProfileNotFound, got %T: %v", err, err)
	}
}

func TestService_PowerStatus(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.Power = PowerStateOn
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	state, err := svc.PowerStatus(ctx, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state != PowerStateOn {
		t.Errorf("PowerStatus() = %q, want %q", state, PowerStateOn)
	}
}

func TestService_PowerOff(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.Power = PowerStateOn
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	if err := svc.PowerOff(ctx, 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.Power != PowerStateOff {
		t.Errorf("Power = %q, want %q", mock.Power, PowerStateOff)
	}
}

func TestService_PowerReset(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	if err := svc.PowerReset(ctx, 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.PowerResetCalls() != 1 {
		t.Errorf("PowerResetCalls() = %d, want 1", mock.PowerResetCalls())
	}
}

func TestService_PowerCycle(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	if err := svc.PowerCycle(ctx, 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.PowerCycleCalls() != 1 {
		t.Errorf("PowerCycleCalls() = %d, want 1", mock.PowerCycleCalls())
	}
}

func TestService_SetBootDevice(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	if err := svc.SetBootDevice(ctx, 1, BootDevicePXE, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.Boot != BootDevicePXE {
		t.Errorf("Boot = %q, want %q", mock.Boot, BootDevicePXE)
	}
	if !mock.BootPersistent {
		t.Error("BootPersistent = false, want true")
	}
}

func TestService_SetBootDevice_Error(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.SetBootDeviceErr = errors.New("device not supported")
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	err := svc.SetBootDevice(ctx, 1, BootDevicePXE, false)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestService_GetBootDevice(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.Boot = BootDeviceCDROM
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	device, err := svc.GetBootDevice(ctx, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if device != BootDeviceCDROM {
		t.Errorf("GetBootDevice() = %q, want %q", device, BootDeviceCDROM)
	}
}

func TestService_MountISO(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	isoURL := "http://example.com/install.iso"
	if err := svc.MountISO(ctx, 1, isoURL); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !mock.Media.Mounted {
		t.Error("Media.Mounted = false, want true")
	}
	if mock.Media.ImageURL != isoURL {
		t.Errorf("Media.ImageURL = %q, want %q", mock.Media.ImageURL, isoURL)
	}
}

func TestService_MountISO_Error(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.MountISOErr = errors.New("mount failed")
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	err := svc.MountISO(ctx, 1, "http://example.com/test.iso")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestService_UnmountISO(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.Media = &VirtualMediaInfo{Mounted: true}
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	if err := svc.UnmountISO(ctx, 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mock.Media.Mounted {
		t.Error("Media.Mounted = true, want false after unmount")
	}
}

func TestService_VirtualMediaStatus(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.Media = &VirtualMediaInfo{Mounted: true, ImageURL: "http://example.com/test.iso", MediaType: "iso"}
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	info, err := svc.VirtualMediaStatus(ctx, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !info.Mounted {
		t.Error("expected mounted virtual media")
	}
}

func TestService_GetSensors(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.SensorData = []SensorReading{
		{Name: "Fan1", Value: 3000, Units: "rpm", Status: "ok"},
	}
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	sensors, err := svc.GetSensors(ctx, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sensors) != 1 {
		t.Fatalf("expected 1 sensor, got %d", len(sensors))
	}
	if sensors[0].Name != "Fan1" {
		t.Errorf("sensor name = %q, want %q", sensors[0].Name, "Fan1")
	}
}

func TestService_GetSystemInfo(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.System = &SystemInfo{
		Manufacturer: "Supermicro",
		Product:      "X12SPL-F",
	}
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)
	t.Cleanup(func() { svc.Close() })

	info, err := svc.GetSystemInfo(ctx, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Manufacturer != "Supermicro" {
		t.Errorf("Manufacturer = %q, want %q", info.Manufacturer, "Supermicro")
	}
}

func TestService_DiscoverMACs(t *testing.T) {
	macs := []string{"00:25:90:00:02:AA", "00:25:90:00:02:AB"}
	host, port, ts := startTLSMux(t, multiNICRedfishMux(macs))
	t.Cleanup(ts.Close)
	config := &Config{Address: host, Port: port, Protocol: ProtocolRedfish, TLS: tlsProviderFromTLSServer(ts)}
	svc := newTestService(t, NewMockClient(), map[uint64]*Config{1: config})
	t.Cleanup(func() { svc.Close() })

	want, err := DiscoverMACs(context.Background(), config, newTestLogger())
	if err != nil {
		t.Fatalf("DiscoverMACs: %v", err)
	}
	got, err := svc.DiscoverMACs(context.Background(), 1)
	if err != nil {
		t.Fatalf("Service.DiscoverMACs: %v", err)
	}
	if len(got) != len(macs) || !slices.Equal(got, want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}

	var notFound ErrProfileNotFound
	if _, err := svc.DiscoverMACs(context.Background(), 9); !errors.As(err, &notFound) {
		t.Errorf("unknown profile: error = %v, want ErrProfileNotFound", err)
	}
}

func TestService_DiscoverMACs_UnsupportedController(t *testing.T) {
	stubIPMIOEMHostMACUnsupported(t)
	host, port := startNonRedfishListener(t)
	originalProbePort := redfishProbePort
	redfishProbePort = port
	t.Cleanup(func() { redfishProbePort = originalProbePort })

	svc := newTestService(t, NewMockClient(), map[uint64]*Config{
		1: {Address: host, Port: 623, Protocol: ProtocolIPMI},
	})
	t.Cleanup(func() { svc.Close() })

	got, err := svc.DiscoverMACs(context.Background(), 1)
	var unsupported ErrMACDiscoveryUnsupported
	if !errors.As(err, &unsupported) {
		t.Fatalf("DiscoverMACs = %v, %v; want ErrMACDiscoveryUnsupported", got, err)
	}
	if unsupported.Protocol != ProtocolIPMI {
		t.Errorf("protocol = %q, want %q", unsupported.Protocol, ProtocolIPMI)
	}
}

func TestService_ClientCaching(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	callCount := 0
	factory := &MockClientFactory{
		ClientFn: func(config *Config) (Client, error) {
			callCount++
			return mock, nil
		},
	}
	store := &mockProfileStore{configs: map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}}
	svc, err := NewService(ServiceParams{
		Factory:  factory,
		Profiles: store,
		Logger:   slog.Default(),
	})
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}
	t.Cleanup(func() { svc.Close() })

	// Call twice with the same profile ID.
	if err := svc.PowerOn(ctx, 1); err != nil {
		t.Fatalf("first PowerOn() error: %v", err)
	}
	if err := svc.PowerOff(ctx, 1); err != nil {
		t.Fatalf("second PowerOff() error: %v", err)
	}

	// Factory should have been called only once.
	if callCount != 1 {
		t.Errorf("factory called %d times, want 1 (caching should reuse client)", callCount)
	}
}

func TestService_Close(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
		2: {Address: "198.51.100.2", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)

	// Access both profiles to cache them.
	if err := svc.PowerOn(ctx, 1); err != nil {
		t.Fatalf("PowerOn(1) error: %v", err)
	}
	if err := svc.PowerOn(ctx, 2); err != nil {
		t.Fatalf("PowerOn(2) error: %v", err)
	}

	if err := svc.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}

	// Both profile IDs used the same mock, so Close was called at least twice.
	if mock.CloseCalls() < 2 {
		t.Errorf("CloseCalls() = %d, want >= 2", mock.CloseCalls())
	}
}

func TestService_Close_WithError(t *testing.T) {
	ctx := context.Background()
	mock := NewMockClient()
	mock.CloseErr = errors.New("close failed")
	profiles := map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}
	svc := newTestService(t, mock, profiles)

	// Access profile to cache it.
	if err := svc.PowerOn(ctx, 1); err != nil {
		t.Fatalf("PowerOn() error: %v", err)
	}

	err := svc.Close()
	if err == nil {
		t.Fatal("expected error from Close()")
	}
}

// invalidateStore is a profile store whose configurations change under a
// mutex, so a test can replace one while calls are in flight.
type invalidateStore struct {
	mu      sync.Mutex
	configs map[uint64]*Config
}

func (st *invalidateStore) Get(_ context.Context, id uint64) (*Config, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	cfg, ok := st.configs[id]
	if !ok {
		return nil, ErrProfileNotFound{ProfileID: id}
	}
	return cfg, nil
}

func (st *invalidateStore) set(id uint64, cfg *Config) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.configs[id] = cfg
}

// builtClient is one client the recording factory built, with the address of
// the configuration it was built from.
type builtClient struct {
	client  *MockClient
	address string
}

// recordingFactory builds a new MockClient per call and records each one.
// When hook is set it runs before the client is returned; onClose, when set,
// runs in each client's Close.
// lifecycleClient is a MockClient that, like the real clients, refuses an
// operation once closed. Its Close runs onClose first, so a test can hold a
// close open.
type lifecycleClient struct {
	*MockClient
	onClose func()
	closed  atomic.Bool
}

// PowerStatus fails if the client is closed before or while it runs.
func (c *lifecycleClient) PowerStatus(ctx context.Context) (PowerState, error) {
	if c.closed.Load() {
		return PowerStateUnknown, ErrClientClosed{}
	}
	runtime.Gosched()
	state, err := c.MockClient.PowerStatus(ctx)
	if c.closed.Load() {
		return PowerStateUnknown, ErrClientClosed{}
	}
	return state, err
}

func (c *lifecycleClient) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	c.closed.Store(true)
	return c.MockClient.Close()
}

type recordingFactory struct {
	mu       sync.Mutex
	built    []builtClient
	closeErr error
	hook     func(config *Config)
	onClose  func()
}

func (f *recordingFactory) NewClient(config *Config) (Client, error) {
	f.mu.Lock()
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		hook(config)
	}
	client := NewMockClient()
	f.mu.Lock()
	defer f.mu.Unlock()
	client.CloseErr = f.closeErr
	f.built = append(f.built, builtClient{client: client, address: config.Address})
	return &lifecycleClient{MockClient: client, onClose: f.onClose}, nil
}

func (f *recordingFactory) snapshot() []builtClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]builtClient(nil), f.built...)
}

func newInvalidateService(t *testing.T, factory *recordingFactory, store *invalidateStore) *Service {
	t.Helper()
	svc, err := NewService(ServiceParams{Factory: factory, Profiles: store, Logger: slog.Default()})
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}
	return svc
}

// isCached reports whether the service holds a client for the profile.
func isCached(svc *Service, id uint64) bool {
	svc.cacheMu.Lock()
	defer svc.cacheMu.Unlock()
	_, ok := svc.clients[id]
	return ok
}

func TestService_Invalidate(t *testing.T) {
	ctx := context.Background()
	factory := &recordingFactory{}
	store := &invalidateStore{configs: map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
		2: {Address: "198.51.100.2", Port: 623, Protocol: ProtocolIPMI},
	}}
	svc := newInvalidateService(t, factory, store)
	t.Cleanup(func() { svc.Close() })

	for _, id := range []uint64{1, 2} {
		if _, err := svc.PowerStatus(ctx, id); err != nil {
			t.Fatalf("PowerStatus(%d) error: %v", id, err)
		}
	}
	built := factory.snapshot()
	if len(built) != 2 {
		t.Fatalf("built %d clients, want 2", len(built))
	}
	first, other := built[0], built[1]

	store.set(1, &Config{Address: "198.51.100.11", Port: 623, Protocol: ProtocolIPMI})
	svc.Invalidate(1)
	if got := first.client.CloseCalls(); got != 1 {
		t.Errorf("invalidated client closed %d times, want 1", got)
	}
	if got := other.client.CloseCalls(); got != 0 {
		t.Errorf("other profile's client closed %d times, want 0", got)
	}

	if _, err := svc.PowerStatus(ctx, 1); err != nil {
		t.Fatalf("PowerStatus(1) after Invalidate error: %v", err)
	}
	built = factory.snapshot()
	if len(built) != 3 {
		t.Fatalf("built %d clients after Invalidate, want 3", len(built))
	}
	if built[2].address != "198.51.100.11" {
		t.Errorf("rebuilt client address = %q, want the stored 198.51.100.11", built[2].address)
	}
	if got := first.client.PowerStatusCalls(); got != 1 {
		t.Errorf("invalidated client used %d times, want 1 (only before Invalidate)", got)
	}

	// The other profile keeps its client.
	if _, err := svc.PowerStatus(ctx, 2); err != nil {
		t.Fatalf("PowerStatus(2) error: %v", err)
	}
	if got := len(factory.snapshot()); got != 3 {
		t.Errorf("built %d clients, want 3 (profile 2 must stay cached)", got)
	}
	if got := other.client.PowerStatusCalls(); got != 2 {
		t.Errorf("profile 2 client used %d times, want 2", got)
	}

	// An unknown profile, and a profile already dropped, are no-ops.
	svc.Invalidate(99)
	svc.Invalidate(1)
	svc.Invalidate(1)
	if got := built[2].client.CloseCalls(); got != 1 {
		t.Errorf("client closed %d times after repeated Invalidate, want 1", got)
	}
	if got := other.client.CloseCalls(); got != 0 {
		t.Errorf("profile 2 client closed %d times, want 0", got)
	}
}

func TestService_Invalidate_CloseError(t *testing.T) {
	ctx := context.Background()
	factory := &recordingFactory{closeErr: errors.New("close failed")}
	store := &invalidateStore{configs: map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}}
	svc := newInvalidateService(t, factory, store)
	t.Cleanup(func() { svc.Close() })

	if _, err := svc.PowerStatus(ctx, 1); err != nil {
		t.Fatalf("PowerStatus() error: %v", err)
	}
	svc.Invalidate(1)
	if isCached(svc, 1) {
		t.Fatal("client still cached after a failed close")
	}
	if _, err := svc.PowerStatus(ctx, 1); err != nil {
		t.Fatalf("PowerStatus() after Invalidate error: %v", err)
	}
	built := factory.snapshot()
	if len(built) != 2 {
		t.Fatalf("built %d clients, want 2", len(built))
	}
	if got := built[0].client.CloseCalls(); got != 1 {
		t.Errorf("invalidated client closed %d times, want 1", got)
	}
}

func TestService_Invalidate_DuringClientBuild(t *testing.T) {
	ctx := context.Background()
	started := make(chan struct{})
	release := make(chan struct{})
	factory := &recordingFactory{}
	var once sync.Once
	factory.hook = func(*Config) {
		blocked := false
		once.Do(func() { blocked = true })
		if blocked {
			close(started)
			<-release
		}
	}
	store := &invalidateStore{configs: map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}}
	svc := newInvalidateService(t, factory, store)

	done := make(chan error, 1)
	go func() {
		_, err := svc.PowerStatus(ctx, 1)
		done <- err
	}()

	// The build has read the old configuration and waits in the factory.
	<-started
	store.set(1, &Config{Address: "198.51.100.11", Port: 623, Protocol: ProtocolIPMI})
	svc.Invalidate(1)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("PowerStatus() error: %v", err)
	}

	if _, err := svc.PowerStatus(ctx, 1); err != nil {
		t.Fatalf("PowerStatus() after the build error: %v", err)
	}
	built := factory.snapshot()
	if len(built) != 2 {
		t.Fatalf("built %d clients, want 2 (stale one, then a rebuild)", len(built))
	}
	stale, fresh := built[0], built[1]
	if stale.address != "198.51.100.1" || fresh.address != "198.51.100.11" {
		t.Fatalf("built addresses = %q, %q; want the old then the new", stale.address, fresh.address)
	}
	if got := stale.client.CloseCalls(); got != 1 {
		t.Errorf("stale client closed %d times, want 1", got)
	}
	if got := stale.client.PowerStatusCalls(); got != 0 {
		t.Errorf("stale client used %d times, want 0", got)
	}
	if got := fresh.client.PowerStatusCalls(); got != 2 {
		t.Errorf("fresh client used %d times, want 2", got)
	}

	if err := svc.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if got := fresh.client.CloseCalls(); got != 1 {
		t.Errorf("fresh client closed %d times by Close, want 1", got)
	}
}

// A client built from the old password is held in the factory until the one
// built from the rotated password is cached. The old one is closed unused and
// the newer one stays, with a cached client of the old password before it or
// with none.
func TestService_OlderBuildNeverReplacesANewerClient(t *testing.T) {
	ctx := context.Background()
	config := func(user, password string) *Config {
		return &Config{Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI, Username: user, Password: password}
	}
	for name, cachedFirst := range map[string]bool{"empty cache": false, "older client cached": true} {
		t.Run(name, func(t *testing.T) {
			factory := &recordingFactory{}
			store := &invalidateStore{configs: map[uint64]*Config{1: config("ops", "first")}}
			svc := newInvalidateService(t, factory, store)
			t.Cleanup(func() { svc.Close() })
			if cachedFirst {
				if _, err := svc.PowerStatus(ctx, 1); err != nil {
					t.Fatalf("PowerStatus() error: %v", err)
				}
			}

			started, release := make(chan struct{}), make(chan struct{})
			factory.mu.Lock()
			factory.hook = func(cfg *Config) {
				if cfg.Password == "old" {
					close(started)
					<-release
				}
			}
			factory.mu.Unlock()
			store.set(1, config("ops", "old"))
			done := make(chan error, 1)
			go func() {
				_, err := svc.PowerStatus(ctx, 1)
				done <- err
			}()
			<-started
			store.set(1, config("ops", "rotated"))
			_, rotatedErr := svc.PowerStatus(ctx, 1)
			close(release)
			if err := <-done; err != nil || rotatedErr != nil {
				t.Fatalf("PowerStatus() errors: %v, %v", err, rotatedErr)
			}

			built := factory.snapshot()
			rotated, old := built[len(built)-2].client, built[len(built)-1].client
			if got := old.CloseCalls(); got != 1 {
				t.Errorf("client of the old password closed %d times, want 1", got)
			}
			if got := old.PowerStatusCalls(); got != 0 {
				t.Errorf("client of the old password used %d times, want 0", got)
			}
			if got := rotated.CloseCalls(); got != 0 {
				t.Errorf("client of the rotated password closed %d times, want 0", got)
			}
			if got := rotated.PowerStatusCalls(); got != 2 {
				t.Errorf("client of the rotated password used %d times, want 2", got)
			}
		})
	}
}

// Invalidating other profiles, known or not, must not discard a build in
// flight, and the build tracking must not outlive the builds.
func TestService_Invalidate_OtherProfileKeepsBuild(t *testing.T) {
	ctx := context.Background()
	started := make(chan struct{})
	release := make(chan struct{})
	factory := &recordingFactory{}
	var once sync.Once
	factory.hook = func(*Config) {
		once.Do(func() {
			close(started)
			<-release
		})
	}
	store := &invalidateStore{configs: map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}}
	svc := newInvalidateService(t, factory, store)
	t.Cleanup(func() { svc.Close() })

	done := make(chan error, 1)
	go func() {
		_, err := svc.PowerStatus(ctx, 1)
		done <- err
	}()

	<-started
	for id := uint64(2); id < 100; id++ {
		svc.Invalidate(id)
	}
	svc.cacheMu.Lock()
	tracked := len(svc.builds)
	svc.cacheMu.Unlock()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("PowerStatus() error: %v", err)
	}
	if tracked != 1 {
		t.Errorf("%d profiles tracked during one build, want 1", tracked)
	}

	built := factory.snapshot()
	if len(built) != 1 {
		t.Fatalf("built %d clients, want 1 (the build must not be discarded)", len(built))
	}
	if got := built[0].client.CloseCalls(); got != 0 {
		t.Errorf("client closed %d times, want 0", got)
	}

	// A build that fails is no longer tracked either.
	if _, err := svc.PowerStatus(ctx, 99); !errors.As(err, new(ErrProfileNotFound)) {
		t.Fatalf("PowerStatus(99) error = %v, want ErrProfileNotFound", err)
	}
	svc.cacheMu.Lock()
	defer svc.cacheMu.Unlock()
	if len(svc.builds) != 0 {
		t.Errorf("%d profiles tracked with no build in flight, want 0", len(svc.builds))
	}
}

func TestService_Invalidate_Concurrent(t *testing.T) {
	ctx := context.Background()
	factory := &recordingFactory{}
	store := &invalidateStore{configs: map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
		2: {Address: "198.51.100.2", Port: 623, Protocol: ProtocolIPMI},
		3: {Address: "198.51.100.3", Port: 623, Protocol: ProtocolIPMI},
	}}
	svc := newInvalidateService(t, factory, store)

	const workers, rounds = 16, 50
	var wg sync.WaitGroup
	errs := make(chan error, workers*rounds)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				id := uint64((w+i)%3 + 1)
				if (w+i)%4 == 0 {
					svc.Invalidate(id)
					continue
				}
				if _, err := svc.PowerStatus(ctx, id); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("PowerStatus() error: %v", err)
	}

	if err := svc.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	for i, b := range factory.snapshot() {
		if got := b.client.CloseCalls(); got != 1 {
			t.Errorf("client %d (%s) closed %d times, want 1", i, b.address, got)
		}
	}
}

// A client is used again only while the profile's endpoint and account are
// those it was built from.
func TestService_ClientFollowsTheConfiguration(t *testing.T) {
	ctx := context.Background()
	base := Config{Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI, Username: "admin", Password: "pw", EncryptionKey: "00"}
	for name, change := range map[string]func(*Config){
		"address":        func(c *Config) { c.Address = "198.51.100.2" },
		"port":           func(c *Config) { c.Port = 8623 },
		"protocol":       func(c *Config) { c.Protocol = ProtocolRedfish },
		"user name":      func(c *Config) { c.Username = "operator" },
		"password":       func(c *Config) { c.Password = "new" },
		"encryption key": func(c *Config) { c.EncryptionKey = "01" },
		"SOL instance":   func(c *Config) { c.SOLPayloadInstance = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			config := base
			factory := &recordingFactory{}
			svc := newInvalidateService(t, factory, &invalidateStore{configs: map[uint64]*Config{1: &config}})
			for range 2 {
				if _, err := svc.PowerStatus(ctx, 1); err != nil {
					t.Fatalf("PowerStatus: %v", err)
				}
			}
			if got := len(factory.snapshot()); got != 1 {
				t.Fatalf("built %d clients for one configuration, want 1", got)
			}
			// The store keeps the same *Config and changes it in place.
			change(&config)
			if err := svc.PowerOn(ctx, 1); err != nil {
				t.Fatalf("PowerOn: %v", err)
			}
			built := factory.snapshot()
			if len(built) != 2 {
				t.Fatalf("built %d clients, want 2", len(built))
			}
			if built[0].client.PowerOnCalls() != 0 || built[1].client.PowerOnCalls() != 1 || built[0].client.CloseCalls() != 1 {
				t.Errorf("old client: %d PowerOn, %d Close; new client: %d PowerOn; want 0, 1, 1",
					built[0].client.PowerOnCalls(), built[0].client.CloseCalls(), built[1].client.PowerOnCalls())
			}
			if err := svc.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if got := built[1].client.CloseCalls(); got != 1 {
				t.Errorf("current client closed %d times by Close, want 1", got)
			}
		})
	}
}

// An operation that got its client before Invalidate or Close removed it runs
// to its end on that client: the close waits for it, and calls made meanwhile
// use a new client.
func TestService_RemovalWaitsForOperation(t *testing.T) {
	tests := []struct {
		name   string
		remove func(svc *Service) error
	}{
		{"Invalidate", func(svc *Service) error { svc.Invalidate(1); return nil }},
		{"Close", func(svc *Service) error { return svc.Close() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			factory := &recordingFactory{}
			store := &invalidateStore{configs: map[uint64]*Config{
				1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
			}}
			svc := newInvalidateService(t, factory, store)

			// The operation holds its client but has not used it yet.
			client, err := svc.clientFor(ctx, 1)
			if err != nil {
				t.Fatalf("clientFor() error: %v", err)
			}
			done := make(chan error, 1)
			go func() { done <- tt.remove(svc) }()
			for isCached(svc, 1) {
				runtime.Gosched()
			}

			if _, err := svc.PowerStatus(ctx, 1); err != nil {
				t.Errorf("PowerStatus() on the replacement error: %v", err)
			}
			if _, err := client.PowerStatus(ctx); err != nil {
				t.Errorf("PowerStatus() overlapping the removal error: %v", err)
			}
			built := factory.snapshot()
			if len(built) != 2 {
				t.Fatalf("built %d clients, want 2", len(built))
			}
			if got := built[0].client.CloseCalls(); got != 0 {
				t.Errorf("client closed %d times with an operation in flight, want 0", got)
			}
			select {
			case <-done:
				t.Error("removal returned with an operation in flight")
			default:
			}

			client.release()
			if err := <-done; err != nil {
				t.Fatalf("removal error: %v", err)
			}
			if got := built[0].client.CloseCalls(); got != 1 {
				t.Errorf("client closed %d times after the operation, want 1", got)
			}
			if err := svc.Close(); err != nil {
				t.Fatalf("Close() error: %v", err)
			}
			if got := built[1].client.CloseCalls(); got != 1 {
				t.Errorf("replacement closed %d times, want 1", got)
			}
		})
	}
}

// An operation that runs while the profile's account changes finishes on its
// own client. The next call uses the new account without waiting for it, and
// the old client is closed once, after the operation; Service.Close waits for
// that.
func TestService_ReplacedClientWaitsForOperation(t *testing.T) {
	ctx := context.Background()
	account := func(password string) *Config {
		return &Config{Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI, Username: "ops", Password: password}
	}
	factory := &recordingFactory{}
	store := &invalidateStore{configs: map[uint64]*Config{1: account("old")}}
	svc := newInvalidateService(t, factory, store)

	// The operation holds its client but has not used it yet.
	running, err := svc.clientFor(ctx, 1)
	if err != nil {
		t.Fatalf("clientFor() error: %v", err)
	}
	store.set(1, account("rotated"))
	for range 2 {
		if _, err := svc.PowerStatus(ctx, 1); err != nil {
			t.Fatalf("PowerStatus() with the new account error: %v", err)
		}
	}

	built := factory.snapshot()
	if len(built) != 2 {
		t.Fatalf("built %d clients, want 2", len(built))
	}
	old, current := built[0].client, built[1].client
	if got := current.PowerStatusCalls(); got != 2 {
		t.Errorf("client of the new account used %d times, want 2", got)
	}
	if got := old.CloseCalls(); got != 0 {
		t.Errorf("replaced client closed %d times with an operation in flight, want 0", got)
	}

	done := make(chan error, 1)
	go func() { done <- svc.Close() }()
	for isCached(svc, 1) {
		runtime.Gosched()
	}
	if _, err := running.PowerStatus(ctx); err != nil {
		t.Errorf("PowerStatus() overlapping the account change error: %v", err)
	}
	select {
	case <-done:
		t.Fatal("Close() returned with an operation in flight on the replaced client")
	default:
	}

	running.release()
	if err := <-done; err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if got := old.PowerStatusCalls(); got != 1 {
		t.Errorf("replaced client used %d times, want 1", got)
	}
	for name, client := range map[string]*MockClient{"replaced": old, "current": current} {
		if got := client.CloseCalls(); got != 1 {
			t.Errorf("%s client closed %d times, want 1", name, got)
		}
	}
	svc.cacheMu.Lock()
	defer svc.cacheMu.Unlock()
	if len(svc.replaced) != 0 {
		t.Errorf("%d replaced clients still tracked, want 0", len(svc.replaced))
	}
}

// A client that replaces one being closed by Service.Close must stay cached:
// removing it without closing it would leak its BMC session.
func TestService_Close_KeepsConcurrentReplacement(t *testing.T) {
	ctx := context.Background()
	closing := make(chan struct{})
	release := make(chan struct{})
	// Only the first close is held open. Not a sync.Once: a second closer
	// would wait in it, and a regression would hang instead of failing.
	var held atomic.Bool
	factory := &recordingFactory{onClose: func() {
		if held.CompareAndSwap(false, true) {
			close(closing)
			<-release
		}
	}}
	store := &invalidateStore{configs: map[uint64]*Config{
		1: {Address: "198.51.100.1", Port: 623, Protocol: ProtocolIPMI},
	}}
	svc := newInvalidateService(t, factory, store)
	if _, err := svc.PowerStatus(ctx, 1); err != nil {
		t.Fatalf("PowerStatus() error: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- svc.Close() }()

	// Close is inside the first client's Close: drop the profile and cache a
	// replacement.
	<-closing
	svc.Invalidate(1)
	_, statusErr := svc.PowerStatus(ctx, 1)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if statusErr != nil {
		t.Fatalf("PowerStatus() during Close error: %v", statusErr)
	}

	built := factory.snapshot()
	if len(built) != 2 {
		t.Fatalf("built %d clients, want 2", len(built))
	}
	if !isCached(svc, 1) {
		t.Error("replacement client left the cache without being closed")
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
	for i, b := range built {
		if got := b.client.CloseCalls(); got != 1 {
			t.Errorf("client %d closed %d times, want 1", i, got)
		}
	}
}
