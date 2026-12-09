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
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// ValidTransitions defines the allowed state transitions in the provisioning workflow.
// Each state maps to a slice of valid target states that can be transitioned to.
var ValidTransitions = map[ProvisioningState][]ProvisioningState{
	StateUnknown:         {StateDiscovered, StateFailed},
	StateDiscovered:      {StateBooting, StateQuarantined, StateFailed},
	StateBooting:         {StateInstalling, StateQuarantined, StateFailed},
	StateInstalling:      {StateInstallComplete, StateQuarantined, StateFailed},
	StateInstallComplete: {StateEnrolling, StateQuarantined, StateFailed},
	StateEnrolling:       {StateEnrolled, StateQuarantined, StateFailed},
	StateEnrolled:        {StateAuthorizing, StateQuarantined, StateFailed},
	StateAuthorizing:     {StateAuthorized, StateQuarantined, StateFailed},
	StateAuthorized:      {StateQuarantined, StateFailed},
	StateFailed:          {StateDiscovered, StateQuarantined},
	StateQuarantined:     {StateDiscovered, StateFailed},
}

// deviceEntry wraps DeviceInfo with a version field for CAS operations.
type deviceEntry struct {
	device  *DeviceInfo
	version uint64
	// tenantID is the owning tenant kept on the durable store record.
	tenantID string
}

// StateManager manages device provisioning state with thread-safe operations.
// It provides validated state transitions, event generation, and CAS-based updates.
type StateManager struct {
	devices    sync.Map       // map[string]*deviceEntry (by device ID)
	byMAC      sync.Map       // map[string]string (MAC address string -> device ID)
	byPort     sync.Map       // map[string]string (switch port ID -> device ID)
	handlers   []EventHandler // Registered event handlers
	handlersMu sync.RWMutex   // Protects handlers slice

	// now is the time source for every timestamp the state machine stamps.
	// time.Now in production; tests inject a clock they step by hand (#284).
	now func() time.Time

	// store, when set, is the durable device store the map caches: writes
	// go through it and its version CAS decides state changes (#2424).
	store *deviceStore
}

// NewMemoryStateManager returns a StateManager that keeps its devices in an
// in-process map only: they are lost on restart and not shared across the
// cluster. It is for tests; a running service keeps its devices on the
// durable device store (NewStateManager).
func NewMemoryStateManager() *StateManager {
	return newStateManager(time.Now)
}

// newStateManager creates a state manager that stamps devices and events with
// the time from now, so tests can drive the clock.
func newStateManager(now func() time.Time) *StateManager {
	return &StateManager{
		handlers: make([]EventHandler, 0),
		now:      now,
	}
}

// IsValidTransition checks if a state transition from one state to another is valid.
func IsValidTransition(from, to ProvisioningState) bool {
	allowed, exists := ValidTransitions[from]
	if !exists {
		return false
	}
	for _, state := range allowed {
		if state == to {
			return true
		}
	}
	return false
}

// Register adds a device to the state manager.
// Returns an error if the device has an invalid MAC address or already exists.
func (sm *StateManager) Register(device *DeviceInfo) error {
	if device == nil {
		return ErrInvalidMACAddress{Reason: "device is nil"}
	}

	if len(device.MACAddress) == 0 {
		return ErrInvalidMACAddress{Reason: "MAC address is empty"}
	}

	if device.ID == "" {
		return ErrInvalidMACAddress{Reason: "device ID is empty"}
	}

	macKey := device.MACAddress.String()

	// Check for existing device by MAC address
	if existingID, loaded := sm.byMAC.Load(macKey); loaded {
		return ErrDeviceAlreadyExists{
			DeviceID:   existingID.(string),
			MACAddress: macKey,
		}
	}

	// Check for existing device by ID
	if _, loaded := sm.devices.Load(device.ID); loaded {
		return ErrDeviceAlreadyExists{DeviceID: device.ID}
	}

	// Set timestamps if not already set
	now := sm.now()
	if device.CreatedAt.IsZero() {
		device.CreatedAt = now
	}
	if device.UpdatedAt.IsZero() {
		device.UpdatedAt = now
	}
	if device.StateChangedAt.IsZero() {
		device.StateChangedAt = now
	}

	// Create entry with initial version
	entry := &deviceEntry{
		device:  device,
		version: 1,
	}

	// Store device in both maps
	// Use LoadOrStore to handle potential race conditions
	if _, loaded := sm.devices.LoadOrStore(device.ID, entry); loaded {
		return ErrDeviceAlreadyExists{DeviceID: device.ID}
	}

	if existingID, loaded := sm.byMAC.LoadOrStore(macKey, device.ID); loaded {
		// Clean up the device entry since MAC was already registered
		sm.devices.Delete(device.ID)
		return ErrDeviceAlreadyExists{
			DeviceID:   existingID.(string),
			MACAddress: macKey,
		}
	}

	// A switch port is owned by one device record: policy is applied per
	// port, so a second record on it would change the first one's network.
	if device.PortID != "" {
		if holder, loaded := sm.byPort.LoadOrStore(device.PortID, device.ID); loaded {
			sm.byMAC.Delete(macKey)
			sm.devices.Delete(device.ID)
			return ErrPortInUse{PortID: device.PortID, DeviceID: holder.(string)}
		}
	}

	// Durable: the store's unique MAC claim is cluster-wide, so a MAC
	// registered through another manager is refused here.
	if sm.store != nil {
		entry.tenantID = pxeSystemTenant
		if err := sm.store.Create(context.Background(), recordFromEntry(entry)); err != nil {
			sm.dropCached(device.ID)
			return err
		}
	}

	return nil
}

// DeviceIDByPort returns the ID of the device that holds portID. It reports
// no holder when a store-backed manager cannot read its store; lookupPort
// returns that error.
func (sm *StateManager) DeviceIDByPort(portID string) (string, bool) {
	id, ok, err := sm.lookupPort(portID)
	if err != nil {
		return "", false
	}
	return id, ok
}

// lookupPort returns the ID of the device that holds portID. A
// store-backed manager reads the store and returns its error when the
// read fails; it never answers from the cached port index then.
func (sm *StateManager) lookupPort(portID string) (string, bool, error) {
	if portID == "" {
		return "", false, nil
	}
	if id, ok, stored, err := sm.portStored(portID); stored {
		return id, ok, err
	}
	id, ok := sm.byPort.Load(portID)
	if !ok {
		return "", false, nil
	}
	return id.(string), true, nil
}

// Unregister removes a device from the state manager.
// Returns an error if the device is not found.
func (sm *StateManager) Unregister(deviceID string) error {
	if deviceID == "" {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	entry, err := sm.loadEntry(deviceID)
	if err != nil {
		return err
	}
	macKey := entry.device.MACAddress.String()

	if sm.store != nil {
		var nf ErrDeviceNotFound
		if err := sm.store.Delete(context.Background(), deviceID); err != nil && !errors.As(err, &nf) {
			return err
		}
	}

	// Remove from both maps
	sm.devices.Delete(deviceID)
	sm.byMAC.Delete(macKey)
	if entry.device.PortID != "" {
		sm.byPort.CompareAndDelete(entry.device.PortID, deviceID)
	}

	return nil
}

// Get retrieves a device by its ID.
// Returns a copy of the device to prevent external modification.
func (sm *StateManager) Get(deviceID string) (*DeviceInfo, error) {
	if deviceID == "" {
		return nil, ErrDeviceNotFound{DeviceID: deviceID}
	}
	if dev, stored, err := sm.getStored(func(ctx context.Context) (*PXEDevice, error) {
		return sm.store.Get(ctx, deviceID)
	}, deviceID); stored {
		return dev, err
	}

	entryVal, loaded := sm.devices.Load(deviceID)
	if !loaded {
		return nil, ErrDeviceNotFound{DeviceID: deviceID}
	}

	entry := entryVal.(*deviceEntry)
	return copyDeviceInfo(entry.device), nil
}

// GetByMAC retrieves a device by its MAC address.
// Returns a copy of the device to prevent external modification.
func (sm *StateManager) GetByMAC(mac net.HardwareAddr) (*DeviceInfo, error) {
	if len(mac) == 0 {
		return nil, ErrInvalidMACAddress{Reason: "MAC address is empty"}
	}

	macKey := mac.String()
	var cachedID string
	if id, ok := sm.byMAC.Load(macKey); ok {
		cachedID = id.(string)
	}
	if dev, stored, err := sm.getStored(func(ctx context.Context) (*PXEDevice, error) {
		return sm.store.GetByMAC(ctx, macKey)
	}, cachedID); stored {
		return dev, err
	}

	deviceIDVal, loaded := sm.byMAC.Load(macKey)
	if !loaded {
		return nil, ErrDeviceNotFound{MACAddress: macKey}
	}

	deviceID := deviceIDVal.(string)
	return sm.Get(deviceID)
}

// List returns devices matching the provided filter.
// If filter is nil, all devices are returned. A store-backed manager that
// cannot read its store returns none; ListDevices returns that error.
func (sm *StateManager) List(filter *DeviceFilter) []*DeviceInfo {
	devices, err := sm.ListDevices(filter)
	if err != nil {
		return nil
	}
	return devices
}

// ListDevices returns devices matching the provided filter, as List does,
// and the store's error when a store-backed manager cannot read it: it
// never answers from the cache after a store failure.
func (sm *StateManager) ListDevices(filter *DeviceFilter) ([]*DeviceInfo, error) {
	// sync.Map.Range has no stable order between calls, so the matching
	// devices are collected and sorted by ID before the page bounds are
	// applied: adjacent pages of an unchanged inventory cover each device
	// exactly once.
	// A store-backed manager queries the store's indexes instead; the cache
	// scan below stops at once then.
	matched, stored, err := sm.listStored(filter)
	if err != nil {
		return nil, err
	}
	sm.devices.Range(func(key, value interface{}) bool {
		if stored {
			return false
		}
		entry := value.(*deviceEntry)
		device := entry.device
		if filter != nil && !filter.Matches(device) {
			return true
		}
		if filter != nil && filter.TenantID != "" && entry.tenant() != filter.TenantID {
			return true
		}
		matched = append(matched, device)
		return true
	})
	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })

	if filter != nil && filter.Offset > 0 {
		if filter.Offset >= len(matched) {
			matched = nil
		} else {
			matched = matched[filter.Offset:]
		}
	}
	if filter != nil && filter.Limit > 0 && len(matched) > filter.Limit {
		matched = matched[:filter.Limit]
	}

	var results []*DeviceInfo
	for _, device := range matched {
		results = append(results, copyDeviceInfo(device))
	}
	return results, nil
}

// Transition changes a device's state and emits an event.
// Returns an error if the device is not found or the transition is invalid.
func (sm *StateManager) Transition(deviceID string, newState ProvisioningState, reason string) error {
	return sm.transitionWithVLAN(deviceID, newState, reason, nil)
}

// transitionWithVLAN is Transition that, when vlan is set, records it as the
// device's CurrentVLAN in the same compare-and-swap as the state change, so
// the VLAN the switch now enforces is committed only when the transition is.
// It changes nothing else on the device.
func (sm *StateManager) transitionWithVLAN(deviceID string, newState ProvisioningState, reason string, vlan *uint16) error {
	if deviceID == "" {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	if !newState.IsValid() {
		return ErrInvalidState{
			DeviceID: deviceID,
			State:    string(newState),
			Reason:   "unknown state",
		}
	}

	entry, err := sm.loadEntry(deviceID)
	if err != nil {
		return err
	}
	currentState := entry.device.State

	// Validate the transition
	if !IsValidTransition(currentState, newState) {
		return ErrInvalidStateTransition{
			DeviceID:  deviceID,
			FromState: string(currentState),
			ToState:   string(newState),
			Reason:    "transition not allowed",
		}
	}

	// Update state atomically using CAS pattern
	for {
		currentEntry := entry
		currentVersion := currentEntry.version

		// Create updated device
		now := sm.now()
		updatedDevice := copyDeviceInfo(currentEntry.device)
		updatedDevice.State = newState
		updatedDevice.StateReason = reason
		updatedDevice.UpdatedAt = now
		updatedDevice.StateChangedAt = now
		if vlan != nil {
			updatedDevice.CurrentVLAN = *vlan
		}

		// Record the transition on the device in the same swap as the
		// state change, so GetEvents shows it. Built on every attempt:
		// currentState can change between CAS retries.
		event := sm.createTransitionEvent(deviceID, currentState, newState, reason)
		updatedDevice.Events = append(updatedDevice.Events, event)

		// Create new entry with incremented version
		newEntry := &deviceEntry{
			device:  updatedDevice,
			version: currentVersion + 1,
		}

		// Attempt atomic swap
		swapped, err := sm.swapEntry(deviceID, currentEntry, newEntry)
		if err != nil {
			return err
		}
		if swapped {
			sm.emitEvent(event)
			return nil
		}

		// Reload and retry if CAS failed
		entry, err = sm.loadEntry(deviceID)
		if err != nil {
			return err
		}

		// Re-validate transition with new state
		if entry.device.State != currentState {
			if !IsValidTransition(entry.device.State, newState) {
				return ErrInvalidStateTransition{
					DeviceID:  deviceID,
					FromState: string(entry.device.State),
					ToState:   string(newState),
					Reason:    "transition not allowed after concurrent modification",
				}
			}
			currentState = entry.device.State
		}
	}
}

// UpdateDevice applies an update function to a device using CAS-style semantics.
// The function is called with a copy of the device, and changes are persisted
// only if no concurrent modification occurred.
func (sm *StateManager) UpdateDevice(deviceID string, fn func(*DeviceInfo) error) error {
	if deviceID == "" {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	if fn == nil {
		return ErrInvalidConfiguration{Field: "update function", Reason: "function is nil"}
	}

	const maxRetries = 10

	for attempt := 0; attempt < maxRetries; attempt++ {
		entry, err := sm.loadEntry(deviceID)
		if err != nil {
			return err
		}
		currentVersion := entry.version

		// Create a copy for the update function
		updatedDevice := copyDeviceInfo(entry.device)

		// Apply the update function
		if err := fn(updatedDevice); err != nil {
			return err
		}

		// Update timestamp
		updatedDevice.UpdatedAt = sm.now()

		// Create new entry with incremented version
		newEntry := &deviceEntry{
			device:  updatedDevice,
			version: currentVersion + 1,
		}

		// Attempt atomic swap
		swapped, err := sm.swapEntry(deviceID, entry, newEntry)
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
		// CAS failed, retry
	}

	return ErrMaxRetriesExceeded{
		Operation:  "UpdateDevice",
		MaxRetries: maxRetries,
		Reason:     "concurrent modification prevented update",
	}
}

// RegisterEventHandler adds an event handler to receive provisioning events.
func (sm *StateManager) RegisterEventHandler(handler EventHandler) {
	if handler == nil {
		return
	}

	sm.handlersMu.Lock()
	sm.handlers = append(sm.handlers, handler)
	sm.handlersMu.Unlock()
}

// emitEvent notifies all registered handlers of an event.
// Each handler is invoked in its own goroutine to prevent blocking.
func (sm *StateManager) emitEvent(event *ProvisioningEvent) {
	if event == nil {
		return
	}

	sm.handlersMu.RLock()
	handlers := make([]EventHandler, len(sm.handlers))
	copy(handlers, sm.handlers)
	sm.handlersMu.RUnlock()

	// Each handler gets its own deep copy: event is the record stored in the
	// device's history, and a handler annotating its copy must not change
	// what GetEvents returns or race with a reader of the history.
	ctx := context.Background()
	for _, handler := range handlers {
		go handler.OnEvent(ctx, copyEvent(event))
	}
}

// copyEvent returns a deep copy of event, Details included.
func copyEvent(event *ProvisioningEvent) *ProvisioningEvent {
	if event == nil {
		return nil
	}
	eventCopy := *event
	if event.Details != nil {
		eventCopy.Details = make(map[string]string, len(event.Details))
		for k, v := range event.Details {
			eventCopy.Details[k] = v
		}
	}
	return &eventCopy
}

// Count returns the total number of devices being tracked.
func (sm *StateManager) Count() int {
	// A store-backed manager counts the devices on the shared store, and
	// none when it cannot read it (never the cache).
	if matched, stored, err := sm.listStored(nil); stored {
		if err != nil {
			return 0
		}
		return len(matched)
	}
	var count int64
	sm.devices.Range(func(key, value interface{}) bool {
		atomic.AddInt64(&count, 1)
		return true
	})
	return int(atomic.LoadInt64(&count))
}

// CountByState returns the number of devices in a specific provisioning state.
func (sm *StateManager) CountByState(state ProvisioningState) int {
	// A store-backed manager counts through the store's state index, and
	// none when it cannot read it (never the cache).
	if matched, stored, err := sm.listStored(&DeviceFilter{State: state}); stored {
		if err != nil {
			return 0
		}
		return len(matched)
	}
	var count int64
	sm.devices.Range(func(key, value interface{}) bool {
		entry := value.(*deviceEntry)
		if entry.device.State == state {
			atomic.AddInt64(&count, 1)
		}
		return true
	})
	return int(atomic.LoadInt64(&count))
}

// createTransitionEvent creates a ProvisioningEvent for a state transition.
func (sm *StateManager) createTransitionEvent(deviceID string, fromState, toState ProvisioningState, reason string) *ProvisioningEvent {
	eventType := stateToEventType(toState)
	// Registration records the one discovery (from unknown); a device that
	// re-enters discovered from a known state is being retried.
	if toState == StateDiscovered && fromState != StateUnknown && fromState != "" {
		eventType = EventRetry
	}

	event := &ProvisioningEvent{
		ID:        uuid.New().String(),
		DeviceID:  deviceID,
		Timestamp: sm.now(),
		EventType: eventType,
		FromState: fromState,
		ToState:   toState,
		Details:   make(map[string]string),
	}

	if reason != "" {
		event.Details["reason"] = reason
	}

	// Set error field for failure states
	if toState == StateFailed || toState == StateQuarantined {
		event.Error = reason
	}

	return event
}

// stateToEventType maps a provisioning state to the corresponding event type.
func stateToEventType(state ProvisioningState) ProvisioningEventType {
	switch state {
	case StateDiscovered:
		return EventDeviceDiscovered
	case StateBooting:
		return EventPXEBootStarted
	case StateInstalling:
		return EventInstallStarted
	case StateInstallComplete:
		return EventInstallCompleted
	case StateEnrolling:
		return EventEnrollmentStarted
	case StateEnrolled:
		return EventEnrollmentCompleted
	case StateAuthorizing:
		return EventAuthorizationStarted
	case StateAuthorized:
		return EventAuthorizationCompleted
	case StateQuarantined:
		return EventQuarantined
	case StateFailed:
		return EventFailed
	default:
		return EventDeviceDiscovered
	}
}

// copyDeviceInfo creates a deep copy of a DeviceInfo struct.
func copyDeviceInfo(src *DeviceInfo) *DeviceInfo {
	if src == nil {
		return nil
	}

	dst := &DeviceInfo{
		ID:                src.ID,
		PortID:            src.PortID,
		State:             src.State,
		StateReason:       src.StateReason,
		Profile:           src.Profile, // Shallow copy - profiles should be immutable
		CertificateSerial: src.CertificateSerial,
		CurrentVLAN:       src.CurrentVLAN,
		TargetVLAN:        src.TargetVLAN,
		CreatedAt:         src.CreatedAt,
		UpdatedAt:         src.UpdatedAt,
		StateChangedAt:    src.StateChangedAt,
		RetryCount:        src.RetryCount,
	}

	// Copy MAC address
	if len(src.MACAddress) > 0 {
		dst.MACAddress = make(net.HardwareAddr, len(src.MACAddress))
		copy(dst.MACAddress, src.MACAddress)
	}

	// Copy events slice
	if len(src.Events) > 0 {
		dst.Events = make([]*ProvisioningEvent, len(src.Events))
		for i, event := range src.Events {
			dst.Events[i] = copyEvent(event)
		}
	}

	return dst
}
