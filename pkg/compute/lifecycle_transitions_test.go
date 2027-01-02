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

package compute

import (
	"testing"
)

// The tests of this file check the lifecycle manager with an empty instance ID,
// with a transition that is not allowed and with an unknown state.

// TestLifecycleManager_GetStateTimestamp_EmptyID tests GetStateTimestamp with empty ID
func TestLifecycleManager_GetStateTimestamp_EmptyID(t *testing.T) {
	lm := NewLifecycleManager()

	_, err := lm.GetStateTimestamp("")
	if err != ErrInvalidInstanceID {
		t.Errorf("Expected ErrInvalidInstanceID, got %v", err)
	}
}

// TestLifecycleManager_StateTransition_InvalidState tests transition with invalid state
func TestLifecycleManager_StateTransition_InvalidState(t *testing.T) {
	lm := NewLifecycleManager()
	instanceID := "test-instance"

	// Set initial state
	err := lm.SetState(instanceID, StateCreating)
	if err != nil {
		t.Fatalf("Failed to set initial state: %v", err)
	}

	// Try invalid transition (Creating -> Running is not valid)
	err = lm.SetState(instanceID, StateRunning)
	if err == nil {
		t.Error("Expected error for invalid state transition")
	}
}

// TestInstanceState_CanTransitionTo_UnknownState tests transitions from unknown state
func TestInstanceState_CanTransitionTo_UnknownState(t *testing.T) {
	// Test invalid state value
	invalidState := InstanceState("totally-invalid")

	// Invalid state should not be able to transition
	if invalidState.CanTransitionTo(StateCreating) {
		t.Error("Invalid state should not be able to transition")
	}
}
