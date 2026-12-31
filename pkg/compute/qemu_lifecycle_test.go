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
	"context"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// TestQEMUOrchestrator_Start_AlreadyRunning tests Start when instance is already running
func TestQEMUOrchestrator_Start_AlreadyRunning(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	profile := &entities.DeviceProfile{
		ID:   1,
		Name: "test-profile",
	}

	ctx := context.Background()

	instance, err := orch.Create(ctx, profile)
	if err != nil {
		t.Fatalf("Failed to create instance: %v", err)
	}

	// Manually set state to running to simulate already running instance
	orch.lifecycle.states[instance.ID] = StateRunning

	err = orch.Start(ctx, instance.ID)
	if err != ErrInstanceAlreadyRunning {
		t.Errorf("Expected ErrInstanceAlreadyRunning, got %v", err)
	}
}

// TestQEMUOrchestrator_Start_InvalidState tests Start from invalid state
func TestQEMUOrchestrator_Start_InvalidState(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	profile := &entities.DeviceProfile{
		ID:   1,
		Name: "test-profile",
	}

	ctx := context.Background()

	instance, err := orch.Create(ctx, profile)
	if err != nil {
		t.Fatalf("Failed to create instance: %v", err)
	}

	// Manually set state to starting (invalid for starting again)
	orch.lifecycle.states[instance.ID] = StateStarting

	err = orch.Start(ctx, instance.ID)
	if err == nil {
		t.Error("Expected error when starting from invalid state")
	}
}

// TestQEMUOrchestrator_Stop_AlreadyStopped tests Stop when instance is already stopped
func TestQEMUOrchestrator_Stop_AlreadyStopped(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	profile := &entities.DeviceProfile{
		ID:   1,
		Name: "test-profile",
	}

	ctx := context.Background()

	instance, err := orch.Create(ctx, profile)
	if err != nil {
		t.Fatalf("Failed to create instance: %v", err)
	}

	// Instance is already stopped from creation
	err = orch.Stop(ctx, instance.ID)
	if err != ErrInstanceNotRunning {
		t.Errorf("Expected ErrInstanceNotRunning, got %v", err)
	}
}

// TestQEMUOrchestrator_Delete_WithSWTPM tests Delete with swtpm configured
func TestQEMUOrchestrator_Delete_WithSWTPM(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	profile := &entities.DeviceProfile{
		ID:   1,
		Name: "test-profile",
	}

	ctx := context.Background()

	instance, err := orch.Create(ctx, profile)
	if err != nil {
		t.Fatalf("Failed to create instance: %v", err)
	}

	// Delete should succeed and clean up TPM
	err = orch.Delete(ctx, instance.ID)
	if err != nil {
		t.Fatalf("Failed to delete instance: %v", err)
	}

	// Verify instance is deleted
	_, err = orch.Get(ctx, instance.ID)
	if err != ErrInstanceNotFound {
		t.Errorf("Expected ErrInstanceNotFound, got %v", err)
	}
}

// TestQEMUOrchestrator_Close_MultipleInstances tests Close with multiple stopped instances
func TestQEMUOrchestrator_Close_MultipleInstances(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir
	config.MaxInstances = 10

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}

	ctx := context.Background()

	// Create multiple instances
	for i := 0; i < 5; i++ {
		profile := &entities.DeviceProfile{
			ID:   uint64(i + 1),
			Name: "test-profile",
		}
		_, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance %d: %v", i, err)
		}
	}

	// Close should succeed
	err = orch.Close()
	if err != nil {
		t.Errorf("Close() error = %v", err)
	}
}

// TestQEMUOrchestrator_Wait_EmptyID tests Wait with empty instance ID
func TestQEMUOrchestrator_Wait_EmptyID(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	ctx := context.Background()

	err = orch.Wait(ctx, "")
	if err != ErrInvalidInstanceID {
		t.Errorf("Expected ErrInvalidInstanceID, got %v", err)
	}
}

// TestQEMUOrchestrator_Wait_NotFound tests Wait with non-existent instance
func TestQEMUOrchestrator_Wait_NotFound(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	ctx := context.Background()

	err = orch.Wait(ctx, "non-existent")
	if err != ErrInstanceNotFound {
		t.Errorf("Expected ErrInstanceNotFound, got %v", err)
	}
}

// TestQEMUOrchestrator_Delete_WithPortAuth tests Delete with port authentication enabled
func TestQEMUOrchestrator_Delete_WithPortAuth(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir
	config.PortAuthEnabled = true
	config.PolicyEngine = newMockPolicyEngine()

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	profile := &entities.DeviceProfile{
		ID:   1,
		Name: "test-profile",
	}

	ctx := context.Background()

	instance, err := orch.Create(ctx, profile)
	if err != nil {
		t.Fatalf("Failed to create instance: %v", err)
	}

	// Set port auth info
	orch.mu.Lock()
	if qemuInst, exists := orch.instances[instance.ID]; exists {
		qemuInst.primaryPortName = "test-port"
		qemuInst.primaryBridgeName = "br-int"
	}
	orch.instanceToPort[instance.ID] = "test-port"
	orch.mu.Unlock()

	// Delete should clean up port auth
	err = orch.Delete(ctx, instance.ID)
	if err != nil {
		t.Fatalf("Failed to delete instance: %v", err)
	}

	// Verify instance is deleted
	_, err = orch.Get(ctx, instance.ID)
	if err != ErrInstanceNotFound {
		t.Errorf("Expected ErrInstanceNotFound, got %v", err)
	}

	// Verify port mapping is removed
	orch.mu.RLock()
	_, exists := orch.instanceToPort[instance.ID]
	orch.mu.RUnlock()
	if exists {
		t.Error("Expected port mapping to be removed")
	}
}
