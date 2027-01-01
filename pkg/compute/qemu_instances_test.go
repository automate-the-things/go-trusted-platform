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
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// The tests of this file check how the QEMU orchestrator creates, lists, starts,
// stops and deletes instances, and the instance IDs it generates.

// TestGenerateInstanceID tests the uniqueness and format of generated instance IDs
func TestGenerateInstanceID(t *testing.T) {
	t.Run("generates valid hex ID", func(t *testing.T) {
		id := generateInstanceID()

		if id == "" {
			t.Error("generateInstanceID() returned empty string")
		}

		// Should be 32 hex characters (16 bytes * 2)
		if len(id) != 32 {
			t.Errorf("generateInstanceID() returned ID of length %d, expected 32", len(id))
		}

		// Verify it's valid hex
		for _, c := range id {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				t.Errorf("generateInstanceID() returned non-hex character: %c", c)
			}
		}
	})

	t.Run("generates unique IDs", func(t *testing.T) {
		ids := make(map[string]bool)
		numIterations := 1000

		for i := 0; i < numIterations; i++ {
			id := generateInstanceID()
			if ids[id] {
				t.Errorf("generateInstanceID() generated duplicate ID: %s", id)
			}
			ids[id] = true
		}
	})

	t.Run("concurrent generation produces unique IDs", func(t *testing.T) {
		var mu sync.Mutex
		ids := make(map[string]bool)
		numGoroutines := 10
		numPerGoroutine := 100

		var wg sync.WaitGroup
		wg.Add(numGoroutines)

		for i := 0; i < numGoroutines; i++ {
			go func() {
				defer wg.Done()
				for j := 0; j < numPerGoroutine; j++ {
					id := generateInstanceID()
					mu.Lock()
					if ids[id] {
						t.Errorf("generateInstanceID() generated duplicate ID in concurrent test: %s", id)
					}
					ids[id] = true
					mu.Unlock()
				}
			}()
		}

		wg.Wait()

		expectedCount := numGoroutines * numPerGoroutine
		if len(ids) != expectedCount {
			t.Errorf("Expected %d unique IDs, got %d", expectedCount, len(ids))
		}
	})
}

// TestQEMUOrchestrator_Stop_EdgeCases tests Stop method edge cases
func TestQEMUOrchestrator_Stop_EdgeCases(t *testing.T) {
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

	t.Run("Stop with empty instance ID", func(t *testing.T) {
		err := orch.Stop(ctx, "")
		if err != ErrInvalidInstanceID {
			t.Errorf("Expected ErrInvalidInstanceID, got %v", err)
		}
	})

	t.Run("Stop non-existent instance", func(t *testing.T) {
		err := orch.Stop(ctx, "non-existent")
		if err != ErrInstanceNotFound {
			t.Errorf("Expected ErrInstanceNotFound, got %v", err)
		}
	})
}

// TestQEMUOrchestrator_Wait_EdgeCases tests Wait method edge cases
func TestQEMUOrchestrator_Wait_EdgeCases(t *testing.T) {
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

	t.Run("Wait with empty instance ID", func(t *testing.T) {
		err := orch.Wait(ctx, "")
		if err != ErrInvalidInstanceID {
			t.Errorf("Expected ErrInvalidInstanceID, got %v", err)
		}
	})
}

// TestQEMUOrchestrator_Delete_EdgeCases tests Delete method edge cases
func TestQEMUOrchestrator_Delete_EdgeCases(t *testing.T) {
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

	t.Run("Delete instance with port auth info", func(t *testing.T) {
		instance, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}

		// Manually set port info to simulate network attached state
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

		// Verify port mapping is cleaned up
		orch.mu.RLock()
		_, exists := orch.instanceToPort[instance.ID]
		orch.mu.RUnlock()
		if exists {
			t.Error("Expected instanceToPort mapping to be cleaned up")
		}
	})
}

// TestQEMUOrchestrator_Close_WithRunningInstances tests Close with running VMs
func TestQEMUOrchestrator_Close_WithRunningInstances(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}

	profile := &entities.DeviceProfile{
		ID:   1,
		Name: "test-profile",
	}

	ctx := context.Background()

	// Create multiple instances
	for i := 0; i < 3; i++ {
		_, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}
	}

	// Close should not error
	err = orch.Close()
	if err != nil {
		t.Errorf("Close() error = %v", err)
	}
}

// TestQEMUOrchestrator_List_WithFilters tests List with various filter combinations
func TestQEMUOrchestrator_List_WithFilters(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir
	config.MaxInstances = 10

	logger := logging.NewLogger(slog.LevelDebug, nil)
	orch, err := newFakeHostOrchestrator(t, config, logger)
	if err != nil {
		t.Fatalf("Failed to create orchestrator: %v", err)
	}
	defer orch.Close()

	ctx := context.Background()

	// Create instances
	profiles := []*entities.DeviceProfile{
		{ID: 1, Name: "vm-alpha"},
		{ID: 2, Name: "vm-beta"},
		{ID: 3, Name: "vm-gamma"},
	}

	for _, profile := range profiles {
		_, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}
	}

	t.Run("Filter by name", func(t *testing.T) {
		filter := &InstanceFilter{Name: "vm-alpha"}
		instances, err := orch.List(ctx, filter)
		if err != nil {
			t.Fatalf("Failed to list instances: %v", err)
		}
		if len(instances) != 1 {
			t.Errorf("Expected 1 instance, got %d", len(instances))
		}
		if len(instances) > 0 && instances[0].Name != "vm-alpha" {
			t.Errorf("Expected vm-alpha, got %s", instances[0].Name)
		}
	})

	t.Run("Filter by profile ID", func(t *testing.T) {
		profileID := uint64(2)
		filter := &InstanceFilter{ProfileID: &profileID}
		instances, err := orch.List(ctx, filter)
		if err != nil {
			t.Fatalf("Failed to list instances: %v", err)
		}
		if len(instances) != 1 {
			t.Errorf("Expected 1 instance, got %d", len(instances))
		}
	})

	t.Run("Filter with no matches", func(t *testing.T) {
		filter := &InstanceFilter{Name: "non-existent"}
		instances, err := orch.List(ctx, filter)
		if err != nil {
			t.Fatalf("Failed to list instances: %v", err)
		}
		if len(instances) != 0 {
			t.Errorf("Expected 0 instances, got %d", len(instances))
		}
	})

	t.Run("Combined filters", func(t *testing.T) {
		stoppedState := StateStopped
		vmType := ComputeTypeVM
		filter := &InstanceFilter{
			Type:  &vmType,
			State: &stoppedState,
		}
		instances, err := orch.List(ctx, filter)
		if err != nil {
			t.Fatalf("Failed to list instances: %v", err)
		}
		if len(instances) != 3 {
			t.Errorf("Expected 3 instances, got %d", len(instances))
		}
	})
}

// TestNewQEMUOrchestrator_NilLogger tests creating orchestrator with nil logger
func TestNewQEMUOrchestrator_NilLogger(t *testing.T) {
	tmpDir := t.TempDir()

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = tmpDir

	// Pass nil logger
	orch, err := newFakeHostOrchestrator(t, config, nil)
	if err != nil {
		t.Fatalf("Failed to create orchestrator with nil logger: %v", err)
	}
	defer orch.Close()

	// Should have default logger
	if orch.logger == nil {
		t.Error("Expected default logger to be set")
	}
}

// TestQEMUOrchestrator_Create_WithProfile tests Create with profile configuration
func TestQEMUOrchestrator_Create_WithProfile(t *testing.T) {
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

	t.Run("Create with PlatformdConfig set", func(t *testing.T) {
		profile := &entities.DeviceProfile{
			ID:   1,
			Name: "test-profile",
			PlatformdConfig: &entities.PlatformdConfigRef{
				ConfigName: "test-config",
				ConfigPath: "/path/to/config",
				Version:    "1.0.0",
			},
		}

		instance, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}

		if instance.Profile.PlatformdConfig == nil {
			t.Error("Expected PlatformdConfig to be preserved")
		}
	})
}

// TestQEMUOrchestrator_Start_EdgeCases tests Start method edge cases
func TestQEMUOrchestrator_Start_EdgeCases(t *testing.T) {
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

	t.Run("Start with empty instance ID", func(t *testing.T) {
		err := orch.Start(ctx, "")
		if err != ErrInvalidInstanceID {
			t.Errorf("Expected ErrInvalidInstanceID, got %v", err)
		}
	})

	t.Run("Start non-existent instance", func(t *testing.T) {
		err := orch.Start(ctx, "non-existent")
		if err != ErrInstanceNotFound {
			t.Errorf("Expected ErrInstanceNotFound, got %v", err)
		}
	})
}
