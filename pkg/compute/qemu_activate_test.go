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
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
)

// The tests of this file check when an instance can be activated.

// TestQEMUOrchestrator_ActivateInstance tests the ActivateInstance method
func TestQEMUOrchestrator_ActivateInstance(t *testing.T) {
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

	t.Run("ActivateInstance with empty instance ID", func(t *testing.T) {
		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err := orch.ActivateInstance(ctx, "", portPolicy)
		if err != ErrInvalidInstanceID {
			t.Errorf("Expected ErrInvalidInstanceID, got %v", err)
		}
	})

	t.Run("ActivateInstance with nil policy", func(t *testing.T) {
		err := orch.ActivateInstance(ctx, "test-instance", nil)
		if err == nil {
			t.Error("Expected error for nil port policy")
		}
	})

	t.Run("ActivateInstance with non-existent instance", func(t *testing.T) {
		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err := orch.ActivateInstance(ctx, "non-existent", portPolicy)
		if err != ErrInstanceNotFound {
			t.Errorf("Expected ErrInstanceNotFound, got %v", err)
		}
	})

	t.Run("ActivateInstance without port auth enabled", func(t *testing.T) {
		// Create orchestrator without port auth
		noAuthConfig := DefaultOrchestratorConfig(ComputeTypeVM)
		noAuthConfig.WorkDir = t.TempDir()
		noAuthConfig.PortAuthEnabled = false

		noAuthOrch, err := newFakeHostOrchestrator(t, noAuthConfig, logger)
		if err != nil {
			t.Fatalf("Failed to create orchestrator: %v", err)
		}
		defer noAuthOrch.Close()

		instance, err := noAuthOrch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}

		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err = noAuthOrch.ActivateInstance(ctx, instance.ID, portPolicy)
		if err == nil {
			t.Error("Expected error when port auth not enabled")
		}
	})

	t.Run("ActivateInstance without network attached", func(t *testing.T) {
		instance, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}
		defer orch.Delete(ctx, instance.ID)

		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err = orch.ActivateInstance(ctx, instance.ID, portPolicy)
		if err == nil {
			t.Error("Expected error when no network attached")
		}
	})

	t.Run("ActivateInstance with network attached but no port mapping", func(t *testing.T) {
		instance, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}
		defer orch.Delete(ctx, instance.ID)

		// Set network attached but no port mapping
		orch.mu.Lock()
		if qemuInst, exists := orch.instances[instance.ID]; exists {
			qemuInst.networkAttached = true
		}
		orch.mu.Unlock()

		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err = orch.ActivateInstance(ctx, instance.ID, portPolicy)
		if err == nil {
			t.Error("Expected error when no port mapping exists")
		}
	})

	t.Run("ActivateInstance with network and port mapping", func(t *testing.T) {
		instance, err := orch.Create(ctx, profile)
		if err != nil {
			t.Fatalf("Failed to create instance: %v", err)
		}
		defer orch.Delete(ctx, instance.ID)

		// Set network attached with port mapping
		orch.mu.Lock()
		if qemuInst, exists := orch.instances[instance.ID]; exists {
			qemuInst.networkAttached = true
			qemuInst.primaryPortName = "test-port"
			qemuInst.primaryBridgeName = "br-int"
		}
		orch.instanceToPort[instance.ID] = "test-port"
		orch.mu.Unlock()

		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err = orch.ActivateInstance(ctx, instance.ID, portPolicy)
		if err != nil {
			t.Fatalf("Failed to activate instance: %v", err)
		}

		// Verify metadata was updated
		updated, _ := orch.Get(ctx, instance.ID)
		if updated.Metadata["port_state"] != "authorized" {
			t.Errorf("Expected port_state=authorized, got %s", updated.Metadata["port_state"])
		}
		if updated.Metadata["vlan"] != "100" {
			t.Errorf("Expected vlan=100, got %s", updated.Metadata["vlan"])
		}
	})
}
