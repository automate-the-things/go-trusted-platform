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
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
)

// TestQEMUOrchestrator_AttachNetwork_NoOVSClient tests AttachNetwork without OVS client
func TestQEMUOrchestrator_AttachNetwork_NoOVSClient(t *testing.T) {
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

	// AttachNetwork should fail without OVS client
	err = orch.AttachNetwork(ctx, instance.ID, "test-port")
	if err == nil {
		t.Error("Expected error when OVS client not available")
	}
}

// TestQEMUOrchestrator_AttachNetwork_AlreadyAttached tests AttachNetwork when already attached
func TestQEMUOrchestrator_AttachNetwork_AlreadyAttached(t *testing.T) {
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

	// Manually set network as attached
	orch.mu.Lock()
	if qemuInst, exists := orch.instances[instance.ID]; exists {
		qemuInst.networkAttached = true
	}
	orch.mu.Unlock()

	// AttachNetwork should fail because network already attached
	err = orch.AttachNetwork(ctx, instance.ID, "test-port")
	if err == nil {
		t.Error("Expected error when network already attached")
	}
}

// TestQEMUOrchestrator_DetachNetwork_NoNetworkAttached tests DetachNetwork when no network is attached
func TestQEMUOrchestrator_DetachNetwork_NoNetworkAttached(t *testing.T) {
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

	// DetachNetwork should fail because no network is attached
	err = orch.DetachNetwork(ctx, instance.ID, "test-port")
	if err == nil {
		t.Error("Expected error when no network is attached")
	}
}

// TestQEMUOrchestrator_ActivateInstance_NoNetwork tests ActivateInstance without network
func TestQEMUOrchestrator_ActivateInstance_NoNetwork(t *testing.T) {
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

	portPolicy := &policy.PortPolicy{
		TenantID: "tenant1",
		VLAN:     100,
	}

	// ActivateInstance should fail without network
	err = orch.ActivateInstance(ctx, instance.ID, portPolicy)
	if err == nil {
		t.Error("Expected error when no network is attached")
	}
}

// TestQEMUOrchestrator_DetachNetwork_WithPortAuth tests DetachNetwork with port authentication
func TestQEMUOrchestrator_DetachNetwork_WithPortAuth(t *testing.T) {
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

	// Manually set network attached with port auth info
	orch.mu.Lock()
	if qemuInst, exists := orch.instances[instance.ID]; exists {
		qemuInst.networkAttached = true
		qemuInst.primaryPortName = "test-port"
		qemuInst.primaryBridgeName = "br-int"
		qemuInst.instance.NetworkAttachments = []NetworkAttachment{
			{
				PortName:   "test-port",
				BridgeName: "br-int",
				AttachedAt: time.Now(),
			},
		}
	}
	orch.instanceToPort[instance.ID] = "test-port"
	orch.mu.Unlock()

	// DetachNetwork should succeed and clean up port auth
	err = orch.DetachNetwork(ctx, instance.ID, "test-port")
	if err != nil {
		t.Fatalf("Failed to detach network: %v", err)
	}

	// Verify network is detached
	orch.mu.RLock()
	qemuInst := orch.instances[instance.ID]
	attached := qemuInst.networkAttached
	orch.mu.RUnlock()

	if attached {
		t.Error("Expected network to be detached")
	}
}
