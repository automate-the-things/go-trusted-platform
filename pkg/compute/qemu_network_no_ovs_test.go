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
)

// The tests of this file attach and detach a network on a host without Open
// vSwitch.

// TestQEMUOrchestrator_AttachNetwork_EdgeCases tests AttachNetwork edge cases
func TestQEMUOrchestrator_AttachNetwork_EdgeCases(t *testing.T) {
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

	t.Run("AttachNetwork without OVS client", func(t *testing.T) {
		// OVS client is nil by default in tests (no OVS running)
		err := orch.AttachNetwork(ctx, instance.ID, "test-port")
		if err == nil {
			t.Error("Expected error when OVS client not available")
		}
	})
}

// TestQEMUOrchestrator_DetachNetwork_EdgeCases tests DetachNetwork edge cases
func TestQEMUOrchestrator_DetachNetwork_EdgeCases(t *testing.T) {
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

	t.Run("DetachNetwork when network is attached", func(t *testing.T) {
		// Manually set network attached state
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

		// Detach should succeed (even without OVS network object)
		err = orch.DetachNetwork(ctx, instance.ID, "test-port")
		if err != nil {
			t.Fatalf("Failed to detach network: %v", err)
		}

		// Verify state is updated
		orch.mu.RLock()
		qemuInst := orch.instances[instance.ID]
		networkAttached := qemuInst.networkAttached
		orch.mu.RUnlock()

		if networkAttached {
			t.Error("Expected networkAttached to be false after detach")
		}
	})
}
