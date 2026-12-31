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

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
)

// The tests of this file check that the port authorization calls refuse bad
// arguments.

// TestSetProvisioningState_ErrorCases tests the error cases
func TestSetProvisioningState_ErrorCases(t *testing.T) {
	t.Run("empty port ID", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "",
			BridgeName:   "br-int",
			PolicyEngine: newMockPolicyEngine(),
		}

		err := SetProvisioningState(config)
		if err == nil {
			t.Error("Expected error for empty port ID")
		}
	})

	t.Run("nil policy engine", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "test-port",
			BridgeName:   "br-int",
			PolicyEngine: nil,
		}

		err := SetProvisioningState(config)
		if err == nil {
			t.Error("Expected error for nil policy engine")
		}
	})
}

// TestActivatePort_ErrorCases tests the error cases
func TestActivatePort_ErrorCases(t *testing.T) {
	t.Run("empty port ID", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "",
			BridgeName:   "br-int",
			PolicyEngine: newMockPolicyEngine(),
		}
		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err := ActivatePort(config, portPolicy)
		if err == nil {
			t.Error("Expected error for empty port ID")
		}
	})

	t.Run("nil policy engine", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "test-port",
			BridgeName:   "br-int",
			PolicyEngine: nil,
		}
		portPolicy := &policy.PortPolicy{
			TenantID: "tenant1",
			VLAN:     100,
		}

		err := ActivatePort(config, portPolicy)
		if err == nil {
			t.Error("Expected error for nil policy engine")
		}
	})
}

// TestGetPortState_ErrorCases tests the error cases
func TestGetPortState_ErrorCases(t *testing.T) {
	t.Run("empty port ID", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "",
			BridgeName:   "br-int",
			PolicyEngine: newMockPolicyEngine(),
		}

		_, err := GetPortState(config)
		if err == nil {
			t.Error("Expected error for empty port ID")
		}
	})

	t.Run("nil policy engine", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "test-port",
			BridgeName:   "br-int",
			PolicyEngine: nil,
		}

		_, err := GetPortState(config)
		if err == nil {
			t.Error("Expected error for nil policy engine")
		}
	})
}

// TestRemovePortAuth_ErrorCases tests the error cases
func TestRemovePortAuth_ErrorCases(t *testing.T) {
	t.Run("empty port ID", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "",
			BridgeName:   "br-int",
			PolicyEngine: newMockPolicyEngine(),
		}

		err := RemovePortAuth(config)
		if err == nil {
			t.Error("Expected error for empty port ID")
		}
	})

	t.Run("nil policy engine", func(t *testing.T) {
		config := &PortAuthConfig{
			PortID:       "test-port",
			BridgeName:   "br-int",
			PolicyEngine: nil,
		}

		err := RemovePortAuth(config)
		if err == nil {
			t.Error("Expected error for nil policy engine")
		}
	})
}
