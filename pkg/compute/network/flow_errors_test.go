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

package network

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file drive the flow manager with a cancelled context, after
// Close, and over a flow controller that refuses a call.

func TestFlowManager_InstallProductionRules_ContextCancellation(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()

	err = manager.InstallProductionRules(cancelCtx, "eth0", 100)
	assert.Error(t, err)
	assert.IsType(t, ErrContextCanceled{}, err)
}

func TestFlowManager_InstallProductionRules_ClosedService(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	err = manager.Close()
	require.NoError(t, err)

	err = manager.InstallProductionRules(ctx, "eth0", 100)
	assert.Error(t, err)
	assert.IsType(t, ErrServiceNotInitialized{}, err)
}

func TestFlowManager_InstallQuarantineRules_ClosedService(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	err = manager.Close()
	require.NoError(t, err)

	err = manager.InstallQuarantineRules(ctx, "eth0", 1)
	assert.Error(t, err)
	assert.IsType(t, ErrServiceNotInitialized{}, err)
}

func TestFlowManager_GetRules_ContextCancellation(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()

	rules, err := manager.GetRules(cancelCtx, "eth0")
	assert.Error(t, err)
	assert.Nil(t, rules)
	assert.IsType(t, ErrContextCanceled{}, err)
}

func TestFlowManager_InstallRule_ClosedService(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	err = manager.Close()
	require.NoError(t, err)

	rule := &FlowRule{ID: "rule-1", PortID: "eth0", Type: FlowRuleTypeDrop}
	err = manager.InstallRule(ctx, rule)
	assert.Error(t, err)
	assert.IsType(t, ErrServiceNotInitialized{}, err)
}

func TestFlowManager_InstallRule_ContextCancellation(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()

	rule := &FlowRule{ID: "rule-1", PortID: "eth0", Type: FlowRuleTypeDrop}
	err = manager.InstallRule(cancelCtx, rule)
	assert.Error(t, err)
	assert.IsType(t, ErrContextCanceled{}, err)
}

func TestFlowManager_RemoveRule_ContextCancellation(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()

	err = manager.RemoveRule(cancelCtx, "rule-1")
	assert.Error(t, err)
	assert.IsType(t, ErrContextCanceled{}, err)
}

func TestFlowManager_RemoveRules_ContextCancellation(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()

	err = manager.RemoveRules(cancelCtx, "eth0")
	assert.Error(t, err)
	assert.IsType(t, ErrContextCanceled{}, err)
}

func TestFlowManager_TransitionVLAN_ClosedService(t *testing.T) {
	ctx := context.Background()

	manager := NewFlowManager()
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	err = manager.Close()
	require.NoError(t, err)

	err = manager.TransitionVLAN(ctx, "eth0", 1, 100)
	assert.Error(t, err)
	assert.IsType(t, ErrServiceNotInitialized{}, err)
}

func TestFlowManager_RemoveRules_WithControllerErrors(t *testing.T) {
	ctx := context.Background()

	controller := &mockFlowControllerWithDeleteError{}
	manager := NewFlowManager(
		WithFlowController(controller),
	)
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	// Install some rules first
	err = manager.InstallQuarantineRules(ctx, "eth0", 1)
	require.NoError(t, err)

	// Set controller to fail on delete
	controller.shouldFail = true

	// RemoveRules should return error when some rules fail to delete
	err = manager.RemoveRules(ctx, "eth0")
	assert.Error(t, err)
	assert.IsType(t, ErrFlowRule{}, err)
}

func TestFlowManager_TransitionVLAN_InstallFailure(t *testing.T) {
	ctx := context.Background()

	controller := &mockFlowControllerWithAddError{shouldFail: true}
	manager := NewFlowManager(
		WithFlowController(controller),
	)
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	// TransitionVLAN should return error when install fails
	err = manager.TransitionVLAN(ctx, "eth0", 1, 100)
	assert.Error(t, err)
	assert.IsType(t, ErrVLANFailed{}, err)
}

func TestFlowManager_RemoveRule_WithControllerError(t *testing.T) {
	ctx := context.Background()

	controller := &mockFlowControllerWithDeleteError{}
	manager := NewFlowManager(
		WithFlowController(controller),
	)
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	// Install a rule first
	rule := &FlowRule{ID: "rule-1", PortID: "eth0", Type: FlowRuleTypeDrop}
	err = manager.InstallRule(ctx, rule)
	require.NoError(t, err)

	// Set controller to fail on delete
	controller.shouldFail = true

	// RemoveRule should return error
	err = manager.RemoveRule(ctx, "rule-1")
	assert.Error(t, err)
	assert.IsType(t, ErrFlowRule{}, err)
}

func TestFlowManager_InstallQuarantineRules_EgressRuleFailure(t *testing.T) {
	ctx := context.Background()

	// Controller that fails on second AddFlow call
	controller := &mockFlowControllerFailOnSecondAdd{}
	manager := NewFlowManager(
		WithFlowController(controller),
	)
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	// InstallQuarantineRules should fail on egress rule and rollback ingress
	err = manager.InstallQuarantineRules(ctx, "eth0", 1)
	assert.Error(t, err)
}

func TestFlowManager_InstallProductionRules_EgressRuleFailure(t *testing.T) {
	ctx := context.Background()

	// Controller that fails on second AddFlow call
	controller := &mockFlowControllerFailOnSecondAdd{}
	manager := NewFlowManager(
		WithFlowController(controller),
	)
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	// InstallProductionRules should fail on egress rule and rollback ingress
	err = manager.InstallProductionRules(ctx, "eth0", 100)
	assert.Error(t, err)
}

// Test for flow manager with SetPortVLAN failure warning
func TestFlowManager_InstallQuarantineRules_SetPortVLANWarning(t *testing.T) {
	ctx := context.Background()

	controller := &mockFlowControllerWithSetVLANError{}
	manager := NewFlowManager(
		WithFlowController(controller),
	)
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	// Install quarantine rules - SetPortVLAN failure should be logged but not fail the operation
	err = manager.InstallQuarantineRules(ctx, "eth0", 1)
	require.NoError(t, err)

	rules, err := manager.GetRules(ctx, "eth0")
	require.NoError(t, err)
	assert.Len(t, rules, 2)
}

func TestFlowManager_InstallProductionRules_SetPortVLANWarning(t *testing.T) {
	ctx := context.Background()

	controller := &mockFlowControllerWithSetVLANError{}
	manager := NewFlowManager(
		WithFlowController(controller),
	)
	config := &FlowConfig{BridgeName: "br0"}
	err := manager.Initialize(ctx, config)
	require.NoError(t, err)

	// Install production rules - SetPortVLAN failure should be logged but not fail
	err = manager.InstallProductionRules(ctx, "eth0", 100)
	require.NoError(t, err)

	rules, err := manager.GetRules(ctx, "eth0")
	require.NoError(t, err)
	assert.Len(t, rules, 2)
}

type mockFlowControllerWithDeleteError struct {
	shouldFail bool
}

func (m *mockFlowControllerWithDeleteError) AddFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	return nil
}

func (m *mockFlowControllerWithDeleteError) DeleteFlow(ctx context.Context, bridge string, ruleID string) error {
	if m.shouldFail {
		return errors.New("mock delete error")
	}
	return nil
}

func (m *mockFlowControllerWithDeleteError) ModifyFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	return nil
}

func (m *mockFlowControllerWithDeleteError) GetFlows(ctx context.Context, bridge string) ([]*FlowRule, error) {
	return nil, nil
}

func (m *mockFlowControllerWithDeleteError) SetPortVLAN(ctx context.Context, bridge string, portID string, vlan uint16) error {
	return nil
}

type mockFlowControllerWithAddError struct {
	shouldFail bool
}

func (m *mockFlowControllerWithAddError) AddFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	if m.shouldFail {
		return errors.New("mock add error")
	}
	return nil
}

func (m *mockFlowControllerWithAddError) DeleteFlow(ctx context.Context, bridge string, ruleID string) error {
	return nil
}

func (m *mockFlowControllerWithAddError) ModifyFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	return nil
}

func (m *mockFlowControllerWithAddError) GetFlows(ctx context.Context, bridge string) ([]*FlowRule, error) {
	return nil, nil
}

func (m *mockFlowControllerWithAddError) SetPortVLAN(ctx context.Context, bridge string, portID string, vlan uint16) error {
	return nil
}

type mockFlowControllerFailOnSecondAdd struct {
	callCount int
}

func (m *mockFlowControllerFailOnSecondAdd) AddFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	m.callCount++
	if m.callCount >= 2 {
		return errors.New("mock add error on second call")
	}
	return nil
}

func (m *mockFlowControllerFailOnSecondAdd) DeleteFlow(ctx context.Context, bridge string, ruleID string) error {
	return nil
}

func (m *mockFlowControllerFailOnSecondAdd) ModifyFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	return nil
}

func (m *mockFlowControllerFailOnSecondAdd) GetFlows(ctx context.Context, bridge string) ([]*FlowRule, error) {
	return nil, nil
}

func (m *mockFlowControllerFailOnSecondAdd) SetPortVLAN(ctx context.Context, bridge string, portID string, vlan uint16) error {
	return nil
}

type mockFlowControllerWithSetVLANError struct{}

func (m *mockFlowControllerWithSetVLANError) AddFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	return nil
}

func (m *mockFlowControllerWithSetVLANError) DeleteFlow(ctx context.Context, bridge string, ruleID string) error {
	return nil
}

func (m *mockFlowControllerWithSetVLANError) ModifyFlow(ctx context.Context, bridge string, rule *FlowRule) error {
	return nil
}

func (m *mockFlowControllerWithSetVLANError) GetFlows(ctx context.Context, bridge string) ([]*FlowRule, error) {
	return nil, nil
}

func (m *mockFlowControllerWithSetVLANError) SetPortVLAN(ctx context.Context, bridge string, portID string, vlan uint16) error {
	return errors.New("mock set vlan error")
}
