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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// flowRecordingVLAN runs onQuarantine inside ApplyQuarantineFlows (after the
// flows are "applied") and records the ports BlockPort cleared.
type flowRecordingVLAN struct {
	VLANIntegration
	onQuarantine func()
	blocked      []string
}

func (v *flowRecordingVLAN) ApplyQuarantineFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	if err := v.VLANIntegration.ApplyQuarantineFlows(ctx, portID, mac); err != nil {
		return err
	}
	if v.onQuarantine != nil {
		v.onQuarantine()
	}
	return nil
}

func (v *flowRecordingVLAN) BlockPort(_ context.Context, portID string) error {
	v.blocked = append(v.blocked, portID)
	return nil
}

func newFollowupService(vi VLANIntegration) *service {
	s := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  vi,
		config:       createTestConfig(),
	}
	s.initialized.Store(true)
	return s
}

// A registration that applied its quarantine flows and then failed to
// publish the device removes the flows: no flow stays on the port for a MAC
// no record names.
func TestService_RegisterFailureRemovesQuarantineFlows(t *testing.T) {
	vi := &flowRecordingVLAN{VLANIntegration: NewNoopVLANIntegration(testNetPlan)}
	s := newFollowupService(vi)
	const macStr = "00:11:22:33:44:a1"
	mac, err := net.ParseMAC(macStr)
	require.NoError(t, err)
	other, err := net.ParseMAC("00:11:22:33:44:a2")
	require.NoError(t, err)
	// A record with the same device ID, written behind the service's back,
	// makes Register fail after the flows were applied.
	vi.onQuarantine = func() {
		require.NoError(t, s.stateManager.Register(&DeviceInfo{ID: generateDeviceID(mac), MACAddress: other}))
	}

	_, err = s.RegisterDevice(context.Background(), macStr, "port-1")
	var failed ErrProvisioningFailed
	require.True(t, errors.As(err, &failed), "err = %v, want ErrProvisioningFailed", err)
	require.Equal(t, []string{"port-1"}, vi.blocked, "the unpublished device's flows are removed")
	require.Zero(t, s.deviceOps.len())
}

// A port another record holds keeps its flows: they are that device's.
func TestService_RegisterFailureKeepsHeldPortFlows(t *testing.T) {
	vi := &flowRecordingVLAN{VLANIntegration: NewNoopVLANIntegration(testNetPlan)}
	s := newFollowupService(vi)
	other, err := net.ParseMAC("00:11:22:33:44:b2")
	require.NoError(t, err)
	vi.onQuarantine = func() {
		require.NoError(t, s.stateManager.Register(&DeviceInfo{ID: "holder", MACAddress: other, PortID: "port-1"}))
	}

	_, err = s.RegisterDevice(context.Background(), "00:11:22:33:44:b1", "port-1")
	require.Error(t, err)
	require.Empty(t, vi.blocked, "the holder's flows are left on its port")
}

// A failed install reported on a daemon with no VLAN integration is refused
// (it cannot be isolated), but the failure and its reason are kept in the
// device's events; the state is unchanged.
func TestService_FailedWithoutEnforcementRecordsEvent(t *testing.T) {
	s := newFollowupService(nil)
	ctx := context.Background()
	dev, err := s.RegisterDevice(ctx, "00:11:22:33:44:c1", "port-1")
	require.NoError(t, err)
	for _, st := range []ProvisioningState{StateBooting, StateInstalling} {
		require.NoError(t, s.UpdateDeviceState(ctx, dev.ID, st, string(st)))
	}

	const reason = "OS installation failed: disk not found"
	err = s.UpdateDeviceState(ctx, dev.ID, StateFailed, reason)
	var enf ErrNetworkEnforcementRequired
	require.True(t, errors.As(err, &enf), "err = %v, want ErrNetworkEnforcementRequired", err)

	got, err := s.GetDevice(ctx, dev.ID)
	require.NoError(t, err)
	require.Equal(t, StateInstalling, got.State, "the refused state is not recorded")

	events, err := s.GetEvents(ctx, dev.ID)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	last := events[len(events)-1]
	require.Equal(t, EventFailed, last.EventType)
	require.Equal(t, StateInstalling, last.FromState)
	require.Equal(t, StateInstalling, last.ToState)
	require.Equal(t, reason, last.Error)
	require.Equal(t, reason, last.Details["reason"])
	require.Equal(t, string(StateFailed), last.Details["requested_state"])
	require.Equal(t, enf.Error(), last.Details["refused"])
}

// An enrolled device on a daemon that cannot isolate it is refused for the
// missing enforcement, not for its state: a client that answers a state
// refusal by moving the device to authorizing does not move it.
func TestService_AuthorizeWithoutEnforcementRefusesBeforeState(t *testing.T) {
	s := newFollowupService(nil)
	ctx := context.Background()
	dev, err := s.RegisterDevice(ctx, "00:11:22:33:44:d1", "port-1")
	require.NoError(t, err)
	for _, st := range []ProvisioningState{StateBooting, StateInstalling, StateInstallComplete, StateEnrolling} {
		require.NoError(t, s.UpdateDeviceState(ctx, dev.ID, st, string(st)))
	}
	require.NoError(t, s.SetDeviceEnrolled(ctx, dev.ID, "0a1b2c"))

	err = s.AuthorizeDevice(ctx, dev.ID, 406)
	var enf ErrNetworkEnforcementRequired
	require.True(t, errors.As(err, &enf), "err = %v, want ErrNetworkEnforcementRequired", err)
	got, err := s.GetDevice(ctx, dev.ID)
	require.NoError(t, err)
	require.Equal(t, StateEnrolled, got.State)
}
