// Copyright (c) 2024 Jeremy Hahn
// Copyright (c) 2024 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under the GNU Affero General Public
// License v3.0 and a Commercial License. See LICENSE file in the root
// directory.

package commands

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/verdict"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

func TestWireQuarantineObserver_FailedAttestationQuarantinesThePort(t *testing.T) {
	zones := zone.Defaults()
	plan, err := netplan.New(netplan.Environment{ID: 4}, zones)
	require.NoError(t, err)
	zfm, err := policy.NewZoneFlowManager(policy.ZoneFlowManagerConfig{
		BridgeName:     "br-fabric",
		FlowController: nullOVSPort{},
		PortController: nullOVSPort{},
		Plan:           plan,
		Zones:          zones,
	})
	require.NoError(t, err)
	eng, err := policy.NewEngine(policy.Config{
		Decider:        testPortDecider(t),
		BridgeName:     "br-fabric",
		FlowController: nullOVSPort{},
		PortController: nullOVSPort{},
		Zones:          zones,
		Logger:         quietLogger(),
	})
	require.NoError(t, err)
	// Both devices were enrolled and activated on the fabric before attestation.
	for _, port := range []string{"tap07", "tap08"} {
		for _, step := range []policy.PortState{policy.PortStateProvisioning, policy.PortStateEnrolled, policy.PortStateAuthorized} {
			require.NoError(t, eng.SetPortState(port, step))
		}
	}

	devices := &hostnameDevices{stubSaveGetSvc: &stubSaveGetSvc{devices: map[uint64]*entities.Device{
		7: {ID: 7, Hostname: "node-07", State: entities.DeviceStateAttested, NetworkPortID: "tap07"},
		8: {ID: 8, Hostname: "node-08", State: entities.DeviceStateAttested, NetworkPortID: "tap08"},
	}}}
	svcs := &attestationServices{Service: buildRealAttestationService(t)}
	sdn := &sdnPolicyComponents{Engine: eng, ZoneFlowManager: zfm, ResolvedZones: zones}
	require.NotNil(t, wireQuarantineObserver(svcs, sdn, devices, newTestLogger()))

	ctx := context.Background()
	// Quarantine follows a device verdict; a manifest inspection reaches no
	// observer (#2038).
	require.NoError(t, svcs.Service.RecordDeviceVerdict(ctx, verdict.DeviceVerdict{
		DeviceID: 7, HostID: "node-07", Passed: false, Cryptographic: true, Reason: "signature invalid",
	}))
	require.NoError(t, svcs.Service.RecordDeviceVerdict(ctx, verdict.DeviceVerdict{
		DeviceID: 8, HostID: "node-08", Passed: true,
	}))

	state, err := eng.GetPortState("tap07")
	require.NoError(t, err, "the failed host's port is known to the policy engine")
	assert.Equal(t, policy.PortStateQuarantined, state, "the failed host's port is quarantined")
	assert.Equal(t, entities.DeviceStateQuarantined, devices.devices[7].State)
	state, err = eng.GetPortState("tap08")
	require.NoError(t, err)
	assert.Equal(t, policy.PortStateAuthorized, state, "a passing attestation leaves the other device's port alone")
	assert.Equal(t, entities.DeviceStateAttested, devices.devices[8].State)
}

// hostnameDevices resolves a host name to its device record, which is how
// the attestation service maps a manifest's host to a device.
type hostnameDevices struct {
	*stubSaveGetSvc
}

func (s *hostnameDevices) FindByHostname(_ context.Context, h string) (*entities.Device, error) {
	for _, d := range s.devices {
		if d.Hostname == h {
			cp := *d
			return &cp, nil
		}
	}
	return nil, errHostNotFound(h)
}

func TestInitSDNPolicy_Guards(t *testing.T) {
	assert.Nil(t, initSDNPolicy(nil, quietLogger()))
	assert.Nil(t, initSDNPolicy(&app.App{}, quietLogger()), "SDN not configured")
}
