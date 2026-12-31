package pxe

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestService_ApplyVLANForState_ZoneByState(t *testing.T) {
	quarantine, err := testNetPlan.MustZone(zone.ZoneQuarantine)
	require.NoError(t, err)
	provisioning, err := testNetPlan.MustZone(zone.ZoneProvisioning)
	require.NoError(t, err)

	tests := []struct {
		state    ProvisioningState
		wantVLAN uint16 // zero: no flows are applied
	}{
		{state: StateBooting, wantVLAN: provisioning.VLAN},
		{state: StateInstalling, wantVLAN: provisioning.VLAN},
		{state: StateEnrolled, wantVLAN: provisioning.VLAN},
		{state: StateAuthorizing, wantVLAN: provisioning.VLAN},
		{state: StateQuarantined, wantVLAN: quarantine.VLAN},
		{state: StateFailed, wantVLAN: quarantine.VLAN},
		{state: StateDiscovered, wantVLAN: 0},
	}
	mac, err := net.ParseMAC("52:54:00:12:34:56")
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(string(tt.state), func(t *testing.T) {
			ctx := context.Background()
			vlans := NewNoopVLANIntegration(testNetPlan)
			svc := &service{logger: logging.DefaultLogger(), vlanManager: vlans}
			device := &DeviceInfo{PortID: "port-1", MACAddress: mac}

			require.NoError(t, svc.applyVLANForState(ctx, device, tt.state))

			got, err := vlans.GetCurrentVLAN(ctx, "port-1")
			if tt.wantVLAN == 0 {
				var notFound ErrDeviceNotFound
				assert.True(t, errors.As(err, &notFound), "no flows expected, got VLAN %d", got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantVLAN, got)
		})
	}
}

func TestService_ApplyVLANForState_PropagatesFlowError(t *testing.T) {
	ctx := context.Background()
	vlans := NewNoopVLANIntegration(testNetPlan)
	require.NoError(t, vlans.Close())
	svc := &service{logger: logging.DefaultLogger(), vlanManager: vlans}
	mac, err := net.ParseMAC("52:54:00:12:34:56")
	require.NoError(t, err)

	err = svc.applyVLANForState(ctx, &DeviceInfo{PortID: "port-1", MACAddress: mac}, StateQuarantined)
	var notRunning ErrServiceNotRunning
	assert.True(t, errors.As(err, &notRunning))
}
