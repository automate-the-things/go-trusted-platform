// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package router

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const boundDevicePath = "/api/v1/platform/devices/9"

// bindDevice stores a device as activation leaves it: with its network port.
func (l deviceListener) bindDevice(t *testing.T) {
	t.Helper()
	require.NoError(t, l.devices.Save(context.Background(), &entities.Device{
		ID: 9, Serial: "SN-9", Model: "R640", Hostname: "node-9.example", NetworkPortID: "tap-9",
	}))
}

// TestDeviceListeners_SDKReadsHostnameAndNetworkPort: the SDK reads the same
// hostname and network port of one device through both REST listeners.
func TestDeviceListeners_SDKReadsHostnameAndNetworkPort(t *testing.T) {
	for _, build := range deviceListenerBuilders {
		l := build(t)
		t.Run(l.name, func(t *testing.T) {
			l.bindDevice(t)
			client := connectDeviceSDK(t, l.router)
			ctx := context.Background()

			check := func(d *platformv1.Device) {
				t.Helper()
				assert.Equal(t, uint64(9), d.GetId())
				assert.Equal(t, "SN-9", d.GetSerial())
				assert.Equal(t, "node-9.example", d.GetHostname())
				assert.Equal(t, "tap-9", d.GetNetworkPortId())
			}

			got, err := client.GetDevice(ctx, &platformv1.GetDeviceRequest{Id: 9})
			require.NoError(t, err)
			check(got.GetDevice())

			found, err := client.FindDeviceBySerial(ctx, &platformv1.FindDeviceBySerialRequest{Serial: "SN-9"})
			require.NoError(t, err)
			check(found.GetDevice())

			list, err := client.ListDevices(ctx, &platformv1.ListDevicesRequest{})
			require.NoError(t, err)
			var listed *platformv1.Device
			for _, d := range list.GetDevices() {
				if d.GetId() == 9 {
					listed = d
				}
			}
			require.NotNil(t, listed)
			check(listed)
		})
	}
}

// TestDeviceListeners_NetworkPortIsNotAssignable: neither REST listener stores
// a network port a request names; an update that names the stored one passes.
func TestDeviceListeners_NetworkPortIsNotAssignable(t *testing.T) {
	for _, build := range deviceListenerBuilders {
		l := build(t)
		t.Run(l.name, func(t *testing.T) {
			l.bindDevice(t)
			ctx := context.Background()
			before, err := l.devices.Get(ctx, 9)
			require.NoError(t, err)
			count := l.count(t)

			for _, body := range []string{
				`{"serial":"SN-NEW","network_port_id":"tap-1"}`,
				`{"device":{"serial":"SN-NEW","network_port_id":"tap-1"}}`,
			} {
				w := l.serve(http.MethodPost, "/api/v1/platform/devices", body)
				assert.Equal(t, http.StatusBadRequest, w.Code, "create %s: %s", body, w.Body)
			}
			assert.Equal(t, count, l.count(t), "a refused create stores nothing")

			for _, body := range []string{
				`{"model":"R750","network_port_id":"tap-1"}`,
				`{"device":{"model":"R750","network_port_id":"tap-1"}}`,
			} {
				w := l.serve(http.MethodPut, boundDevicePath, body)
				assert.Equal(t, http.StatusBadRequest, w.Code, "update %s: %s", body, w.Body)
			}
			stored, err := l.devices.Get(ctx, 9)
			require.NoError(t, err)
			assert.Equal(t, before, stored, "a refused update changes nothing")

			_, err = connectDeviceSDK(t, l.router).UpdateDevice(ctx, &platformv1.UpdateDeviceRequest{
				Device: &platformv1.Device{Id: 9, NetworkPortId: "tap-1"}})
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "err = %v", err)

			w := l.serve(http.MethodPut, boundDevicePath, `{"model":"R750","network_port_id":"tap-9"}`)
			require.Equal(t, http.StatusOK, w.Code, w.Body)
			stored, err = l.devices.Get(ctx, 9)
			require.NoError(t, err)
			assert.Equal(t, "R750", stored.Model)
			assert.Equal(t, "tap-9", stored.NetworkPortID)
		})
	}
}
