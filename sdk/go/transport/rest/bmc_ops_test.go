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

package rest

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestBMCPowerActions_SendTheActionTheServerReads(t *testing.T) {
	for method, action := range map[string]string{
		platformv1.BMCService_PowerOn_FullMethodName:    "on",
		platformv1.BMCService_PowerOff_FullMethodName:   "off",
		platformv1.BMCService_PowerReset_FullMethodName: "reset",
		platformv1.BMCService_PowerCycle_FullMethodName: "cycle",
	} {
		t.Run(action, func(t *testing.T) {
			var call bmcUsersCall
			a := bmcUsersServer(t, &call, http.StatusOK,
				`{"code":200,"success":true,"payload":{"status":"ok","action":"`+action+`"}}`)

			err := a.Connection().Invoke(context.Background(), method,
				&platformv1.BMCPowerRequest{ProfileId: 42}, &platformv1.BMCPowerResponse{})
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if call.method != http.MethodPost || call.path != "/api/v1/bmc/42/power" {
				t.Errorf("request = %s %s, want POST /api/v1/bmc/42/power", call.method, call.path)
			}
			if want := map[string]interface{}{"action": action}; !reflect.DeepEqual(call.body, want) {
				t.Errorf("body = %v, want %v", call.body, want)
			}
		})
	}
}

func TestBMCSetBootDevice_SendsTheDeviceName(t *testing.T) {
	for device, name := range map[platformv1.BMCBootDevice]string{
		platformv1.BMCBootDevice_BMC_BOOT_DEVICE_PXE:           "pxe",
		platformv1.BMCBootDevice_BMC_BOOT_DEVICE_DISK:          "disk",
		platformv1.BMCBootDevice_BMC_BOOT_DEVICE_CDROM:         "cdrom",
		platformv1.BMCBootDevice_BMC_BOOT_DEVICE_VIRTUAL_MEDIA: "virtual_media",
		platformv1.BMCBootDevice_BMC_BOOT_DEVICE_NONE:          "none",
	} {
		t.Run(name, func(t *testing.T) {
			var call bmcUsersCall
			a := bmcUsersServer(t, &call, http.StatusOK,
				`{"code":200,"success":true,"payload":{"status":"ok","device":"`+name+`"}}`)

			resp := &platformv1.BMCSetBootDeviceResponse{}
			err := a.Connection().Invoke(context.Background(), platformv1.BMCService_SetBootDevice_FullMethodName,
				&platformv1.BMCSetBootDeviceRequest{ProfileId: 42, Device: device, Persistent: true}, resp)
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			want := map[string]interface{}{"device": name, "persistent": true}
			if !reflect.DeepEqual(call.body, want) {
				t.Errorf("body = %v, want %v", call.body, want)
			}
			if resp.GetDevice() != device {
				t.Errorf("device = %v, want %v", resp.GetDevice(), device)
			}
		})
	}
}

func TestBMCSetBootDevice_UnspecifiedDeviceRejectedBeforeTheWire(t *testing.T) {
	var call bmcUsersCall
	a := bmcUsersServer(t, &call, http.StatusOK, `{"success":true,"payload":{}}`)

	err := a.Connection().Invoke(context.Background(), platformv1.BMCService_SetBootDevice_FullMethodName,
		&platformv1.BMCSetBootDeviceRequest{ProfileId: 42}, &platformv1.BMCSetBootDeviceResponse{})
	assertBMCUsersInvalidArgument(t, err, call)
}

// The replies are the JSON the handlers in pkg/webservice/v1/bmc write.
func TestBMCReplies_DecodeTheServerShapes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		method  string
		req     proto.Message
		payload string
		got     proto.Message
		want    proto.Message
	}{
		{
			name:    "power status",
			method:  platformv1.BMCService_PowerStatus_FullMethodName,
			req:     &platformv1.BMCPowerStatusRequest{ProfileId: 42},
			payload: `{"state":"on"}`,
			got:     &platformv1.BMCPowerStatusResponse{},
			want:    &platformv1.BMCPowerStatusResponse{State: platformv1.BMCPowerState_BMC_POWER_STATE_ON},
		},
		{
			name:    "power status outside the enum",
			method:  platformv1.BMCService_PowerStatus_FullMethodName,
			req:     &platformv1.BMCPowerStatusRequest{ProfileId: 42},
			payload: `{"state":"sleeping"}`,
			got:     &platformv1.BMCPowerStatusResponse{},
			want:    &platformv1.BMCPowerStatusResponse{},
		},
		{
			name:    "boot device",
			method:  platformv1.BMCService_GetBootDevice_FullMethodName,
			req:     &platformv1.BMCGetBootDeviceRequest{ProfileId: 42},
			payload: `{"device":"virtual_media"}`,
			got:     &platformv1.BMCGetBootDeviceResponse{},
			want: &platformv1.BMCGetBootDeviceResponse{
				Device: platformv1.BMCBootDevice_BMC_BOOT_DEVICE_VIRTUAL_MEDIA,
			},
		},
		{
			name:   "system info",
			method: platformv1.BMCService_GetSystemInfo_FullMethodName,
			req:    &platformv1.BMCGetSystemInfoRequest{ProfileId: 42},
			payload: `{"manufacturer":"m","product":"p","serial_number":"s","firmware_version":"f",` +
				`"bios_version":"b","power_state":"off"}`,
			got: &platformv1.BMCGetSystemInfoResponse{},
			want: &platformv1.BMCGetSystemInfoResponse{
				Manufacturer: "m", Product: "p", SerialNumber: "s", FirmwareVersion: "f",
				BiosVersion: "b", PowerState: platformv1.BMCPowerState_BMC_POWER_STATE_OFF,
			},
		},
		{
			name:    "discover macs",
			method:  platformv1.BMCService_DiscoverMACs_FullMethodName,
			req:     &platformv1.BMCDiscoverMACsRequest{ProfileId: 42},
			payload: `{"macs":["00:25:90:aa:bb:01","00:25:90:aa:bb:02"]}`,
			got:     &platformv1.BMCDiscoverMACsResponse{},
			want:    &platformv1.BMCDiscoverMACsResponse{Macs: []string{"00:25:90:aa:bb:01", "00:25:90:aa:bb:02"}},
		},
		{
			name:   "provision",
			method: platformv1.BMCService_Provision_FullMethodName,
			req:    &platformv1.BMCProvisionRequest{ProfileId: 42},
			payload: `{"provision_id":"id-1","profile_id":42,"status":"pending",` +
				`"started_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-02T03:04:05Z"}`,
			got: &platformv1.BMCProvisionResponse{},
			want: &platformv1.BMCProvisionResponse{
				ProvisionId: "id-1",
				Status:      platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_PENDING,
			},
		},
		{
			name:    "sensors",
			method:  platformv1.BMCService_GetSensors_FullMethodName,
			req:     &platformv1.BMCGetSensorsRequest{ProfileId: 42},
			payload: `[{"name":"Fan1","value":4200.5,"units":"RPM","status":"ok"}]`,
			got:     &platformv1.BMCGetSensorsResponse{},
			want: &platformv1.BMCGetSensorsResponse{Sensors: []*platformv1.BMCSensorReading{
				{Name: "Fan1", Value: 4200.5, Units: "RPM", Status: "ok"},
			}},
		},
		{
			name:    "mount",
			method:  platformv1.BMCService_MountISO_FullMethodName,
			req:     &platformv1.BMCMountISORequest{ProfileId: 42, IsoUrl: "https://example.com/i.iso"},
			payload: `{"status":"ok","iso_url":"https://example.com/i.iso"}`,
			got:     &platformv1.BMCMountISOResponse{},
			want:    &platformv1.BMCMountISOResponse{Mounted: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var call bmcUsersCall
			a := bmcUsersServer(t, &call, http.StatusOK, `{"code":200,"success":true,"payload":`+tc.payload+`}`)

			if err := a.Connection().Invoke(context.Background(), tc.method, tc.req, tc.got); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if !proto.Equal(tc.got, tc.want) {
				t.Errorf("reply = %v, want %v", tc.got, tc.want)
			}
		})
	}
}

func TestBMCDiscoverMACs_ReadsTheProfileRoute(t *testing.T) {
	var call bmcUsersCall
	a := bmcUsersServer(t, &call, http.StatusOK, `{"code":200,"success":true,"payload":{"macs":["00:25:90:aa:bb:01"]}}`)

	if err := a.Connection().Invoke(context.Background(), platformv1.BMCService_DiscoverMACs_FullMethodName,
		&platformv1.BMCDiscoverMACsRequest{ProfileId: 42}, &platformv1.BMCDiscoverMACsResponse{}); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if call.method != http.MethodGet || call.path != "/api/v1/bmc/42/macs" {
		t.Errorf("request = %s %s, want GET /api/v1/bmc/42/macs", call.method, call.path)
	}
}

func TestBMCProvisionStatus_EveryStageKeepsItsStateAndTimes(t *testing.T) {
	for stage, want := range map[string]platformv1.BMCProvisioningStatus{
		"pending":      platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_PENDING,
		"connecting":   platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_CONNECTING,
		"setting_boot": platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_SETTING_BOOT,
		"mounting_iso": platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_MOUNTING_ISO,
		"powering_on":  platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_POWERING_ON,
		"installing":   platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_INSTALLING,
		"finalizing":   platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_FINALIZING,
		"complete":     platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_COMPLETE,
		"failed":       platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_FAILED,
	} {
		t.Run(stage, func(t *testing.T) {
			var call bmcUsersCall
			a := bmcUsersServer(t, &call, http.StatusOK,
				`{"code":200,"success":true,"payload":{"provision_id":"id-1","profile_id":42,"status":"`+stage+
					`","message":"m","started_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-02T03:05:05Z"}}`)

			resp := &platformv1.BMCProvisionStatusResponse{}
			err := a.Connection().Invoke(context.Background(), platformv1.BMCService_ProvisionStatus_FullMethodName,
				&platformv1.BMCProvisionStatusRequest{ProfileId: 42}, resp)
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if resp.GetStatus() != want {
				t.Errorf("status = %v, want %v", resp.GetStatus(), want)
			}
			if resp.GetMessage() != "m" || resp.GetUpdatedAt().GetSeconds()-resp.GetStartedAt().GetSeconds() != 60 {
				t.Errorf("reply = %v, want message m and times one minute apart", resp)
			}
		})
	}
}
