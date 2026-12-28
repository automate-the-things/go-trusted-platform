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

package mcp

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestDeviceProfileMCP_CreateProfileCarriesDeviceClass drives CreateProfile,
// as platformctl device profile create --device-class does, through the MCP
// adapter.
func TestDeviceProfileMCP_CreateProfileCarriesDeviceClass(t *testing.T) {
	var calls []toolCall
	a := provisioningTestServer(t, map[string]interface{}{
		"profile_create": map[string]interface{}{
			"id": "9007199254740993", "name": "avr-01", "role": "iot", "device_class": "avr",
		},
	}, &calls)

	resp := &platformv1.CreateProfileResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.DeviceService_CreateProfile_FullMethodName,
		&platformv1.CreateProfileRequest{Profile: &platformv1.DeviceProfile{
			Name:        "avr-01",
			Role:        platformv1.DeviceRole_DEVICE_ROLE_IOT,
			DeviceClass: "avr",
			Config:      []byte(`{"hostname":"avr-01"}`),
		}}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if len(calls) != 1 || calls[0].Name != "profile_create" {
		t.Fatalf("calls = %+v, want one profile_create", calls)
	}
	args := calls[0].Arguments
	if args["device_class"] != "avr" || args["name"] != "avr-01" || args["role"] != "iot" {
		t.Errorf("args = %v, want the device class, name and domain role", args)
	}
	if config, _ := args["config"].(map[string]interface{}); config["hostname"] != "avr-01" {
		t.Errorf("config = %v, want a JSON object", args["config"])
	}
	if _, sent := args["id"]; sent {
		t.Error("create must not send an id")
	}
	got := resp.GetProfile()
	if got.GetId() != 9007199254740993 || got.GetDeviceClass() != "avr" || !resp.GetStatus().GetSuccess() {
		t.Errorf("reply = %v", resp)
	}
}

// TestDeviceProfileMCP_UpdateProfileCarriesDeviceClass drives UpdateProfile,
// as platformctl device profile update --device-class does.
func TestDeviceProfileMCP_UpdateProfileCarriesDeviceClass(t *testing.T) {
	var calls []toolCall
	a := provisioningTestServer(t, map[string]interface{}{
		"profile_update_by_id": map[string]interface{}{"id": "7", "name": "board", "device_class": "rp2350"},
	}, &calls)

	resp := &platformv1.UpdateProfileResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.DeviceService_UpdateProfile_FullMethodName,
		&platformv1.UpdateProfileRequest{
			Profile:            &platformv1.DeviceProfile{Id: 7, Name: "board", DeviceClass: "rp2350", TenantId: "t-1"},
			ClearTlsServerName: true,
		}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	args := calls[0].Arguments
	if calls[0].Name != "profile_update_by_id" || args["id"] != "7" || args["device_class"] != "rp2350" {
		t.Errorf("call = %+v", calls[0])
	}
	if v, sent := args["tls_server_name"]; !sent || v != "" {
		t.Errorf("tls_server_name = %v (sent %v), want the explicit clear", v, sent)
	}
	if _, sent := args["tenant_id"]; sent {
		t.Error("update must leave tenant_id out: the tool keeps the stored one")
	}
	if resp.GetProfile().GetDeviceClass() != "rp2350" || !resp.GetStatus().GetSuccess() {
		t.Errorf("reply = %v", resp)
	}
}

func TestDeviceProfileMCP_ProfileWritesRefused(t *testing.T) {
	cases := map[string]struct {
		method string
		req    interface{}
	}{
		"create with a tenant": {platformv1.DeviceService_CreateProfile_FullMethodName,
			&platformv1.CreateProfileRequest{Profile: &platformv1.DeviceProfile{Name: "p", TenantId: "t"}}},
		"create with config that is not JSON": {platformv1.DeviceService_CreateProfile_FullMethodName,
			&platformv1.CreateProfileRequest{Profile: &platformv1.DeviceProfile{Name: "p", Config: []byte("not json")}}},
		"update without an id": {platformv1.DeviceService_UpdateProfile_FullMethodName,
			&platformv1.UpdateProfileRequest{Profile: &platformv1.DeviceProfile{Name: "p"}}},
		"update clearing and setting the TLS name": {platformv1.DeviceService_UpdateProfile_FullMethodName,
			&platformv1.UpdateProfileRequest{Profile: &platformv1.DeviceProfile{Id: 1, TlsServerName: "x"}, ClearTlsServerName: true}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var calls []toolCall
			a := provisioningTestServer(t, map[string]interface{}{}, &calls)
			err := a.Connection().Invoke(context.Background(), tc.method, tc.req, &platformv1.CreateProfileResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("err = %v, want InvalidArgument", err)
			}
			if len(calls) != 0 {
				t.Error("a refused request must not reach the server")
			}
		})
	}

	if _, err := buildProfileCreateArgs(&platformv1.GetDeviceRequest{}); err == nil {
		t.Error("create builder accepted a wrong request type")
	}
	if _, err := buildProfileUpdateArgs(&platformv1.GetDeviceRequest{}); err == nil {
		t.Error("update builder accepted a wrong request type")
	}
	if err := decodeProfileCreateResult(map[string]interface{}{}, &platformv1.UpdateProfileResponse{}); err == nil {
		t.Error("create decoder accepted a wrong reply type")
	}
	if err := decodeProfileUpdateResult(map[string]interface{}{}, &platformv1.CreateProfileResponse{}); err == nil {
		t.Error("update decoder accepted a wrong reply type")
	}
}
