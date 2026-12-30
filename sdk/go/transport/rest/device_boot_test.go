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

package rest

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestDeviceBootRESTMapping verifies the two diskless-boot RPCs map to the
// machine-facing routes the daemon registers.
func TestDeviceBootRESTMapping(t *testing.T) {
	want := map[string]string{
		platformv1.DeviceService_BootCertificate_FullMethodName: "/api/v1/device/boot/certificate",
		platformv1.DeviceService_BootDelivery_FullMethodName:    "/api/v1/device/boot",
	}
	for method, path := range want {
		entry, ok := grpcMethodToRESTMap[method]
		if !ok {
			t.Errorf("%s is not mapped to a REST route", method)
			continue
		}
		if entry.path != path || entry.method != http.MethodPost {
			t.Errorf("%s = %s %s, want POST %s", method, entry.method, entry.path, path)
		}
	}
}

// TestBootDelivery_KeepsTheNetworkAddressing: the reply names the two
// networks' addressing useDHCP and staticIP, as the daemon does, and the SDK
// caller gets both.
func TestBootDelivery_KeepsTheNetworkAddressing(t *testing.T) {
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"serial":"SN-1","profile":{"serialNumber":"SN-1",` +
			`"admittedNetwork":{"vlan":10,"useDHCP":true},` +
			`"provisioningNetwork":{"vlan":20,"useDHCP":false,"staticIP":"192.0.2.10","gateway":"192.0.2.1"}}}`))
	})

	reply := &platformv1.BootDeliveryResponse{}
	if err := a.Connection().Invoke(context.Background(), platformv1.DeviceService_BootDelivery_FullMethodName,
		&platformv1.BootDeliveryRequest{}, reply); err != nil {
		t.Fatalf("BootDelivery: %v", err)
	}
	if reply.GetSerial() != "SN-1" || reply.GetProfile().GetSerialNumber() != "SN-1" {
		t.Errorf("reply = %+v, want the delivery of SN-1", reply)
	}
	admitted := reply.GetProfile().GetAdmittedNetwork()
	if admitted.GetVlan() != 10 || !admitted.GetUseDhcp() || admitted.GetStaticIp() != "" {
		t.Errorf("admitted network = %+v, want VLAN 10 with DHCP", admitted)
	}
	provisioning := reply.GetProfile().GetProvisioningNetwork()
	if provisioning.GetVlan() != 20 || provisioning.GetUseDhcp() ||
		provisioning.GetStaticIp() != "192.0.2.10" || provisioning.GetGateway() != "192.0.2.1" {
		t.Errorf("provisioning network = %+v, want VLAN 20 at 192.0.2.10", provisioning)
	}
}

// TestDecodeBootDelivery_WithoutNetworks: a delivery without a profile or
// without networks decodes, and a wrong reply type is refused.
func TestDecodeBootDelivery_WithoutNetworks(t *testing.T) {
	for _, raw := range []string{
		`{"serial":"SN-1"}`,
		`{"serial":"SN-1","profile":null}`,
		`{"serial":"SN-1","profile":{"serialNumber":"SN-1"}}`,
	} {
		reply := &platformv1.BootDeliveryResponse{}
		if err := decodeBootDelivery([]byte(raw), reply); err != nil {
			t.Errorf("decode %s: %v", raw, err)
		}
		if reply.GetSerial() != "SN-1" {
			t.Errorf("decode %s: serial = %q, want SN-1", raw, reply.GetSerial())
		}
	}

	var unexpected ErrUnexpectedReplyType
	if err := decodeBootDelivery([]byte(`{}`), &platformv1.Status{}); !errors.As(err, &unexpected) {
		t.Errorf("wrong reply type: err = %v, want ErrUnexpectedReplyType", err)
	}
}

// TestDecodeBootDelivery_RefusesNull: a JSON null carries no delivery.
func TestDecodeBootDelivery_RefusesNull(t *testing.T) {
	for _, raw := range []string{"null", " null\n"} {
		var failed ErrUnmarshalFailed
		err := decodeBootDelivery([]byte(raw), &platformv1.BootDeliveryResponse{})
		if !errors.As(err, &failed) || failed.Err == nil {
			t.Errorf("boot delivery of %q: err = %v, want ErrUnmarshalFailed with a cause", raw, err)
		}
	}
	if err := decodeBootDelivery([]byte(`{}`), &platformv1.BootDeliveryResponse{}); err != nil {
		t.Errorf("boot delivery of {}: %v", err)
	}
}

// TestDecodeRewritten_NullIsAnEmptyReply: the device list, the profile list,
// the single profile and the activation decode a JSON null as they decode {}.
func TestDecodeRewritten_NullIsAnEmptyReply(t *testing.T) {
	decoders := map[string]func(raw []byte) (proto.Message, error){
		"device list": func(raw []byte) (proto.Message, error) {
			out := &platformv1.ListDevicesResponse{}
			return out, decodeDeviceList(raw, out)
		},
		"profile list": func(raw []byte) (proto.Message, error) {
			out := &platformv1.ListProfilesResponse{}
			return out, decodeProfileList(raw, out)
		},
		"activation": func(raw []byte) (proto.Message, error) {
			out := &platformv1.ActivateDeviceResponse{}
			return out, decodeActivation(raw, out)
		},
		"profile": decodeProfile,
	}
	for name, decode := range decoders {
		want, err := decode([]byte(`{}`))
		if err != nil {
			t.Errorf("%s of {}: %v", name, err)
		}
		for _, raw := range []string{"null", " null\n"} {
			got, err := decode([]byte(raw))
			if err != nil {
				t.Errorf("%s of %q: %v", name, raw, err)
			} else if !proto.Equal(got, want) {
				t.Errorf("%s of %q = %v, want %v", name, raw, got, want)
			}
		}
	}
}
