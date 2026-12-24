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

// BMC power, boot device, virtual media, monitoring and provisioning over
// REST.
//
// The daemon serves these under /api/v1/bmc/{profileID} (handlers in
// pkg/webservice/v1/bmc). The wire differs from the pb messages in three
// ways:
//
//   - The four power actions share one route; the action travels in the body.
//   - Power states, boot devices and provisioning stages travel by name
//     ("on", "pxe", "setting_boot"), which protojson with DiscardUnknown
//     drops without an error.
//   - The sensor readings are a bare array.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The daemon's name of a value is the pb name in lower case without its
// prefix: BMC_BOOT_DEVICE_VIRTUAL_MEDIA is "virtual_media".
const (
	bmcPowerStatePrefix   = "BMC_POWER_STATE_"
	bmcBootDevicePrefix   = "BMC_BOOT_DEVICE_"
	bmcProvisioningPrefix = "BMC_PROVISIONING_STATUS_"
)

// bmcBootDeviceName returns the server's name for d; UNSPECIFIED and values
// outside the enum are refused.
func bmcBootDeviceName(d platformv1.BMCBootDevice) (string, error) {
	name, ok := platformv1.BMCBootDevice_name[int32(d)]
	if !ok || d == platformv1.BMCBootDevice_BMC_BOOT_DEVICE_UNSPECIFIED {
		return "", fmt.Errorf("bmc boot device %v has no REST name", d)
	}
	return strings.ToLower(strings.TrimPrefix(name, bmcBootDevicePrefix)), nil
}

// bmcPowerEncoder builds the body of a power action.
func bmcPowerEncoder(method, action string) restRequestEncoder {
	return requestEncoder(method, func(*platformv1.BMCPowerRequest) (map[string]interface{}, error) {
		return map[string]interface{}{"action": action}, nil
	})
}

// bmcNamedEnumDecoder decodes a reply whose enum field carries the daemon's
// name of the value. values is the pb name table of the enum and prefix the
// prefix its names share. A name outside the enum leaves the field
// unspecified, as it does over gRPC.
func bmcNamedEnumDecoder[R any, P interface {
	*R
	proto.Message
}](method, field, prefix string, values map[string]int32) restResponseDecoder {
	return wireDecoder[R, P](method, func(raw []byte) (P, error) {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, err
		}
		var name string
		if json.Unmarshal(fields[field], &name) == nil {
			if value, ok := values[prefix+strings.ToUpper(name)]; ok {
				fields[field] = json.RawMessage(strconv.Itoa(int(value)))
			}
		}
		body, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		out := P(new(R))
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, out); err != nil {
			return nil, err
		}
		return out, nil
	})
}

// bmcWireSensor is the daemon's bmc.SensorReading record.
type bmcWireSensor struct {
	Name   string  `json:"name"`
	Value  float64 `json:"value"`
	Units  string  `json:"units"`
	Status string  `json:"status"`
}

// decodeBMCGetSensors wraps the bare array the daemon answers into
// BMCGetSensorsResponse.
func decodeBMCGetSensors(raw []byte) (*platformv1.BMCGetSensorsResponse, error) {
	var sensors []bmcWireSensor
	if err := json.Unmarshal(raw, &sensors); err != nil {
		return nil, err
	}
	out := &platformv1.BMCGetSensorsResponse{Sensors: make([]*platformv1.BMCSensorReading, 0, len(sensors))}
	for _, s := range sensors {
		out.Sensors = append(out.Sensors, &platformv1.BMCSensorReading{
			Name:   s.Name,
			Value:  s.Value,
			Units:  s.Units,
			Status: s.Status,
		})
	}
	return out, nil
}

// decodeBMCMountISO reports the image as mounted: the daemon answers a mount
// with its URL and a failed mount with an error status.
func decodeBMCMountISO([]byte) (*platformv1.BMCMountISOResponse, error) {
	return &platformv1.BMCMountISOResponse{Mounted: true}, nil
}

func init() {
	for method, action := range map[string]string{
		platformv1.BMCService_PowerOn_FullMethodName:    "on",
		platformv1.BMCService_PowerOff_FullMethodName:   "off",
		platformv1.BMCService_PowerReset_FullMethodName: "reset",
		platformv1.BMCService_PowerCycle_FullMethodName: "cycle",
	} {
		restRequestEncoders[method] = bmcPowerEncoder(method, action)
	}
	const setBootDevice = platformv1.BMCService_SetBootDevice_FullMethodName
	restRequestEncoders[setBootDevice] = requestEncoder(setBootDevice,
		func(r *platformv1.BMCSetBootDeviceRequest) (map[string]interface{}, error) {
			device, err := bmcBootDeviceName(r.GetDevice())
			if err != nil {
				return nil, err
			}
			return map[string]interface{}{"device": device, "persistent": r.GetPersistent()}, nil
		})

	const (
		powerStatus     = platformv1.BMCService_PowerStatus_FullMethodName
		systemInfo      = platformv1.BMCService_GetSystemInfo_FullMethodName
		getBootDevice   = platformv1.BMCService_GetBootDevice_FullMethodName
		provision       = platformv1.BMCService_Provision_FullMethodName
		provisionStatus = platformv1.BMCService_ProvisionStatus_FullMethodName
		sensors         = platformv1.BMCService_GetSensors_FullMethodName
		mountISO        = platformv1.BMCService_MountISO_FullMethodName
	)
	restResponseDecoders[powerStatus] = bmcNamedEnumDecoder[platformv1.BMCPowerStatusResponse](
		powerStatus, "state", bmcPowerStatePrefix, platformv1.BMCPowerState_value)
	restResponseDecoders[systemInfo] = bmcNamedEnumDecoder[platformv1.BMCGetSystemInfoResponse](
		systemInfo, "power_state", bmcPowerStatePrefix, platformv1.BMCPowerState_value)
	restResponseDecoders[getBootDevice] = bmcNamedEnumDecoder[platformv1.BMCGetBootDeviceResponse](
		getBootDevice, "device", bmcBootDevicePrefix, platformv1.BMCBootDevice_value)
	restResponseDecoders[setBootDevice] = bmcNamedEnumDecoder[platformv1.BMCSetBootDeviceResponse](
		setBootDevice, "device", bmcBootDevicePrefix, platformv1.BMCBootDevice_value)
	restResponseDecoders[provision] = bmcNamedEnumDecoder[platformv1.BMCProvisionResponse](
		provision, "status", bmcProvisioningPrefix, platformv1.BMCProvisioningStatus_value)
	restResponseDecoders[provisionStatus] = bmcNamedEnumDecoder[platformv1.BMCProvisionStatusResponse](
		provisionStatus, "status", bmcProvisioningPrefix, platformv1.BMCProvisioningStatus_value)
	restResponseDecoders[sensors] = wireDecoder(sensors, decodeBMCGetSensors)
	restResponseDecoders[mountISO] = wireDecoder(mountISO, decodeBMCMountISO)
}
