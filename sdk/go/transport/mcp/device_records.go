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

package mcp

import (
	"encoding/json"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The device_register, device_get and device_update tools answer with the
// bare device entity, and device_list with {"devices": [entity, ...]}. The
// entity (pkg/device/entities/device.go) names some fields differently from
// the pb Device and writes its times as strings, so these replies are
// decoded explicitly.

func init() {
	mcpArgBuilders[platformv1.DeviceService_CreateDevice_FullMethodName] = buildDeviceCreateArgs
	mcpArgBuilders[platformv1.DeviceService_UpdateDevice_FullMethodName] = buildDeviceUpdateArgs
	mcpArgBuilders[platformv1.DeviceService_ListDevices_FullMethodName] = buildDeviceListArgs

	mcpReplyDecoders[platformv1.DeviceService_CreateDevice_FullMethodName] = decodeDeviceReply
	mcpReplyDecoders[platformv1.DeviceService_GetDevice_FullMethodName] = decodeDeviceReply
	mcpReplyDecoders[platformv1.DeviceService_UpdateDevice_FullMethodName] = decodeDeviceReply
	mcpReplyDecoders[platformv1.DeviceService_ListDevices_FullMethodName] = decodeDeviceList
}

// buildDeviceCreateArgs flattens the pb device into the device_register tool
// arguments. A missing device is sent without a serial, and the tool refuses
// it.
func buildDeviceCreateArgs(args interface{}) (map[string]interface{}, error) {
	req, ok := args.(*platformv1.CreateDeviceRequest)
	if !ok {
		return nil, ErrUnexpectedArgsType{Method: platformv1.DeviceService_CreateDevice_FullMethodName}
	}
	d := req.GetDevice()
	return map[string]interface{}{
		"serial":       d.GetSerial(),
		"model":        d.GetModel(),
		"ek_cert":      d.GetEkCert(),
		"attest_pub":   d.GetAttestPub(),
		"attest_cert":  d.GetAttestCert(),
		"signing_pub":  d.GetSigningPub(),
		"hash_algo_id": d.GetHashAlgoId(),

		"network_port_id": d.GetNetworkPortId(),
	}, nil
}

// buildDeviceUpdateArgs builds the device_update tool arguments: the device
// id, the two fields the tool changes and the network port, which the server
// refuses when it is not the stored one. The tool keeps the stored value of a
// field sent empty.
func buildDeviceUpdateArgs(args interface{}) (map[string]interface{}, error) {
	req, ok := args.(*platformv1.UpdateDeviceRequest)
	if !ok {
		return nil, ErrUnexpectedArgsType{Method: platformv1.DeviceService_UpdateDevice_FullMethodName}
	}
	out := deviceIDArgs(req.GetDevice().GetId())
	out["model"] = req.GetDevice().GetModel()
	out["serial"] = req.GetDevice().GetSerial()
	out["network_port_id"] = req.GetDevice().GetNetworkPortId()
	return out, nil
}

// buildDeviceListArgs sends no arguments: the device_list tool reads neither
// the page nor the selector of the request.
func buildDeviceListArgs(args interface{}) (map[string]interface{}, error) {
	if _, ok := args.(*platformv1.ListDevicesRequest); !ok {
		return nil, ErrUnexpectedArgsType{Method: platformv1.DeviceService_ListDevices_FullMethodName}
	}
	return map[string]interface{}{}, nil
}

// deviceEntity mirrors the device entity's JSON for the fields the gRPC
// device service answers with (deviceToPb).
type deviceEntity struct {
	ID            uint64 `json:"id"`
	AttestPub     string `json:"att_pub"`
	AttestCert    string `json:"attest_cert"`
	EKCert        string `json:"ek_cert"`
	EventLog      []byte `json:"event_log"`
	HashAlgoID    uint32 `json:"hash_algo"`
	Model         string `json:"model"`
	Serial        string `json:"serial"`
	Hostname      string `json:"hostname"`
	SigningPub    string `json:"signing_pub"`
	NetworkPortID string `json:"network_port_id"`
}

// toPB maps the entity onto the pb Device the way deviceToPb does.
func (d *deviceEntity) toPB() *platformv1.Device {
	return &platformv1.Device{
		Id:            d.ID,
		AttestPub:     d.AttestPub,
		AttestCert:    d.AttestCert,
		EkCert:        d.EKCert,
		EventLog:      d.EventLog,
		HashAlgoId:    d.HashAlgoID,
		Model:         d.Model,
		Serial:        d.Serial,
		Hostname:      d.Hostname,
		SigningPub:    d.SigningPub,
		NetworkPortId: d.NetworkPortID,
	}
}

// decodeDeviceReply decodes the bare device entity into a single-device reply.
func decodeDeviceReply(result interface{}, reply interface{}) error {
	data, err := resultJSON(result)
	if err != nil {
		return err
	}
	var entity deviceEntity
	if err := json.Unmarshal(data, &entity); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	switch out := reply.(type) {
	case *platformv1.CreateDeviceResponse:
		out.Status = &platformv1.Status{Success: true}
		out.Device = entity.toPB()
	case *platformv1.GetDeviceResponse:
		out.Device = entity.toPB()
	case *platformv1.UpdateDeviceResponse:
		out.Status = &platformv1.Status{Success: true}
		out.Device = entity.toPB()
	default:
		return ErrUnexpectedReplyType{Method: "/platform.v1.DeviceService"}
	}
	return nil
}

// decodeDeviceList decodes the device_list result.
func decodeDeviceList(result interface{}, reply interface{}) error {
	out, ok := reply.(*platformv1.ListDevicesResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.DeviceService_ListDevices_FullMethodName}
	}
	data, err := resultJSON(result)
	if err != nil {
		return err
	}
	var list struct {
		Devices []*deviceEntity `json:"devices"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	out.Devices = make([]*platformv1.Device, 0, len(list.Devices))
	for _, d := range list.Devices {
		if d != nil {
			out.Devices = append(out.Devices, d.toPB())
		}
	}
	return nil
}
