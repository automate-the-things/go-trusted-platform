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
	"bytes"
	"encoding/json"
	"strconv"

	"google.golang.org/protobuf/encoding/protojson"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/provision"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

// ErrProfileWriteInvalid indicates a CreateProfile or UpdateProfile request
// the profile_create / profile_update_by_id tools cannot carry as given. It
// is refused before any call, as gRPC refuses it.
type ErrProfileWriteInvalid struct {
	Method string
	Reason string
}

// Error implements the error interface.
func (e ErrProfileWriteInvalid) Error() string {
	return "invalid profile for gRPC method " + e.Method + ": " + e.Reason
}

// The profile write tools (pkg/api/mcp/device_profile_tools.go) take the
// profile flat, in its domain JSON shape: role a domain string, config a
// JSON value, the update's id a decimal string. They answer with the
// profile in the same shape.
func init() {
	grpcMethodToMCPToolMap[platformv1.DeviceService_CreateProfile_FullMethodName] = "profile_create"
	grpcMethodToMCPToolMap[platformv1.DeviceService_UpdateProfile_FullMethodName] = "profile_update_by_id"
	mcpArgBuilders[platformv1.DeviceService_CreateProfile_FullMethodName] = buildProfileCreateArgs
	mcpArgBuilders[platformv1.DeviceService_UpdateProfile_FullMethodName] = buildProfileUpdateArgs
	mcpReplyDecoders[platformv1.DeviceService_CreateProfile_FullMethodName] = decodeProfileCreateResult
	mcpReplyDecoders[platformv1.DeviceService_UpdateProfile_FullMethodName] = decodeProfileUpdateResult
}

// profileToolOptions renders a DeviceProfile under its proto field names,
// which are the tools' argument names.
var profileToolOptions = protojson.MarshalOptions{UseProtoNames: true}

// profileToolReadOnly are DeviceProfile fields no write tool takes: the
// server owns them (id on create, timestamps, the PCR baseline, #373).
var profileToolReadOnly = []string{"id", "created_at", "updated_at", "pcr_baseline"}

// profileToolUnsupported are DeviceProfile fields the write tools have no
// argument for. CreateProfile refuses them; UpdateProfile leaves them out,
// since profile_update_by_id keeps the stored value of every field it is
// not sent, so a profile read back and updated keeps them.
var profileToolUnsupported = []string{"tenant_id", "bmc", "platformd_config"}

// buildProfileCreateArgs builds the profile_create tool arguments.
func buildProfileCreateArgs(args interface{}) (map[string]interface{}, error) {
	method := platformv1.DeviceService_CreateProfile_FullMethodName
	req, ok := args.(*platformv1.CreateProfileRequest)
	if !ok {
		return nil, ErrUnexpectedArgsType{Method: method}
	}
	out, err := profileToolArgs(method, req.GetProfile())
	if err != nil {
		return nil, err
	}
	for _, field := range profileToolUnsupported {
		if _, set := out[field]; set {
			return nil, ErrFieldNotSupported{Method: method, Field: "profile." + field}
		}
	}
	return out, nil
}

// buildProfileUpdateArgs builds the profile_update_by_id tool arguments.
// The tool replaces only the fields it is sent, so an empty field keeps the
// stored value, as an empty tls_server_name does over gRPC;
// clear_tls_server_name sends tls_server_name as "", the tool's clear.
func buildProfileUpdateArgs(args interface{}) (map[string]interface{}, error) {
	method := platformv1.DeviceService_UpdateProfile_FullMethodName
	req, ok := args.(*platformv1.UpdateProfileRequest)
	if !ok {
		return nil, ErrUnexpectedArgsType{Method: method}
	}
	profile := req.GetProfile()
	if profile.GetId() == 0 {
		return nil, ErrProfileWriteInvalid{Method: method, Reason: "profile.id is required"}
	}
	if req.GetClearTlsServerName() && profile.GetTlsServerName() != "" {
		return nil, ErrProfileWriteInvalid{Method: method, Reason: "clear_tls_server_name with a non-empty profile.tls_server_name"}
	}
	out, err := profileToolArgs(method, profile)
	if err != nil {
		return nil, err
	}
	for _, field := range profileToolUnsupported {
		delete(out, field)
	}
	out["id"] = strconv.FormatUint(profile.GetId(), 10)
	if req.GetClearTlsServerName() {
		out["tls_server_name"] = ""
	}
	return out, nil
}

// profileToolArgs renders a DeviceProfile as a write tool's arguments. Set
// fields only are sent; role, every network's auth_method and config are
// rewritten into their domain form, and the read-only fields are dropped.
func profileToolArgs(method string, profile *platformv1.DeviceProfile) (map[string]interface{}, error) {
	out := map[string]interface{}{}
	if profile == nil {
		return out, nil
	}
	encoded, err := profileToolOptions.Marshal(profile)
	if err != nil {
		return nil, ErrMarshalFailed{Err: err}
	}
	if err := decodeJSONNumbers(encoded, &out); err != nil {
		return nil, ErrMarshalFailed{Err: err}
	}
	for _, field := range profileToolReadOnly {
		delete(out, field)
	}

	delete(out, "role")
	if role := provision.DeviceRoleJSON(profile.GetRole()); role != "" {
		out["role"] = role
	}

	delete(out, "config")
	if config := profile.GetConfig(); len(config) > 0 {
		var value interface{}
		if err := decodeJSONNumbers(config, &value); err != nil {
			return nil, ErrProfileWriteInvalid{Method: method, Reason: "profile.config is not JSON"}
		}
		out["config"] = value
	}

	networks, _ := out["networks"].(map[string]interface{})
	for name, network := range profile.GetNetworks() {
		phase, ok := networks[name].(map[string]interface{})
		if !ok {
			continue
		}
		delete(phase, "auth_method")
		if auth, ok := restwire.AuthMethodToJSON(network.GetAuthMethod()); ok {
			phase["auth_method"] = auth
		}
	}
	return out, nil
}

// decodeJSONNumbers decodes data into v, keeping numbers exact.
func decodeJSONNumbers(data []byte, v interface{}) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(v)
}

// decodeProfileCreateResult decodes the profile_create result.
func decodeProfileCreateResult(result interface{}, reply interface{}) error {
	out, ok := reply.(*platformv1.CreateProfileResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.DeviceService_CreateProfile_FullMethodName}
	}
	profile, err := decodeProfileResult(result)
	if err != nil {
		return err
	}
	out.Profile = profile
	out.Status = &platformv1.Status{Success: true, Message: "profile created"}
	return nil
}

// decodeProfileUpdateResult decodes the profile_update_by_id result.
func decodeProfileUpdateResult(result interface{}, reply interface{}) error {
	out, ok := reply.(*platformv1.UpdateProfileResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.DeviceService_UpdateProfile_FullMethodName}
	}
	profile, err := decodeProfileResult(result)
	if err != nil {
		return err
	}
	out.Profile = profile
	out.Status = &platformv1.Status{Success: true, Message: "profile updated"}
	return nil
}
