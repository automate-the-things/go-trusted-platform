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
	"encoding/json"
	"strings"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The daemon answers the tenant reads and the create with its domain JSON:
// a create, a read by id and the by-name lookup are a bare tenant, the list is {"tenants":[...],"total":n}, and a
// tenant's state is the domain word ("active"), not the enum name. Decoded
// straight into the pb reply, the bare tenant lands as an empty one and the
// state word fails the whole reply.
func init() {
	restResponseDecoders[platformv1.TenantService_CreateTenant_FullMethodName] = decodeCreateTenant
	restResponseDecoders[platformv1.TenantService_GetTenant_FullMethodName] = decodeGetTenant
	restResponseDecoders[platformv1.TenantService_GetTenantByName_FullMethodName] = decodeTenantByName
	restResponseDecoders[platformv1.TenantService_ListTenants_FullMethodName] = decodeTenantList
}

// decodeWrappedTenant decodes a tenant reply wrapped ({"tenant":{...}}) or
// bare.
func decodeWrappedTenant(raw []byte) (*platformv1.Tenant, error) {
	var wrapped struct {
		Tenant json.RawMessage `json:"tenant"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && len(wrapped.Tenant) > 0 && string(wrapped.Tenant) != "null" {
		raw = wrapped.Tenant
	}
	return decodeTenant(raw)
}

// decodeCreateTenant accepts the create reply wrapped or bare. A wrapped
// reply's outer status is kept on the reply.
func decodeCreateTenant(raw []byte, reply interface{}) error {
	tenant, err := decodeWrappedTenant(raw)
	if err != nil {
		return err
	}
	resp, ok := reply.(*platformv1.CreateTenantResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.TenantService_CreateTenant_FullMethodName}
	}
	status, err := decodeOuterStatus(raw)
	if err != nil {
		return err
	}
	resp.Status = status
	resp.Tenant = tenant
	return nil
}

// decodeOuterStatus returns the status of a wrapped reply
// ({"status":{...},"tenant":{...}}), or nil when the reply carries none.
func decodeOuterStatus(raw []byte) (*platformv1.Status, error) {
	var outer struct {
		Status json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal(raw, &outer); err != nil || len(outer.Status) == 0 || string(outer.Status) == "null" {
		return nil, nil
	}
	// A bare tenant has no "status" field, so an object here is the
	// reply's own status.
	if outer.Status[0] != '{' {
		return nil, nil
	}
	status := &platformv1.Status{}
	if err := reportJSON.Unmarshal(outer.Status, status); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return status, nil
}

// decodeGetTenant accepts the read-by-id reply wrapped or bare.
func decodeGetTenant(raw []byte, reply interface{}) error {
	tenant, err := decodeWrappedTenant(raw)
	if err != nil {
		return err
	}
	resp, ok := reply.(*platformv1.GetTenantResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.TenantService_GetTenant_FullMethodName}
	}
	resp.Tenant = tenant
	return nil
}

// decodeTenantByName accepts the reply wrapped ({"tenant":{...}}) or bare.
func decodeTenantByName(raw []byte, reply interface{}) error {
	tenant, err := decodeWrappedTenant(raw)
	if err != nil {
		return err
	}
	resp, ok := reply.(*platformv1.GetTenantByNameResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.TenantService_GetTenantByName_FullMethodName}
	}
	resp.Tenant = tenant
	return nil
}

func decodeTenantList(raw []byte, reply interface{}) error {
	var list struct {
		Tenants []json.RawMessage `json:"tenants"`
		Total   int32             `json:"total"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	resp, ok := reply.(*platformv1.ListTenantsResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.TenantService_ListTenants_FullMethodName}
	}
	resp.Tenants = make([]*platformv1.Tenant, 0, len(list.Tenants))
	for _, item := range list.Tenants {
		tenant, err := decodeTenant(item)
		if err != nil {
			return err
		}
		resp.Tenants = append(resp.Tenants, tenant)
	}
	resp.Total = list.Total
	return nil
}

// decodeTenant decodes one tenant, mapping a domain state word onto its
// TENANT_STATE_ enum name first.
func decodeTenant(raw []byte) (*platformv1.Tenant, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	if state, ok := fields["state"]; ok {
		var word string
		if json.Unmarshal(state, &word) == nil {
			name := strings.ToUpper(word)
			// The daemon's "created" state is the wire's PENDING, the
			// mapping the gRPC server applies (tenantStateToPb).
			if name == "CREATED" || name == "TENANT_STATE_CREATED" {
				name = "TENANT_STATE_PENDING"
			}
			if !strings.HasPrefix(name, "TENANT_STATE_") {
				name = "TENANT_STATE_" + name
			}
			if _, known := platformv1.TenantState_value[name]; known {
				fields["state"], _ = json.Marshal(name)
			} else {
				delete(fields, "state")
			}
		}
	}
	normalized, err := json.Marshal(fields)
	if err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	tenant := &platformv1.Tenant{}
	if err := reportJSON.Unmarshal(normalized, tenant); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return tenant, nil
}
