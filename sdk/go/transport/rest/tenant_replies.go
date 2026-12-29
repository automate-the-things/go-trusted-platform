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
	"encoding/json"
	"strings"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The daemon answers the tenant calls with its domain JSON: a get, a create
// and an update are a bare tenant, the list is {"tenants":[...],"total":n},
// and a tenant's state is the domain word ("active"), not the enum name.
// Decoded straight into the pb reply, the bare tenant is lost and the state
// word fails the whole reply.
func init() {
	restResponseDecoders[platformv1.TenantService_GetTenant_FullMethodName] = decodeTenantByID
	restResponseDecoders[platformv1.TenantService_GetTenantByName_FullMethodName] = decodeTenantByName
	restResponseDecoders[platformv1.TenantService_CreateTenant_FullMethodName] = decodeTenantCreate
	restResponseDecoders[platformv1.TenantService_UpdateTenant_FullMethodName] = decodeTenantUpdate
	restResponseDecoders[platformv1.TenantService_ListTenants_FullMethodName] = decodeTenantList
}

func decodeTenantByID(raw []byte, reply interface{}) error {
	_, tenant, err := decodeTenantReply(raw)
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

func decodeTenantByName(raw []byte, reply interface{}) error {
	_, tenant, err := decodeTenantReply(raw)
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

func decodeTenantCreate(raw []byte, reply interface{}) error {
	status, tenant, err := decodeTenantReply(raw)
	if err != nil {
		return err
	}
	resp, ok := reply.(*platformv1.CreateTenantResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.TenantService_CreateTenant_FullMethodName}
	}
	resp.Status, resp.Tenant = status, tenant
	return nil
}

func decodeTenantUpdate(raw []byte, reply interface{}) error {
	status, tenant, err := decodeTenantReply(raw)
	if err != nil {
		return err
	}
	resp, ok := reply.(*platformv1.UpdateTenantResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.TenantService_UpdateTenant_FullMethodName}
	}
	resp.Status, resp.Tenant = status, tenant
	return nil
}

// decodeTenantReply reads a reply that carries one tenant, wrapped
// ({"status":{...},"tenant":{...}}) or bare. The status is nil when the reply
// has none, and the tenant is nil when the reply is neither form.
func decodeTenantReply(raw []byte) (*platformv1.Status, *platformv1.Tenant, error) {
	var wrapped struct {
		ID     json.RawMessage `json:"id"`
		Status json.RawMessage `json:"status"`
		Tenant json.RawMessage `json:"tenant"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return nil, nil, ErrUnmarshalFailed{Err: err}
	}
	var status *platformv1.Status
	if len(wrapped.Status) > 0 && string(wrapped.Status) != "null" {
		status = &platformv1.Status{}
		if err := reportJSON.Unmarshal(wrapped.Status, status); err != nil {
			return nil, nil, ErrUnmarshalFailed{Err: err}
		}
	}
	if len(wrapped.Tenant) > 0 && string(wrapped.Tenant) != "null" {
		raw = wrapped.Tenant
	} else if len(wrapped.ID) == 0 {
		return status, nil, nil
	}
	tenant, err := decodeTenant(raw)
	if err != nil {
		return nil, nil, err
	}
	return status, tenant, nil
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

// isolationClassEnumNames maps the isolation class words the daemon server
// writes under isolation_class onto the enum names. The web service writes the
// enum name itself, under isolationClass, and needs no mapping.
var isolationClassEnumNames = map[string]string{
	"shared-network":    platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK.String(),
	"dedicated-cluster": platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER.String(),
}

// decodeTenant decodes one tenant, mapping a domain state word onto its
// TENANT_STATE_ enum name and an isolation class word onto its
// TENANT_ISOLATION_CLASS_ enum name first. A word it does not know is dropped.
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
	if class, ok := fields["isolation_class"]; ok {
		var word string
		if json.Unmarshal(class, &word) == nil {
			if name, known := isolationClassEnumNames[word]; known {
				fields["isolation_class"], _ = json.Marshal(name)
			} else {
				delete(fields, "isolation_class")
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
