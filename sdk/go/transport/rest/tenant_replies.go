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

// The daemon answers the tenant reads with its domain JSON: the by-name
// lookup is a bare tenant, the list is {"tenants":[...],"total":n}, and a
// tenant's state is the domain word ("active"), not the enum name. Decoded
// straight into the pb reply, the bare tenant lands as an empty one and the
// state word fails the whole reply.
func init() {
	restResponseDecoders[platformv1.TenantService_GetTenantByName_FullMethodName] = decodeTenantByName
	restResponseDecoders[platformv1.TenantService_ListTenants_FullMethodName] = decodeTenantList
}

// decodeTenantByName accepts the reply wrapped ({"tenant":{...}}) or bare.
func decodeTenantByName(raw []byte, reply interface{}) error {
	var wrapped struct {
		Tenant json.RawMessage `json:"tenant"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && len(wrapped.Tenant) > 0 && string(wrapped.Tenant) != "null" {
		raw = wrapped.Tenant
	}
	tenant, err := decodeTenant(raw)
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
