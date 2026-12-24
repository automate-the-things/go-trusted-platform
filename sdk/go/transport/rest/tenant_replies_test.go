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
	"errors"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestDecodeTenantByName_Bare(t *testing.T) {
	resp := &platformv1.GetTenantByNameResponse{}
	if err := decodeTenantByName([]byte(`{"id":"t-1","name":"acme","state":"active"}`), resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.GetTenant().GetId() != "t-1" || resp.GetTenant().GetName() != "acme" {
		t.Fatalf("tenant = %+v, want id t-1 name acme", resp.GetTenant())
	}
	if resp.GetTenant().GetState() != platformv1.TenantState_TENANT_STATE_ACTIVE {
		t.Fatalf("state = %v, want ACTIVE", resp.GetTenant().GetState())
	}
}

func TestDecodeTenantByName_Wrapped(t *testing.T) {
	resp := &platformv1.GetTenantByNameResponse{}
	raw := `{"tenant":{"id":"t-2","name":"globex","state":"TENANT_STATE_SUSPENDED"}}`
	if err := decodeTenantByName([]byte(raw), resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.GetTenant().GetId() != "t-2" {
		t.Fatalf("id = %q, want t-2", resp.GetTenant().GetId())
	}
	if resp.GetTenant().GetState() != platformv1.TenantState_TENANT_STATE_SUSPENDED {
		t.Fatalf("state = %v, want SUSPENDED", resp.GetTenant().GetState())
	}
}

func TestDecodeTenantByName_UnknownStateWordDropped(t *testing.T) {
	resp := &platformv1.GetTenantByNameResponse{}
	if err := decodeTenantByName([]byte(`{"id":"t-3","state":"frozen"}`), resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.GetTenant().GetId() != "t-3" {
		t.Fatalf("id = %q, want t-3", resp.GetTenant().GetId())
	}
	if resp.GetTenant().GetState() != platformv1.TenantState_TENANT_STATE_UNSPECIFIED {
		t.Fatalf("state = %v, want UNSPECIFIED", resp.GetTenant().GetState())
	}
}

func TestDecodeTenantByName_Errors(t *testing.T) {
	var unmarshal ErrUnmarshalFailed
	if err := decodeTenantByName([]byte(`not json`), &platformv1.GetTenantByNameResponse{}); !errors.As(err, &unmarshal) {
		t.Fatalf("bad JSON: err = %v, want ErrUnmarshalFailed", err)
	}
	var wrongType ErrUnexpectedReplyType
	if err := decodeTenantByName([]byte(`{"id":"t"}`), &platformv1.ListTenantsResponse{}); !errors.As(err, &wrongType) {
		t.Fatalf("wrong reply: err = %v, want ErrUnexpectedReplyType", err)
	}
}

func TestDecodeTenantList(t *testing.T) {
	resp := &platformv1.ListTenantsResponse{}
	raw := `{"tenants":[{"id":"a","state":"active"},{"id":"b","state":"pending"}],"total":7}`
	if err := decodeTenantList([]byte(raw), resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.GetTotal() != 7 || len(resp.GetTenants()) != 2 {
		t.Fatalf("total %d tenants %d, want 7 and 2", resp.GetTotal(), len(resp.GetTenants()))
	}
	if resp.GetTenants()[1].GetId() != "b" || resp.GetTenants()[1].GetState() != platformv1.TenantState_TENANT_STATE_PENDING {
		t.Fatalf("second tenant = %+v, want b PENDING", resp.GetTenants()[1])
	}
}

func TestDecodeTenantList_Errors(t *testing.T) {
	var unmarshal ErrUnmarshalFailed
	if err := decodeTenantList([]byte(`[`), &platformv1.ListTenantsResponse{}); !errors.As(err, &unmarshal) {
		t.Fatalf("bad JSON: err = %v, want ErrUnmarshalFailed", err)
	}
	if err := decodeTenantList([]byte(`{"tenants":[42]}`), &platformv1.ListTenantsResponse{}); !errors.As(err, &unmarshal) {
		t.Fatalf("bad item: err = %v, want ErrUnmarshalFailed", err)
	}
	var wrongType ErrUnexpectedReplyType
	if err := decodeTenantList([]byte(`{"tenants":[]}`), &platformv1.GetTenantByNameResponse{}); !errors.As(err, &wrongType) {
		t.Fatalf("wrong reply: err = %v, want ErrUnexpectedReplyType", err)
	}
}
