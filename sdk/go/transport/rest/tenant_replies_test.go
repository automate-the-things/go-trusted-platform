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

// TestDecodeTenant_CreatedIsPending: the daemon serializes a new tenant's
// state as "created" (tenant.StateCreated); both REST reply shapes decode it
// to PENDING, as the gRPC server maps it, not UNSPECIFIED (#3359).
func TestDecodeTenant_CreatedIsPending(t *testing.T) {
	for _, raw := range []string{
		`{"id":"t-1","name":"acme","state":"created"}`,
		`{"tenant":{"id":"t-1","name":"acme","state":"created"}}`,
	} {
		resp := &platformv1.GetTenantByNameResponse{}
		if err := decodeTenantByName([]byte(raw), resp); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		if resp.GetTenant().GetState() != platformv1.TenantState_TENANT_STATE_PENDING {
			t.Fatalf("%s: state = %v, want PENDING", raw, resp.GetTenant().GetState())
		}
	}
	list := &platformv1.ListTenantsResponse{}
	if err := decodeTenantList([]byte(`{"tenants":[{"id":"a","state":"created"}],"total":1}`), list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.GetTenants()) != 1 || list.GetTenants()[0].GetState() != platformv1.TenantState_TENANT_STATE_PENDING {
		t.Fatalf("list = %+v, want one PENDING tenant", list.GetTenants())
	}
}

// TestDecodeCreateTenant_KeepsTheOuterStatus: a wrapped create reply's
// status reaches CreateTenantResponse.Status beside its tenant; a bare
// tenant leaves it nil, and a malformed status fails the reply (#3359).
func TestDecodeCreateTenant_KeepsTheOuterStatus(t *testing.T) {
	decode := restResponseDecoders[platformv1.TenantService_CreateTenant_FullMethodName]
	resp := &platformv1.CreateTenantResponse{}
	raw := `{"status":{"success":true,"message":"created"},"tenant":{"id":"t-1","state":"active"}}`
	if err := decode([]byte(raw), resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.GetStatus().GetSuccess() || resp.GetStatus().GetMessage() != "created" {
		t.Fatalf("status = %+v, want success with message created", resp.GetStatus())
	}
	if resp.GetTenant().GetId() != "t-1" {
		t.Fatalf("tenant = %+v, want id t-1", resp.GetTenant())
	}
	bare := &platformv1.CreateTenantResponse{}
	if err := decode([]byte(`{"id":"t-2","state":"active"}`), bare); err != nil {
		t.Fatalf("bare decode: %v", err)
	}
	if bare.GetStatus() != nil {
		t.Fatalf("bare status = %+v, want nil", bare.GetStatus())
	}
	var unmarshal ErrUnmarshalFailed
	bad := `{"status":{"success":"yes"},"tenant":{"id":"t-3"}}`
	if err := decode([]byte(bad), &platformv1.CreateTenantResponse{}); !errors.As(err, &unmarshal) {
		t.Fatalf("bad status: err = %v, want ErrUnmarshalFailed", err)
	}
}

// TestDecodeCreateAndGetTenant_BareOrWrapped: the daemon answers a create
// and a read by id with a bare tenant whose state is the domain word; the
// registered decoders take it, or the wrapped reply, to the tenant with its
// id and the PENDING state, not an empty tenant or a failed reply (#3359).
func TestDecodeCreateAndGetTenant_BareOrWrapped(t *testing.T) {
	bare := `{"id":"t-1","name":"a","state":"created"}`
	wrapped := `{"tenant":` + bare + `}`
	type tenantReply interface{ GetTenant() *platformv1.Tenant }
	for method, newReply := range map[string]func() tenantReply{
		platformv1.TenantService_CreateTenant_FullMethodName: func() tenantReply { return &platformv1.CreateTenantResponse{} },
		platformv1.TenantService_GetTenant_FullMethodName:    func() tenantReply { return &platformv1.GetTenantResponse{} },
	} {
		decode, ok := restResponseDecoders[method]
		if !ok {
			t.Fatalf("%s: no REST reply decoder registered", method)
		}
		for _, raw := range []string{bare, wrapped} {
			reply := newReply()
			if err := decode([]byte(raw), reply); err != nil {
				t.Fatalf("%s %s: %v", method, raw, err)
			}
			if reply.GetTenant().GetId() != "t-1" || reply.GetTenant().GetName() != "a" {
				t.Fatalf("%s %s: tenant = %+v, want id t-1 name a", method, raw, reply.GetTenant())
			}
			if reply.GetTenant().GetState() != platformv1.TenantState_TENANT_STATE_PENDING {
				t.Fatalf("%s %s: state = %v, want PENDING", method, raw, reply.GetTenant().GetState())
			}
		}
		var wrongType ErrUnexpectedReplyType
		if err := decode([]byte(bare), &platformv1.ListTenantsResponse{}); !errors.As(err, &wrongType) {
			t.Fatalf("%s wrong reply: err = %v, want ErrUnexpectedReplyType", method, err)
		}
		var unmarshal ErrUnmarshalFailed
		if err := decode([]byte(`not json`), newReply()); !errors.As(err, &unmarshal) {
			t.Fatalf("%s bad JSON: err = %v, want ErrUnmarshalFailed", method, err)
		}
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
