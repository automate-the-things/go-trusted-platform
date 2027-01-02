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
	"context"
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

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

// TestDecodeTenant_CarriesVRF reads the vrf object both REST servers write; a
// reply without one, or with a null, reads as no VRF.
func TestDecodeTenant_CarriesVRF(t *testing.T) {
	want := &platformv1.TenantVRF{Name: "vrf-acme", L3Vni: 50001}
	tests := []struct {
		name string
		raw  string
		want *platformv1.TenantVRF
	}{
		{"daemon", `{"id":"t-1","isolation_class":"shared-network","vrf":{"name":"vrf-acme","l3vni":50001}}`, want},
		{"web service", `{"tenant":{"id":"t-1","isolationClass":"TENANT_ISOLATION_CLASS_UNSPECIFIED","vrf":{"name":"vrf-acme","l3vni":50001}}}`, want},
		{"absent", `{"id":"t-1"}`, nil},
		{"null", `{"id":"t-1","vrf":null}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &platformv1.GetTenantByNameResponse{}
			if err := decodeTenantByName([]byte(tt.raw), resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if resp.GetTenant().GetId() != "t-1" || !proto.Equal(resp.GetTenant().GetVrf(), tt.want) {
				t.Errorf("tenant = %v, want t-1 with VRF %v", resp.GetTenant(), tt.want)
			}
		})
	}
}

// TestDecodeTenant_IsolationClassWord covers the two forms a REST reply shows
// the class in: the daemon server's word and the web service's enum name.
func TestDecodeTenant_IsolationClassWord(t *testing.T) {
	const (
		none      = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED
		shared    = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK
		dedicated = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER
	)
	tests := []struct {
		name string
		raw  string
		want platformv1.TenantIsolationClass
	}{
		{"daemon shared-network", `{"id":"t-1","isolation_class":"shared-network"}`, shared},
		{"daemon dedicated-cluster", `{"id":"t-1","isolation_class":"dedicated-cluster"}`, dedicated},
		{"daemon no class", `{"id":"t-1"}`, none},
		{"web service shared-network", `{"id":"t-1","isolationClass":"TENANT_ISOLATION_CLASS_SHARED_NETWORK"}`, shared},
		{"web service dedicated-cluster", `{"id":"t-1","isolationClass":"TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER"}`, dedicated},
		{"web service no class", `{"id":"t-1","isolationClass":"TENANT_ISOLATION_CLASS_UNSPECIFIED"}`, none},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenant, err := decodeTenant([]byte(tt.raw))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if tenant.GetId() != "t-1" {
				t.Errorf("id = %q, want t-1", tenant.GetId())
			}
			if got := tenant.GetIsolationClass(); got != tt.want {
				t.Errorf("isolation class = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecodeTenant_UnknownIsolationClassIsDropped(t *testing.T) {
	for _, raw := range []string{
		`{"id":"t-1","isolation_class":"shared"}`,
		`{"id":"t-1","isolation_class":""}`,
		`{"id":"t-1","isolation_class":null}`,
		`{"id":"t-1","isolationClass":"TENANT_ISOLATION_CLASS_ORBITAL"}`,
	} {
		tenant, err := decodeTenant([]byte(raw))
		if err != nil {
			t.Errorf("%s: decode: %v", raw, err)
			continue
		}
		if tenant.GetId() != "t-1" {
			t.Errorf("%s: id = %q, want t-1", raw, tenant.GetId())
		}
		if got := tenant.GetIsolationClass(); got != platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED {
			t.Errorf("%s: isolation class = %v, want UNSPECIFIED", raw, got)
		}
	}
}

// tenantCalls are the adapter calls whose reply carries one tenant.
var tenantCalls = []struct {
	name      string
	method    string
	req       proto.Message
	newReply  func() proto.Message
	hasStatus bool
}{
	{"get", platformv1.TenantService_GetTenant_FullMethodName,
		&platformv1.GetTenantRequest{TenantId: "t-1"},
		func() proto.Message { return &platformv1.GetTenantResponse{} }, false},
	{"get by name", platformv1.TenantService_GetTenantByName_FullMethodName,
		&platformv1.GetTenantByNameRequest{Name: "acme"},
		func() proto.Message { return &platformv1.GetTenantByNameResponse{} }, false},
	{"create", platformv1.TenantService_CreateTenant_FullMethodName,
		&platformv1.CreateTenantRequest{Name: "acme"},
		func() proto.Message { return &platformv1.CreateTenantResponse{} }, true},
	{"update", platformv1.TenantService_UpdateTenant_FullMethodName,
		&platformv1.UpdateTenantRequest{TenantId: "t-1"},
		func() proto.Message { return &platformv1.UpdateTenantResponse{} }, true},
}

// invokeTenantCall sends one call through the REST adapter to a server that
// answers with body.
func invokeTenantCall(t *testing.T, method string, req, reply proto.Message, body string) error {
	t.Helper()
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	return a.Connection().Invoke(context.Background(), method, req, reply)
}

// TestTenantCalls_BareAndWrappedReplies drives each call through the adapter
// against the daemon's bare tenant and the web service's enveloped reply.
func TestTenantCalls_BareAndWrappedReplies(t *testing.T) {
	const (
		daemon = `{"id":"t-1","name":"acme","display_name":"Acme","state":"active",` +
			`"compute_quota":{"max_vms":5,"max_containers":0,"max_vcpus":0,"max_memory_mb":0,"max_disk_gb":0},` +
			`"created_at":"2026-12-24T00:00:00Z","updated_at":"2026-12-24T00:00:00Z",` +
			`"isolation_class":"dedicated-cluster"}`
		web = `{"code":200,"error":"","success":true,"payload":{"status":{"success":true,"message":"done"},` +
			`"tenant":{"id":"t-1","name":"acme","displayName":"Acme","state":"TENANT_STATE_ACTIVE",` +
			`"computeQuota":{"maxVms":"5"},"isolationClass":"TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER"}}}`
	)
	for _, call := range tenantCalls {
		for form, body := range map[string]string{"bare": daemon, "wrapped": web} {
			t.Run(call.name+" "+form, func(t *testing.T) {
				reply := call.newReply()
				if err := invokeTenantCall(t, call.method, call.req, reply, body); err != nil {
					t.Fatalf("Invoke: %v", err)
				}
				tenant := reply.(interface{ GetTenant() *platformv1.Tenant }).GetTenant()
				if tenant.GetId() != "t-1" || tenant.GetName() != "acme" || tenant.GetDisplayName() != "Acme" {
					t.Errorf("tenant = %v, want t-1 acme Acme", tenant)
				}
				if got := tenant.GetState(); got != platformv1.TenantState_TENANT_STATE_ACTIVE {
					t.Errorf("state = %v, want ACTIVE", got)
				}
				if got := tenant.GetComputeQuota().GetMaxVms(); got != 5 {
					t.Errorf("max vms = %d, want 5", got)
				}
				if got := tenant.GetIsolationClass(); got != platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER {
					t.Errorf("isolation class = %v, want DEDICATED_CLUSTER", got)
				}
				if call.hasStatus && form == "wrapped" {
					status := reply.(interface{ GetStatus() *platformv1.Status }).GetStatus()
					if !status.GetSuccess() || status.GetMessage() != "done" {
						t.Errorf("status = %v, want success done", status)
					}
				}
			})
		}
	}
}

func TestTenantCalls_ReplyWithoutTenant(t *testing.T) {
	for _, call := range tenantCalls {
		t.Run(call.name, func(t *testing.T) {
			reply := call.newReply()
			body := `{"success":true,"payload":{"status":{"success":false,"message":"refused"},"tenant":null}}`
			if err := invokeTenantCall(t, call.method, call.req, reply, body); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if tenant := reply.(interface{ GetTenant() *platformv1.Tenant }).GetTenant(); tenant != nil {
				t.Errorf("tenant = %v, want none", tenant)
			}
			if call.hasStatus {
				if got := reply.(interface{ GetStatus() *platformv1.Status }).GetStatus().GetMessage(); got != "refused" {
					t.Errorf("status message = %q, want refused", got)
				}
			}
		})
	}
}

func TestTenantCalls_DecodeErrors(t *testing.T) {
	for _, call := range tenantCalls {
		decode := restResponseDecoders[call.method]
		var unmarshal ErrUnmarshalFailed
		for _, raw := range []string{`not json`, `{"tenant":42}`, `{"id":"t-1","status":42}`} {
			if err := decode([]byte(raw), call.newReply()); !errors.As(err, &unmarshal) {
				t.Errorf("%s %s: err = %v, want ErrUnmarshalFailed", call.name, raw, err)
			}
		}
		var wrongType ErrUnexpectedReplyType
		if err := decode([]byte(`{"id":"t-1"}`), &platformv1.ListTenantsResponse{}); !errors.As(err, &wrongType) {
			t.Errorf("%s: err = %v, want ErrUnexpectedReplyType", call.name, err)
		} else if wrongType.Method != call.method {
			t.Errorf("%s: method = %q, want %q", call.name, wrongType.Method, call.method)
		}
	}
}
