package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const policyYAML = "rules: []\n"

type iamPolicyRouteCase struct {
	method, verb, path, reply string
	req, want                 proto.Message
	yaml                      bool
}

func iamPolicyRouteCases() []iamPolicyRouteCase {
	const base = "/api/v1/iam/tenants/t1/policies"
	policy := &platformv1.IAMPolicy{Name: "p1", TenantId: "t1", SpecYaml: []byte(policyYAML), Description: "desc", Priority: 5, Labels: map[string]string{"a": "b"}, CreatedAt: timestamppb.New(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))}
	const bare = `{"name":"p1","tenant_id":"t1","spec_yaml":"rules: []\n","description":"desc","priority":5,"labels":{"a":"b"},"created_at":"2025-01-01T00:00:00Z"}`
	return []iamPolicyRouteCase{
		{platformv1.PlatformIAMService_CreatePolicy_FullMethodName, "POST", base, bare, &platformv1.CreateIAMPolicyRequest{TenantId: "t1", Name: "p1", SpecYaml: []byte(policyYAML)}, &platformv1.IAMPolicyResponse{Policy: policy}, true},
		{platformv1.PlatformIAMService_GetPolicy_FullMethodName, "GET", base + "/p1", bare, &platformv1.GetIAMPolicyRequest{TenantId: "t1", PolicyName: "p1"}, &platformv1.IAMPolicyResponse{Policy: policy}, false},
		{platformv1.PlatformIAMService_ListPolicies_FullMethodName, "GET", base + "?limit=7&offset=14", `{"policies":[{"name":"p1","specYaml":"cnVsZXM6IFtdCg=="}],"total":"9"}`, &platformv1.ListIAMPoliciesRequest{TenantId: "t1", Pagination: &platformv1.PaginationRequest{Page: 3, PageSize: 7}}, &platformv1.ListIAMPoliciesResponse{Policies: []*platformv1.IAMPolicy{{Name: "p1", SpecYaml: []byte(policyYAML)}}, Total: 9}, false},
		{platformv1.PlatformIAMService_UpdatePolicy_FullMethodName, "PUT", base + "/p1", bare, &platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", SpecYaml: []byte(policyYAML)}, &platformv1.IAMPolicyResponse{Policy: policy}, true},
		{platformv1.PlatformIAMService_DeletePolicy_FullMethodName, "DELETE", base + "/p1", `{"status":{"success":true,"message":"deleted"}}`, &platformv1.DeleteIAMPolicyRequest{TenantId: "t1", PolicyName: "p1"}, &platformv1.DeleteIAMPolicyResponse{Status: &platformv1.Status{Success: true, Message: "deleted"}}, false},
		{platformv1.PlatformIAMService_ValidatePolicy_FullMethodName, "POST", base + "/validate", `{"valid":false,"errors":["invalid"]}`, &platformv1.ValidateIAMPolicyRequest{TenantId: "t1", SpecYaml: []byte(policyYAML)}, &platformv1.ValidateIAMPolicyResponse{Errors: []string{"invalid"}}, true},
		{platformv1.PlatformIAMService_TestPolicy_FullMethodName, "POST", base + "/test", `{"allowed":true,"matched_policy":"p1","matched_rule":"r1","evaluation_time_ns":123}`, &platformv1.TestIAMPolicyRequest{TenantId: "t1", SubjectId: "u1", Action: "read", Resource: "r1"}, &platformv1.TestIAMPolicyResponse{Allowed: true, MatchedPolicy: "p1", MatchedRule: "r1", EvaluationTimeNs: 123}, false},
	}
}

func TestIAMPolicyRoutes_ResolveToTheServedTenantRoutes(t *testing.T) {
	for _, tc := range iamPolicyRouteCases() {
		t.Run(tc.method, func(t *testing.T) {
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health/live" {
					w.WriteHeader(http.StatusOK)
					return
				}
				if r.Method != tc.verb || r.URL.RequestURI() != tc.path {
					t.Errorf("sent %s %s, want %s %s", r.Method, r.URL.RequestURI(), tc.verb, tc.path)
				}
				if tc.yaml {
					var body map[string]interface{}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode body: %v", err)
					} else {
						if body["spec_yaml"] != policyYAML {
							t.Errorf("spec_yaml = %q, want %q", body["spec_yaml"], policyYAML)
						}
						for _, field := range []string{"tenant_id", "policy_name"} {
							if _, ok := body[field]; ok {
								t.Errorf("path field %s sent in body", field)
							}
						}
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.reply))
			})
			reply := tc.want.ProtoReflect().New().Interface()
			if err := a.Connection().Invoke(context.Background(), tc.method, tc.req, reply); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if !proto.Equal(reply, tc.want) {
				t.Errorf("reply = %v, want %v", reply, tc.want)
			}
		})
	}
}

func TestIAMPolicySpecYAML_TravelsAsText(t *testing.T) {
	for _, tc := range iamPolicyRouteCases() {
		if !tc.yaml {
			continue
		}
		t.Run(tc.method, func(t *testing.T) {
			_, _, body, err := route(tc.method, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]interface{}
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			if fields["spec_yaml"] != policyYAML {
				t.Errorf("spec_yaml = %q, want %q", fields["spec_yaml"], policyYAML)
			}
		})
	}
}

func TestIAMPolicyMissingName_RejectedBeforeTheWire(t *testing.T) {
	for _, tc := range iamPolicyRouteCases() {
		t.Run(tc.method, func(t *testing.T) {
			var hits atomic.Int32
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/health/live" {
					hits.Add(1)
				}
				w.WriteHeader(http.StatusOK)
			})
			for _, field := range []protoreflect.Name{"tenant_id", "policy_name"} {
				missing := proto.Clone(tc.req)
				message := missing.ProtoReflect()
				fd := message.Descriptor().Fields().ByName(field)
				if fd == nil {
					continue
				}
				message.Clear(fd)
				reply := tc.want.ProtoReflect().New().Interface()
				if err := a.Connection().Invoke(context.Background(), tc.method, missing, reply); status.Code(err) != codes.InvalidArgument {
					t.Errorf("missing %s returned %v", field, err)
				}
			}
			if hits.Load() != 0 {
				t.Errorf("missing path fields reached the server")
			}
		})
	}
}

func TestIAMPolicyMalformedReply_Rejected(t *testing.T) {
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"p1","spec_yaml":123}`))
	})
	var reply platformv1.IAMPolicyResponse
	err := a.Connection().Invoke(context.Background(), platformv1.PlatformIAMService_GetPolicy_FullMethodName, &platformv1.GetIAMPolicyRequest{TenantId: "t1", PolicyName: "p1"}, &reply)
	if err == nil {
		t.Fatal("invalid spec_yaml accepted")
	}
}
func TestIAMPolicyPaginationBounds(t *testing.T) {
	for _, tc := range []struct {
		page, size uint32
		query      string
	}{
		{2, 2147483648, "limit=1000&offset=1000"},
		{2147484, 1000, "limit=1000&offset=2147483000"},
		{2147485, 1000, ""},
	} {
		pagination := &platformv1.PaginationRequest{Page: tc.page, PageSize: tc.size}
		for method, req := range map[string]proto.Message{
			platformv1.PlatformIAMService_ListPolicies_FullMethodName: &platformv1.ListIAMPoliciesRequest{TenantId: "t1", Pagination: pagination},
			platformv1.PlatformIAMService_ListTenants_FullMethodName:  &platformv1.ListIAMTenantsRequest{Pagination: pagination},
		} {
			_, path, _, err := route(method, req)
			if tc.query == "" {
				if status.Code(err) != codes.InvalidArgument {
					t.Errorf("%s overflow returned %v", method, err)
				}
			} else if err != nil || !strings.HasSuffix(path, "?"+tc.query) {
				t.Errorf("%s: got %q, %v, want query %q", method, path, err, tc.query)
			}
		}
	}
}

func TestIAMPolicyInvalidDocument(t *testing.T) {
	for _, tc := range iamPolicyRouteCases() {
		if !tc.yaml {
			continue
		}
		m := tc.req.ProtoReflect()
		m.Set(m.Descriptor().Fields().ByName("spec_yaml"), protoreflect.ValueOfBytes([]byte{0xff}))
		if _, _, _, err := route(tc.method, tc.req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s invalid UTF-8 returned %v", tc.method, err)
		}
	}
}
