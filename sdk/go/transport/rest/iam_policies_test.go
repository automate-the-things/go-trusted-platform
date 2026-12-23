package rest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// iamPolicyRouteCase is one IAM policy method sent over REST: the request
// it carries, the method and path the webservice serves it on
// (pkg/webservice/v1/rest/iam/router.go, registerPolicyRoutes) and the
// reply the server answers with.
type iamPolicyRouteCase struct {
	name       string
	grpcMethod string
	req        proto.Message
	resp       proto.Message
	wantMethod string
	wantPath   string
	reply      string
}

const iamPolicyReply = `{"name":"p1","tenant_id":"t1","priority":3,"spec_yaml":"rules: []\n"}`

func iamPolicyRouteCases() []iamPolicyRouteCase {
	return []iamPolicyRouteCase{
		{
			name:       "CreatePolicy",
			grpcMethod: platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
			req:        &platformv1.CreateIAMPolicyRequest{TenantId: "t1", Name: "p1", SpecYaml: []byte("rules: []\n")},
			resp:       &platformv1.IAMPolicyResponse{},
			wantMethod: http.MethodPost,
			wantPath:   "/api/v1/iam/tenants/t1/policies",
			reply:      iamPolicyReply,
		},
		{
			name:       "ListPolicies",
			grpcMethod: platformv1.PlatformIAMService_ListPolicies_FullMethodName,
			req:        &platformv1.ListIAMPoliciesRequest{TenantId: "t1"},
			resp:       &platformv1.ListIAMPoliciesResponse{},
			wantMethod: http.MethodGet,
			wantPath:   "/api/v1/iam/tenants/t1/policies",
			reply:      `{"policies":[{"name":"p1"}],"total":"1"}`,
		},
		{
			name:       "GetPolicy",
			grpcMethod: platformv1.PlatformIAMService_GetPolicy_FullMethodName,
			req:        &platformv1.GetIAMPolicyRequest{TenantId: "t1", PolicyName: "p1"},
			resp:       &platformv1.IAMPolicyResponse{},
			wantMethod: http.MethodGet,
			wantPath:   "/api/v1/iam/tenants/t1/policies/p1",
			reply:      iamPolicyReply,
		},
		{
			name:       "UpdatePolicy",
			grpcMethod: platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			req:        &platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", Priority: proto.Int32(3)},
			resp:       &platformv1.IAMPolicyResponse{},
			wantMethod: http.MethodPut,
			wantPath:   "/api/v1/iam/tenants/t1/policies/p1",
			reply:      iamPolicyReply,
		},
		{
			name:       "DeletePolicy",
			grpcMethod: platformv1.PlatformIAMService_DeletePolicy_FullMethodName,
			req:        &platformv1.DeleteIAMPolicyRequest{TenantId: "t1", PolicyName: "p1"},
			resp:       &platformv1.DeleteIAMPolicyResponse{},
			wantMethod: http.MethodDelete,
			wantPath:   "/api/v1/iam/tenants/t1/policies/p1",
			reply:      `{"status":{"success":true}}`,
		},
		{
			name:       "ValidatePolicy",
			grpcMethod: platformv1.PlatformIAMService_ValidatePolicy_FullMethodName,
			req:        &platformv1.ValidateIAMPolicyRequest{TenantId: "t1", SpecYaml: []byte("rules: []\n")},
			resp:       &platformv1.ValidateIAMPolicyResponse{},
			wantMethod: http.MethodPost,
			wantPath:   "/api/v1/iam/tenants/t1/policies/validate",
			reply:      `{"valid":false,"errors":["bad rule"]}`,
		},
		{
			name:       "TestPolicy",
			grpcMethod: platformv1.PlatformIAMService_TestPolicy_FullMethodName,
			req: &platformv1.TestIAMPolicyRequest{
				TenantId: "t1", SubjectId: "u1", Action: "read", Resource: "doc",
			},
			resp:       &platformv1.TestIAMPolicyResponse{},
			wantMethod: http.MethodPost,
			wantPath:   "/api/v1/iam/tenants/t1/policies/test",
			reply:      `{"allowed":true,"matched_policy":"p1","matched_rule":"r1","evaluation_time_ns":42}`,
		},
	}
}

// policyBodyRecorder answers every API request with reply and records the
// last API request's method, path and JSON body object.
type policyBodyRecorder struct {
	method, path string
	body         map[string]json.RawMessage
}

func (p *policyBodyRecorder) handler(t *testing.T, reply string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health/live" {
			w.WriteHeader(http.StatusOK)
			return
		}
		p.method, p.path, p.body = r.Method, r.URL.Path, nil
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &p.body); err != nil {
				t.Errorf("body %q is not a JSON object: %v", raw, err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply))
	}
}

// TestIAMPolicyRoutes_ResolveToTheServedTenantRoutes: each policy method
// reaches the tenant-scoped route the webservice serves, with the tenant
// and the policy name in the path and not in the body. Without a route the
// adapter derived POST /api/v1/platformiam/<method>, which no server
// serves (#1958).
func TestIAMPolicyRoutes_ResolveToTheServedTenantRoutes(t *testing.T) {
	for _, tc := range iamPolicyRouteCases() {
		t.Run(tc.name, func(t *testing.T) {
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, tc.reply))

			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if rec.method != tc.wantMethod || rec.path != tc.wantPath {
				t.Errorf("sent %s %s, want %s %s", rec.method, rec.path, tc.wantMethod, tc.wantPath)
			}
			for _, field := range []string{"tenant_id", "tenantId", "policy_name", "policyName"} {
				if _, ok := rec.body[field]; ok {
					t.Errorf("body carries path field %q: %v", field, rec.body)
				}
			}
		})
	}
}

// TestIAMPolicyReplies_DecodeIntoTheProtoResponse: every reply lands in its
// proto response.
func TestIAMPolicyReplies_DecodeIntoTheProtoResponse(t *testing.T) {
	for _, tc := range iamPolicyRouteCases() {
		t.Run(tc.name, func(t *testing.T) {
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, tc.reply))
			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			switch resp := tc.resp.(type) {
			case *platformv1.IAMPolicyResponse:
				p := resp.GetPolicy()
				if p.GetName() != "p1" || p.GetTenantId() != "t1" || p.GetPriority() != 3 {
					t.Errorf("policy = %v, want p1 of t1 at priority 3", p)
				}
			case *platformv1.ListIAMPoliciesResponse:
				if len(resp.GetPolicies()) != 1 || resp.GetPolicies()[0].GetName() != "p1" || resp.GetTotal() != 1 {
					t.Errorf("list = %v, want one policy p1", resp)
				}
			case *platformv1.DeleteIAMPolicyResponse:
				if !resp.GetStatus().GetSuccess() {
					t.Errorf("status = %v, want success", resp.GetStatus())
				}
			case *platformv1.ValidateIAMPolicyResponse:
				if resp.GetValid() || len(resp.GetErrors()) != 1 || resp.GetErrors()[0] != "bad rule" {
					t.Errorf("validate = %v, want invalid with one error", resp)
				}
			case *platformv1.TestIAMPolicyResponse:
				if !resp.GetAllowed() || resp.GetMatchedPolicy() != "p1" || resp.GetMatchedRule() != "r1" ||
					resp.GetEvaluationTimeNs() != 42 {
					t.Errorf("test = %v, want allowed by p1/r1 in 42ns", resp)
				}
			default:
				t.Fatalf("unexpected reply type %T", resp)
			}
		})
	}
}

// TestIAMPolicySpecYAML_TravelsAsText: the handlers read and answer
// spec_yaml as a plain string, so the SDK sends the document as text, not
// the base64 a bytes field marshals to, and reads it back as text.
func TestIAMPolicySpecYAML_TravelsAsText(t *testing.T) {
	const doc = "rules:\n  - effect: allow\n"
	requests := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
		reply      string
	}{
		{"CreatePolicy", platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
			&platformv1.CreateIAMPolicyRequest{TenantId: "t1", Name: "p1", SpecYaml: []byte(doc)},
			&platformv1.IAMPolicyResponse{}, iamPolicyReply},
		{"UpdatePolicy", platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			&platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", SpecYaml: []byte(doc)},
			&platformv1.IAMPolicyResponse{}, iamPolicyReply},
		{"ValidatePolicy", platformv1.PlatformIAMService_ValidatePolicy_FullMethodName,
			&platformv1.ValidateIAMPolicyRequest{TenantId: "t1", SpecYaml: []byte(doc)},
			&platformv1.ValidateIAMPolicyResponse{}, `{"valid":true}`},
	}
	for _, tc := range requests {
		t.Run(tc.name+" request", func(t *testing.T) {
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, tc.reply))
			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			var got string
			if err := json.Unmarshal(rec.body["spec_yaml"], &got); err != nil {
				t.Fatalf("spec_yaml %s is not a JSON string: %v", rec.body["spec_yaml"], err)
			}
			if got != doc {
				t.Errorf("spec_yaml = %q, want the text %q", got, doc)
			}
		})
	}

	replies := []struct {
		name       string
		grpcMethod string
		req        proto.Message
	}{
		{"CreatePolicy", platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
			&platformv1.CreateIAMPolicyRequest{TenantId: "t1", Name: "p1", SpecYaml: []byte(doc)}},
		{"GetPolicy", platformv1.PlatformIAMService_GetPolicy_FullMethodName,
			&platformv1.GetIAMPolicyRequest{TenantId: "t1", PolicyName: "p1"}},
		{"UpdatePolicy", platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			&platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", Priority: proto.Int32(2)}},
	}
	reply, err := json.Marshal(map[string]any{"name": "p1", "tenant_id": "t1", "spec_yaml": doc})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range replies {
		t.Run(tc.name+" reply", func(t *testing.T) {
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, string(reply)))
			resp := &platformv1.IAMPolicyResponse{}
			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if got := string(resp.GetPolicy().GetSpecYaml()); got != doc {
				t.Errorf("spec_yaml = %q, want the text %q", got, doc)
			}
			if resp.GetPolicy().GetName() != "p1" {
				t.Errorf("name = %q, want p1", resp.GetPolicy().GetName())
			}
		})
	}
}

// TestIAMPolicySpecYAML_InvalidUTF8Refused: JSON would rewrite the offending
// bytes as U+FFFD, so the document is refused before anything is sent (#3538).
func TestIAMPolicySpecYAML_InvalidUTF8Refused(t *testing.T) {
	spec := []byte("rules:\n  - resource: caf\xe9\n")
	cases := []struct {
		name, grpcMethod string
		req, resp        proto.Message
	}{
		{"CreatePolicy", platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
			&platformv1.CreateIAMPolicyRequest{TenantId: "t1", Name: "p1", SpecYaml: spec},
			&platformv1.IAMPolicyResponse{}},
		{"UpdatePolicy", platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			&platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", SpecYaml: spec},
			&platformv1.IAMPolicyResponse{}},
		{"ValidatePolicy", platformv1.PlatformIAMService_ValidatePolicy_FullMethodName,
			&platformv1.ValidateIAMPolicyRequest{TenantId: "t1", SpecYaml: spec},
			&platformv1.ValidateIAMPolicyResponse{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, `{}`))
			err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp)
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("err = %v, want InvalidArgument", err)
			}
			if rec.method != "" {
				t.Errorf("sent %s %s; the request must not leave the client", rec.method, rec.path)
			}
		})
	}
}

// TestIAMPolicyUpdate_OmitsUnsetFields: the handler changes every key the
// update body names, so the SDK leaves out an unset description or priority, an
// empty spec_yaml and empty labels, and keeps an explicit zero or empty one.
func TestIAMPolicyUpdate_OmitsUnsetFields(t *testing.T) {
	cases := []struct {
		name     string
		req      *platformv1.UpdateIAMPolicyRequest
		wantKeys []string
	}{
		{"nothing set", &platformv1.UpdateIAMPolicyRequest{}, nil},
		{"priority only", &platformv1.UpdateIAMPolicyRequest{Priority: proto.Int32(5)}, []string{"priority"}},
		{"description only", &platformv1.UpdateIAMPolicyRequest{Description: proto.String("d")}, []string{"description"}},
		{"zero priority", &platformv1.UpdateIAMPolicyRequest{Priority: proto.Int32(0)}, []string{"priority"}},
		{"empty description", &platformv1.UpdateIAMPolicyRequest{Description: proto.String("")}, []string{"description"}},
		{"labels only", &platformv1.UpdateIAMPolicyRequest{Labels: map[string]string{"k": "v"}}, []string{"labels"}},
		{"spec only", &platformv1.UpdateIAMPolicyRequest{SpecYaml: []byte("rules: []")}, []string{"spec_yaml"}},
		{"all set", &platformv1.UpdateIAMPolicyRequest{
			Description: proto.String("d"), Priority: proto.Int32(5), SpecYaml: []byte("rules: []"), Labels: map[string]string{"k": "v"},
		}, []string{"description", "labels", "priority", "spec_yaml"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.req.TenantId, tc.req.PolicyName = "t1", "p1"
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, iamPolicyReply))
			if err := a.Connection().Invoke(context.Background(),
				platformv1.PlatformIAMService_UpdatePolicy_FullMethodName, tc.req, &platformv1.IAMPolicyResponse{}); err != nil {
				t.Fatalf("UpdatePolicy: %v", err)
			}
			want := map[string]bool{}
			for _, k := range tc.wantKeys {
				want[k] = true
			}
			for k := range rec.body {
				if !want[k] {
					t.Errorf("body names %q, which the caller did not set: %v", k, rec.body)
				}
			}
			for k := range want {
				if _, ok := rec.body[k]; !ok {
					t.Errorf("body lacks %q, which the caller set: %v", k, rec.body)
				}
			}
		})
	}
}

// TestIAMPolicyMissingName_RejectedBeforeTheWire: a missing tenant or
// policy name is refused with InvalidArgument and never reaches the server,
// which would otherwise see a shorter path (a collection) or an empty
// segment.
func TestIAMPolicyMissingName_RejectedBeforeTheWire(t *testing.T) {
	cases := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
	}{
		{"GetPolicy", platformv1.PlatformIAMService_GetPolicy_FullMethodName,
			&platformv1.GetIAMPolicyRequest{TenantId: "t1"}, &platformv1.IAMPolicyResponse{}},
		{"UpdatePolicy", platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			&platformv1.UpdateIAMPolicyRequest{TenantId: "t1", Priority: proto.Int32(1)}, &platformv1.IAMPolicyResponse{}},
		{"DeletePolicy", platformv1.PlatformIAMService_DeletePolicy_FullMethodName,
			&platformv1.DeleteIAMPolicyRequest{TenantId: "t1"}, &platformv1.DeleteIAMPolicyResponse{}},
		{"CreatePolicy no tenant", platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
			&platformv1.CreateIAMPolicyRequest{Name: "p1", SpecYaml: []byte("x")}, &platformv1.IAMPolicyResponse{}},
		{"ListPolicies no tenant", platformv1.PlatformIAMService_ListPolicies_FullMethodName,
			&platformv1.ListIAMPoliciesRequest{}, &platformv1.ListIAMPoliciesResponse{}},
		{"GetPolicy no tenant", platformv1.PlatformIAMService_GetPolicy_FullMethodName,
			&platformv1.GetIAMPolicyRequest{PolicyName: "p1"}, &platformv1.IAMPolicyResponse{}},
		{"UpdatePolicy no tenant", platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			&platformv1.UpdateIAMPolicyRequest{PolicyName: "p1", Priority: proto.Int32(1)}, &platformv1.IAMPolicyResponse{}},
		{"DeletePolicy no tenant", platformv1.PlatformIAMService_DeletePolicy_FullMethodName,
			&platformv1.DeleteIAMPolicyRequest{PolicyName: "p1"}, &platformv1.DeleteIAMPolicyResponse{}},
		{"ValidatePolicy no tenant", platformv1.PlatformIAMService_ValidatePolicy_FullMethodName,
			&platformv1.ValidateIAMPolicyRequest{SpecYaml: []byte("x")}, &platformv1.ValidateIAMPolicyResponse{}},
		{"TestPolicy no tenant", platformv1.PlatformIAMService_TestPolicy_FullMethodName,
			&platformv1.TestIAMPolicyRequest{SubjectId: "u1", Action: "read", Resource: "doc"},
			&platformv1.TestIAMPolicyResponse{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var apiHits int
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/health/live" {
					apiHits++
				}
				w.WriteHeader(http.StatusOK)
			})

			err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp)
			if err == nil {
				t.Fatal("expected an error for the missing identifier, got nil")
			}
			if st, _ := status.FromError(err); st == nil || st.Code() != codes.InvalidArgument {
				t.Errorf("status = %v, want InvalidArgument", st)
			}
			if apiHits != 0 {
				t.Errorf("server saw %d API hits; want 0 -- the request must not leave the client", apiHits)
			}
		})
	}
}

// TestIAMPolicyPathSegments_RejectedBeforeTheWire: a tenant or policy name
// the server's router would clean into another path is refused with
// InvalidArgument and never sent (#3538).
func TestIAMPolicyPathSegments_RejectedBeforeTheWire(t *testing.T) {
	const deletePolicy = platformv1.PlatformIAMService_DeletePolicy_FullMethodName
	cases := []struct {
		name, tenant, policy string
		refused              bool
	}{
		{"dot", "t1", ".", true},
		{"dot dot", "t1", "..", true},
		{"dot dot after a slash", "t1", "p1/..", true},
		{"leading slash", "t1", "/p1", true},
		{"dot dot tenant", "..", "p1", true},
		{"dots inside a name", "t1", "p.1..x", false},
		{"three dots", "t1", "...", false},
		{"escaped dot is a plain name", "t1", "%2E", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, `{"status":{"success":true}}`))
			err := a.Connection().Invoke(context.Background(), deletePolicy,
				&platformv1.DeleteIAMPolicyRequest{TenantId: tc.tenant, PolicyName: tc.policy},
				&platformv1.DeleteIAMPolicyResponse{})
			if !tc.refused {
				if err != nil {
					t.Fatalf("DeletePolicy: %v", err)
				}
				if want := "/api/v1/iam/tenants/" + tc.tenant + "/policies/" + tc.policy; rec.path != want {
					t.Errorf("path = %q, want %q", rec.path, want)
				}
				return
			}
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("err = %v, want InvalidArgument", err)
			}
			if rec.method != "" {
				t.Errorf("sent %s %s; the request must not leave the client", rec.method, rec.path)
			}
		})
	}
}

// TestIAMListPolicies_SendsPaginationAsLimitAndOffset: the IAM handlers read
// pagination only from the limit and offset query parameters.
func TestIAMListPolicies_SendsPaginationAsLimitAndOffset(t *testing.T) {
	var gotQuery string
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/iam/tenants/t1/policies" {
			gotQuery = r.URL.RawQuery
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"policies":[],"total":"0"}`))
	})
	req := &platformv1.ListIAMPoliciesRequest{TenantId: "t1", Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 7}}
	if err := a.Connection().Invoke(context.Background(),
		platformv1.PlatformIAMService_ListPolicies_FullMethodName, req, &platformv1.ListIAMPoliciesResponse{}); err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	if gotQuery != "limit=7&offset=7" {
		t.Errorf("query = %q, want limit=7&offset=7", gotQuery)
	}
}

// TestIAMLists_LargePagination: the limit goes out capped as the offset
// calculation caps it, and an offset past the int32 the handlers parse is
// refused instead of listing the first page (#3538).
func TestIAMLists_LargePagination(t *testing.T) {
	lists := []struct {
		name, grpcMethod string
		req              func(*platformv1.PaginationRequest) proto.Message
		resp             proto.Message
	}{
		{"policies", platformv1.PlatformIAMService_ListPolicies_FullMethodName,
			func(p *platformv1.PaginationRequest) proto.Message {
				return &platformv1.ListIAMPoliciesRequest{TenantId: "t1", Pagination: p}
			}, &platformv1.ListIAMPoliciesResponse{}},
		{"apps", platformv1.PlatformIAMService_ListApps_FullMethodName,
			func(p *platformv1.PaginationRequest) proto.Message {
				return &platformv1.ListIAMAppsRequest{TenantId: "t1", Pagination: p}
			}, &platformv1.ListIAMAppsResponse{}},
	}
	cases := []struct {
		name       string
		page, size uint32
		wantQuery  string
		refused    bool
	}{
		{"size past int32", 2, 1 << 31, "limit=1000&offset=1000", false},
		{"size past the server maximum", 3, 5000, "limit=1000&offset=2000", false},
		{"first page", 1, 1 << 31, "limit=1000", false},
		{"default size", 2, 0, "offset=50", false},
		{"last addressable offset", 1 << 31, 1, "limit=1&offset=2147483647", false},
		{"offset one past int32", 1<<31 + 1, 1, "", true},
		{"offset far past int32", 1<<32 - 1, 1000, "", true},
	}
	for _, list := range lists {
		for _, tc := range cases {
			t.Run(list.name+" "+tc.name, func(t *testing.T) {
				var queries []string
				a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/health/live" {
						queries = append(queries, r.URL.RawQuery)
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"total":"0"}`))
				})
				err := a.Connection().Invoke(context.Background(), list.grpcMethod,
					list.req(&platformv1.PaginationRequest{Page: tc.page, PageSize: tc.size}), list.resp)
				if tc.refused {
					if status.Code(err) != codes.InvalidArgument || len(queries) != 0 {
						t.Fatalf("err = %v after requests %q, want InvalidArgument and none sent", err, queries)
					}
					return
				}
				if err != nil {
					t.Fatalf("Invoke: %v", err)
				}
				if len(queries) != 1 || queries[0] != tc.wantQuery {
					t.Errorf("queries = %q, want %q", queries, tc.wantQuery)
				}
			})
		}
	}
}
