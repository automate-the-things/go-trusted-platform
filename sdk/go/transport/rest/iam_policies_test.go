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

package rest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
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
			req:        &platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", Priority: 3},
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
			&platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", Priority: 2}},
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

// TestIAMPolicyUpdate_OmitsUnsetFields: the handler changes every key the
// update body names, so the SDK leaves out an empty description, a zero
// priority, an empty spec_yaml and empty labels.
func TestIAMPolicyUpdate_OmitsUnsetFields(t *testing.T) {
	cases := []struct {
		name     string
		req      *platformv1.UpdateIAMPolicyRequest
		wantKeys []string
	}{
		{"nothing set", &platformv1.UpdateIAMPolicyRequest{}, nil},
		{"priority only", &platformv1.UpdateIAMPolicyRequest{Priority: 5}, []string{"priority"}},
		{"description only", &platformv1.UpdateIAMPolicyRequest{Description: "d"}, []string{"description"}},
		{"labels only", &platformv1.UpdateIAMPolicyRequest{Labels: map[string]string{"k": "v"}}, []string{"labels"}},
		{"spec only", &platformv1.UpdateIAMPolicyRequest{SpecYaml: []byte("rules: []")}, []string{"spec_yaml"}},
		{"all set", &platformv1.UpdateIAMPolicyRequest{
			Description: "d", Priority: 5, SpecYaml: []byte("rules: []"), Labels: map[string]string{"k": "v"},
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
			&platformv1.UpdateIAMPolicyRequest{TenantId: "t1", Priority: 1}, &platformv1.IAMPolicyResponse{}},
		{"DeletePolicy", platformv1.PlatformIAMService_DeletePolicy_FullMethodName,
			&platformv1.DeleteIAMPolicyRequest{TenantId: "t1"}, &platformv1.DeleteIAMPolicyResponse{}},
		{"CreatePolicy no tenant", platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
			&platformv1.CreateIAMPolicyRequest{Name: "p1", SpecYaml: []byte("x")}, &platformv1.IAMPolicyResponse{}},
		{"ListPolicies no tenant", platformv1.PlatformIAMService_ListPolicies_FullMethodName,
			&platformv1.ListIAMPoliciesRequest{}, &platformv1.ListIAMPoliciesResponse{}},
		{"GetPolicy no tenant", platformv1.PlatformIAMService_GetPolicy_FullMethodName,
			&platformv1.GetIAMPolicyRequest{PolicyName: "p1"}, &platformv1.IAMPolicyResponse{}},
		{"UpdatePolicy no tenant", platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			&platformv1.UpdateIAMPolicyRequest{PolicyName: "p1", Priority: 1}, &platformv1.IAMPolicyResponse{}},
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

// iamPolicyNameRequests builds, for each method that carries {id} in its
// path, the request that names policy.
func iamPolicyNameRequests(policy string) []iamPolicyRouteCase {
	return []iamPolicyRouteCase{
		{
			name:       "GetPolicy",
			grpcMethod: platformv1.PlatformIAMService_GetPolicy_FullMethodName,
			req:        &platformv1.GetIAMPolicyRequest{TenantId: "t1", PolicyName: policy},
			resp:       &platformv1.IAMPolicyResponse{},
			reply:      iamPolicyReply,
		},
		{
			name:       "UpdatePolicy",
			grpcMethod: platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			req:        &platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: policy, Priority: 1},
			resp:       &platformv1.IAMPolicyResponse{},
			reply:      iamPolicyReply,
		},
		{
			name:       "DeletePolicy",
			grpcMethod: platformv1.PlatformIAMService_DeletePolicy_FullMethodName,
			req:        &platformv1.DeleteIAMPolicyRequest{TenantId: "t1", PolicyName: policy},
			resp:       &platformv1.DeleteIAMPolicyResponse{},
			reply:      `{"status":{"success":true}}`,
		},
	}
}

// iamPolicyCreateRequest builds the request that creates a policy of name.
func iamPolicyCreateRequest(name string) iamPolicyRouteCase {
	return iamPolicyRouteCase{
		name:       "CreatePolicy",
		grpcMethod: platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
		req:        &platformv1.CreateIAMPolicyRequest{TenantId: "t1", Name: name, SpecYaml: []byte("rules: []\n")},
		resp:       &platformv1.IAMPolicyResponse{},
		reply:      iamPolicyReply,
	}
}

// requireRefusedBeforeTheWire sends tc and requires InvalidArgument with
// wantMessage in its text and no API request at the server.
func requireRefusedBeforeTheWire(t *testing.T, tc iamPolicyRouteCase, wantMessage string) {
	t.Helper()
	var apiHits atomic.Int64
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health/live" {
			apiHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(tc.reply))
	})

	err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp)
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("err = %v, want InvalidArgument", err)
	}
	if err != nil && !strings.Contains(err.Error(), wantMessage) {
		t.Errorf("err = %q, want it to contain %q", err, wantMessage)
	}
	if n := apiHits.Load(); n != 0 {
		t.Errorf("server saw %d API requests, want 0", n)
	}
}

// TestIAMPolicyPathSegments_RejectedBeforeTheWire: a router resolves the
// segments ".", ".." and "" to another path, so a policy name with one of
// them is refused with the reason before anything is sent. A name with dots among other
// characters, or of three dots, is an ordinary segment.
func TestIAMPolicyPathSegments_RejectedBeforeTheWire(t *testing.T) {
	for _, policy := range []string{".", "..", "a/..", "./a", "a//b", "a/", "/"} {
		for _, tc := range iamPolicyNameRequests(policy) {
			t.Run(tc.name+" "+policy, func(t *testing.T) {
				requireRefusedBeforeTheWire(t, tc, strconv.Quote(policy)+" cannot be used as a path segment")
			})
		}
	}
	for _, policy := range []string{"a.b", "...", ".a", "a.."} {
		for _, tc := range iamPolicyNameRequests(policy) {
			t.Run(tc.name+" "+policy, func(t *testing.T) {
				rec := &policyBodyRecorder{}
				a, _ := adapterAgainst(t, rec.handler(t, tc.reply))
				if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
					t.Fatalf("Invoke: %v", err)
				}
				if want := "/api/v1/iam/tenants/t1/policies/" + policy; rec.path != want {
					t.Errorf("path = %q, want %q", rec.path, want)
				}
			})
		}
	}
}

// TestIAMPolicyCreateName_RefusedWhenNoPathCarriesIt: the server accepts any
// non-empty name, and a policy whose name no path can carry could not be read
// or deleted over REST, so Create refuses the names the other methods refuse.
func TestIAMPolicyCreateName_RefusedWhenNoPathCarriesIt(t *testing.T) {
	create := iamPolicyCreateRequest
	for _, name := range []string{".", "..", "a/..", "./a", "a//b", "a/", "/"} {
		t.Run("refused "+name, func(t *testing.T) {
			requireRefusedBeforeTheWire(t, create(name), "name "+strconv.Quote(name)+" cannot be used as a path segment")
		})
	}
	for _, name := range []string{"a.b", "...", "p1"} {
		t.Run("sent "+name, func(t *testing.T) {
			tc := create(name)
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, tc.reply))
			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if got, want := string(rec.body["name"]), strconv.Quote(name); got != want {
				t.Errorf("name = %s, want %s", got, want)
			}
		})
	}
}

// TestIAMPolicyName_InvalidUTF8Refused: Create sends the name as a JSON
// string, in which bytes that are not UTF-8 would be replaced, and the other
// methods send it in the path, which carries them as they are. Every method
// refuses such a name before anything is sent, so they all name one policy. A
// valid name with characters outside ASCII arrives unchanged.
func TestIAMPolicyName_InvalidUTF8Refused(t *testing.T) {
	for _, name := range []string{"caf\xe9", "\xff", "a\xc3", "\xed\xa0\x80", "../\xff"} {
		create := iamPolicyCreateRequest(name)
		t.Run(create.name+" "+strconv.Quote(name), func(t *testing.T) {
			requireRefusedBeforeTheWire(t, create, "name "+strconv.Quote(name)+" is not valid UTF-8")
		})
		for _, tc := range iamPolicyNameRequests(name) {
			t.Run(tc.name+" "+strconv.Quote(name), func(t *testing.T) {
				requireRefusedBeforeTheWire(t, tc, "policy_name "+strconv.Quote(name)+" is not valid UTF-8")
			})
		}
	}
	for _, name := range []string{"café", "方針", "\U0001F512", "a\u2028b", "\uFFFD", "<&>"} {
		create := iamPolicyCreateRequest(name)
		t.Run(create.name+" sent "+strconv.Quote(name), func(t *testing.T) {
			rec := &policyBodyRecorder{}
			a, _ := adapterAgainst(t, rec.handler(t, create.reply))
			if err := a.Connection().Invoke(context.Background(), create.grpcMethod, create.req, create.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			var got string
			if err := json.Unmarshal(rec.body["name"], &got); err != nil {
				t.Fatalf("name %s is not a JSON string: %v", rec.body["name"], err)
			}
			if got != name {
				t.Errorf("name = %q, want %q", got, name)
			}
		})
		for _, tc := range iamPolicyNameRequests(name) {
			t.Run(tc.name+" sent "+strconv.Quote(name), func(t *testing.T) {
				rec := &policyBodyRecorder{}
				a, _ := adapterAgainst(t, rec.handler(t, tc.reply))
				if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
					t.Fatalf("Invoke: %v", err)
				}
				if want := "/api/v1/iam/tenants/t1/policies/" + name; rec.path != want {
					t.Errorf("path = %q, want %q", rec.path, want)
				}
			})
		}
	}
}

// TestIAMPolicyEmptyName_RefusedBeforeTheWire: Create has the name in its body
// only, so its check refuses an empty one. The route of the other methods
// refuses it as a path parameter that is not set.
func TestIAMPolicyEmptyName_RefusedBeforeTheWire(t *testing.T) {
	create := iamPolicyCreateRequest("")
	t.Run(create.name, func(t *testing.T) {
		requireRefusedBeforeTheWire(t, create, "name is not set")
	})
	for _, tc := range iamPolicyNameRequests("") {
		t.Run(tc.name, func(t *testing.T) {
			requireRefusedBeforeTheWire(t, tc, "requires non-zero policy_name for templated REST route")
		})
	}
}

// iamPolicySpecRequests builds, for each method that sends a policy
// document, the request that carries spec.
func iamPolicySpecRequests(spec []byte) []iamPolicyRouteCase {
	return []iamPolicyRouteCase{
		{
			name:       "CreatePolicy",
			grpcMethod: platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
			req:        &platformv1.CreateIAMPolicyRequest{TenantId: "t1", Name: "p1", SpecYaml: spec},
			resp:       &platformv1.IAMPolicyResponse{},
			reply:      iamPolicyReply,
		},
		{
			name:       "UpdatePolicy",
			grpcMethod: platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
			req:        &platformv1.UpdateIAMPolicyRequest{TenantId: "t1", PolicyName: "p1", SpecYaml: spec},
			resp:       &platformv1.IAMPolicyResponse{},
			reply:      iamPolicyReply,
		},
		{
			name:       "ValidatePolicy",
			grpcMethod: platformv1.PlatformIAMService_ValidatePolicy_FullMethodName,
			req:        &platformv1.ValidateIAMPolicyRequest{TenantId: "t1", SpecYaml: spec},
			resp:       &platformv1.ValidateIAMPolicyResponse{},
			reply:      `{"valid":true}`,
		},
	}
}

// TestIAMPolicySpecYAML_InvalidUTF8Refused: the document travels as a JSON
// string, in which bytes that are not UTF-8 would be replaced, so such a
// document is refused before anything is sent. A valid document with
// characters outside ASCII arrives unchanged.
func TestIAMPolicySpecYAML_InvalidUTF8Refused(t *testing.T) {
	for _, tc := range iamPolicySpecRequests([]byte("rules: [] # caf\xe9\n")) {
		t.Run(tc.name+" invalid", func(t *testing.T) {
			requireRefusedBeforeTheWire(t, tc, "spec_yaml is not valid UTF-8")
		})
	}
	const doc = "rules: [] # café, 方針, \U0001F512, \u2028, \uFFFD <&>\n"
	for _, tc := range iamPolicySpecRequests([]byte(doc)) {
		t.Run(tc.name+" valid", func(t *testing.T) {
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
				t.Errorf("spec_yaml = %q, want %q", got, doc)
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
