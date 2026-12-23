package iam

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	iamsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/iam"
)

// TestPolicyMethodsOverSDKREST_RoundTrip drives the seven IAM policy methods
// through the SDK's REST transport against the real router: each reaches its
// tenant-scoped policy route with the tenant and policy name in the path,
// spec_yaml travels as text both ways, and each reply decodes into its proto
// response (#1958).
func TestPolicyMethodsOverSDKREST_RoundTrip(t *testing.T) {
	t.Parallel()
	// The admin session of adminSessionIAMServer holds tenant-a.
	const (
		tenant = "tenant-a"
		doc    = "rules:\n  - effect: allow\n    actions: [read]\n"
	)
	type call struct{ op, tenant, policy string }
	var (
		calls                 []call
		created               *CreatePolicyRequest
		updated               *UpdatePolicyRequest
		validated             string
		tested                *TestPolicyRequest
		listLimit, listOffset int32
	)
	iamClient := &mockIAMClient{
		createPolicyFn: func(_ context.Context, tenantID string, req *CreatePolicyRequest) (*PolicyResponse, error) {
			calls = append(calls, call{"create", tenantID, req.Name})
			created = req
			return &PolicyResponse{
				Name: req.Name, TenantID: tenantID, Description: req.Description,
				Priority: req.Priority, SpecYAML: req.SpecYAML, Labels: req.Labels,
			}, nil
		},
		listPoliciesFn: func(_ context.Context, tenantID string, limit, offset int32) (*ListPoliciesResponse, error) {
			calls = append(calls, call{"list", tenantID, ""})
			listLimit, listOffset = limit, offset
			return &ListPoliciesResponse{
				PaginatedResponse: PaginatedResponse{Total: 1},
				Policies:          []PolicyResponse{{Name: "p1", TenantID: tenantID, Priority: 3, SpecYAML: doc}},
			}, nil
		},
		getPolicyFn: func(_ context.Context, tenantID, policyName string) (*PolicyResponse, error) {
			calls = append(calls, call{"get", tenantID, policyName})
			return &PolicyResponse{Name: policyName, TenantID: tenantID, Priority: 3, SpecYAML: doc}, nil
		},
		updatePolicyFn: func(_ context.Context, tenantID, policyName string, req *UpdatePolicyRequest) (*PolicyResponse, error) {
			calls = append(calls, call{"update", tenantID, policyName})
			updated = req
			return &PolicyResponse{Name: policyName, TenantID: tenantID, Priority: req.Priority, SpecYAML: doc}, nil
		},
		deletePolicyFn: func(_ context.Context, tenantID, policyName string) error {
			calls = append(calls, call{"delete", tenantID, policyName})
			return nil
		},
		validatePolicyFn: func(_ context.Context, tenantID, specYAML string) (*ValidatePolicyResponse, error) {
			calls = append(calls, call{"validate", tenantID, ""})
			validated = specYAML
			return &ValidatePolicyResponse{Valid: false, Errors: []string{"bad rule"}}, nil
		},
		testPolicyFn: func(_ context.Context, tenantID string, req *TestPolicyRequest) (*TestPolicyResponse, error) {
			calls = append(calls, call{"test", tenantID, ""})
			tested = req
			return &TestPolicyResponse{Allowed: true, MatchedPolicy: "p1", MatchedRule: "r1", EvaluationTimeNs: 42}, nil
		},
	}
	conn := sdkRESTConnection(t, adminSessionIAMServer(t, iamClient, &mockPEPClient{}))
	client := platformv1.NewPlatformIAMServiceClient(conn)
	ctx := context.Background()

	createdResp, err := client.CreatePolicy(ctx, &platformv1.CreateIAMPolicyRequest{
		TenantId: tenant, Name: "p1", Description: "readers", Priority: 3,
		SpecYaml: []byte(doc), Labels: map[string]string{"team": "docs"},
	})
	require.NoError(t, err)
	require.NotNil(t, created)
	assert.Equal(t, "p1", created.Name)
	assert.Equal(t, "readers", created.Description)
	assert.Equal(t, int32(3), created.Priority)
	assert.Equal(t, doc, created.SpecYAML, "the server reads spec_yaml as text")
	assert.Equal(t, map[string]string{"team": "docs"}, created.Labels)
	assert.Equal(t, "p1", createdResp.GetPolicy().GetName())
	assert.Equal(t, tenant, createdResp.GetPolicy().GetTenantId())
	assert.Equal(t, int32(3), createdResp.GetPolicy().GetPriority())
	assert.Equal(t, doc, string(createdResp.GetPolicy().GetSpecYaml()), "the SDK reads spec_yaml as text")
	assert.Equal(t, map[string]string{"team": "docs"}, createdResp.GetPolicy().GetLabels())

	listed, err := client.ListPolicies(ctx, &platformv1.ListIAMPoliciesRequest{TenantId: tenant})
	require.NoError(t, err)
	require.Len(t, listed.GetPolicies(), 1)
	assert.Equal(t, "p1", listed.GetPolicies()[0].GetName())
	assert.Equal(t, doc, string(listed.GetPolicies()[0].GetSpecYaml()))
	assert.Equal(t, int64(1), listed.GetTotal())

	// A non-default page reaches the backend as limit and offset.
	_, err = client.ListPolicies(ctx, &platformv1.ListIAMPoliciesRequest{
		TenantId:   tenant,
		Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 7},
	})
	require.NoError(t, err)
	assert.Equal(t, int32(7), listLimit)
	assert.Equal(t, int32(7), listOffset)

	// A page size past int32 still lists the page its offset was counted
	// for, not the server's default page size (#3538).
	_, err = client.ListPolicies(ctx, &platformv1.ListIAMPoliciesRequest{
		TenantId:   tenant,
		Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 1 << 31},
	})
	require.NoError(t, err)
	assert.Equal(t, int32(1000), listLimit)
	assert.Equal(t, int32(1000), listOffset)

	got, err := client.GetPolicy(ctx, &platformv1.GetIAMPolicyRequest{TenantId: tenant, PolicyName: "p1"})
	require.NoError(t, err)
	assert.Equal(t, "p1", got.GetPolicy().GetName())
	assert.Equal(t, tenant, got.GetPolicy().GetTenantId())
	assert.Equal(t, doc, string(got.GetPolicy().GetSpecYaml()))

	// An update that sets only the priority names nothing else, so the
	// server leaves the description and the document as they are.
	updatedResp, err := client.UpdatePolicy(ctx, &platformv1.UpdateIAMPolicyRequest{TenantId: tenant, PolicyName: "p1", Priority: proto.Int32(9)})
	require.NoError(t, err)
	require.NotNil(t, updated)
	assert.Equal(t, int32(9), updated.Priority)
	assert.True(t, updated.updatesPriority())
	assert.False(t, updated.updatesDescription(), "an unset description must not reach the server")
	assert.Empty(t, updated.SpecYAML)
	assert.Empty(t, updated.Labels)
	assert.Equal(t, int32(9), updatedResp.GetPolicy().GetPriority())
	assert.Equal(t, doc, string(updatedResp.GetPolicy().GetSpecYaml()))

	deleted, err := client.DeletePolicy(ctx, &platformv1.DeleteIAMPolicyRequest{TenantId: tenant, PolicyName: "p1"})
	require.NoError(t, err)
	assert.True(t, deleted.GetStatus().GetSuccess())

	valid, err := client.ValidatePolicy(ctx, &platformv1.ValidateIAMPolicyRequest{TenantId: tenant, SpecYaml: []byte(doc)})
	require.NoError(t, err)
	assert.Equal(t, doc, validated, "the server reads spec_yaml as text")
	assert.False(t, valid.GetValid())
	assert.Equal(t, []string{"bad rule"}, valid.GetErrors())

	decision, err := client.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{
		TenantId: tenant, SubjectId: "u1", Roles: []string{"reader"}, Groups: []string{"g1"},
		Action: "read", Resource: "doc", Context: map[string]string{"ip": "192.0.2.1"},
		Attributes: map[string]string{"dept": "eng"},
	})
	require.NoError(t, err)
	require.NotNil(t, tested)
	assert.Equal(t, "u1", tested.SubjectID)
	assert.Equal(t, []string{"reader"}, tested.Roles)
	assert.Equal(t, []string{"g1"}, tested.Groups)
	assert.Equal(t, "read", tested.Action)
	assert.Equal(t, "doc", tested.Resource)
	assert.Equal(t, map[string]string{"ip": "192.0.2.1"}, tested.Context)
	assert.Equal(t, map[string]string{"dept": "eng"}, tested.Attributes)
	assert.True(t, decision.GetAllowed())
	assert.Equal(t, "p1", decision.GetMatchedPolicy())
	assert.Equal(t, "r1", decision.GetMatchedRule())
	assert.Equal(t, int64(42), decision.GetEvaluationTimeNs())

	assert.Equal(t, []call{
		{"create", tenant, "p1"},
		{"list", tenant, ""},
		{"list", tenant, ""},
		{"list", tenant, ""},
		{"get", tenant, "p1"},
		{"update", tenant, "p1"},
		{"delete", tenant, "p1"},
		{"validate", tenant, ""},
		{"test", tenant, ""},
	}, calls)
}

// TestDeletePolicyOverSDKREST_RefusesPathSegments: the real router cleans a
// dot segment out of the path and redirects to the policy collection, whose
// list reply the SDK once read as a successful delete. The SDK refuses the
// name instead, and the server sees no call (#3538).
func TestDeletePolicyOverSDKREST_RefusesPathSegments(t *testing.T) {
	t.Parallel()
	var calls []string
	iamClient := &mockIAMClient{
		listPoliciesFn: func(context.Context, string, int32, int32) (*ListPoliciesResponse, error) {
			calls = append(calls, "list")
			return &ListPoliciesResponse{}, nil
		},
		getPolicyFn: func(_ context.Context, _, policyName string) (*PolicyResponse, error) {
			calls = append(calls, "get "+policyName)
			return &PolicyResponse{Name: policyName}, nil
		},
		deletePolicyFn: func(_ context.Context, _, policyName string) error {
			calls = append(calls, "delete "+policyName)
			return nil
		},
	}
	client := iamsvc.NewClientFromGRPC(platformv1.NewPlatformIAMServiceClient(
		sdkRESTConnection(t, adminSessionIAMServer(t, iamClient, &mockPEPClient{}))))

	for _, name := range []string{".", "..", "p1/..", "/p1"} {
		err := client.DeletePolicy(context.Background(), "tenant-a", name)
		assert.Equal(t, codes.InvalidArgument, status.Code(errors.Unwrap(err)), "delete %q: %v", name, err)
	}
	assert.Empty(t, calls, "no refused name reaches the server")

	require.NoError(t, client.DeletePolicy(context.Background(), "tenant-a", "p.1"))
	assert.Equal(t, []string{"delete p.1"}, calls)
}

// TestUpdatePolicyOverSDKREST_DocumentIsUnimplemented: the IAM service cannot
// replace a policy document, and the production adapter's refusal reaches the
// SDK caller as Unimplemented, not Internal (#3538).
func TestUpdatePolicyOverSDKREST_DocumentIsUnimplemented(t *testing.T) {
	t.Parallel()
	backend := cov964NewClient()
	client := platformv1.NewPlatformIAMServiceClient(
		sdkRESTConnection(t, adminSessionIAMServer(t, NewQuicBaaSIAMAdapter(backend), &mockPEPClient{})))

	_, err := client.UpdatePolicy(context.Background(), &platformv1.UpdateIAMPolicyRequest{
		TenantId: "tenant-a", PolicyName: "read-only", SpecYaml: []byte("rules: []"),
	})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)
	assert.Nil(t, backend.policies.updated, "nothing of the refused update is applied")
}

// TestUpdatePolicyOverSDKREST_ResetsOnlyNamedFields: an explicit zero
// priority or empty description resets the stored value through the SDK, the
// real router and the production adapter, and an omitted field keeps its
// value (#3538).
func TestUpdatePolicyOverSDKREST_ResetsOnlyNamedFields(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		description *string
		priority    *int32
		wantDesc    string
		wantPrio    int32
	}{
		"zero priority":     {priority: proto.Int32(0), wantDesc: "reads", wantPrio: 0},
		"empty description": {description: proto.String(""), wantDesc: "", wantPrio: 3},
		"both":              {description: proto.String(""), priority: proto.Int32(0)},
		"neither":           {wantDesc: "reads", wantPrio: 3},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backend := cov964NewClient()
			client := iamsvc.NewClientFromGRPC(platformv1.NewPlatformIAMServiceClient(
				sdkRESTConnection(t, adminSessionIAMServer(t, NewQuicBaaSIAMAdapter(backend), &mockPEPClient{}))))

			_, err := client.UpdatePolicyDomain(context.Background(), "tenant-a", "read-only",
				tc.description, tc.priority, nil, map[string]string{"tier": "1"})
			require.NoError(t, err)

			stored, err := client.GetPolicyDomain(context.Background(), "tenant-a", "read-only")
			require.NoError(t, err)
			assert.Equal(t, tc.wantDesc, stored.Description)
			assert.Equal(t, tc.wantPrio, stored.Priority)
		})
	}
}
