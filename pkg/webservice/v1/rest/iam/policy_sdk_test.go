package iam

import (
	"context"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPolicyMethodsOverSDKREST_RoundTrip(t *testing.T) {
	const tenant = "tenant-a"
	const spec = "rules: []\n"
	labels := map[string]string{"team": "docs"}
	policy := PolicyResponse{Name: "p1", TenantID: tenant, SpecYAML: spec, Description: "desc", Priority: 8, Labels: labels}
	iamClient := &mockIAMClient{
		createPolicyFn: func(_ context.Context, id string, req *CreatePolicyRequest) (*PolicyResponse, error) {
			assert.Equal(t, tenant, id)
			assert.Equal(t, "p1", req.Name)
			assert.Equal(t, spec, req.SpecYAML)
			assert.Equal(t, "desc", req.Description)
			assert.Equal(t, int32(8), req.Priority)
			assert.Equal(t, labels, req.Labels)
			return &policy, nil
		},
		listPoliciesFn: func(_ context.Context, id string, limit, offset int32) (*ListPoliciesResponse, error) {
			assert.Equal(t, tenant, id)
			assert.Equal(t, int32(7), limit)
			assert.Equal(t, int32(7), offset)
			return &ListPoliciesResponse{PaginatedResponse: PaginatedResponse{Total: 8}, Policies: []PolicyResponse{policy}}, nil
		},
		getPolicyFn: func(_ context.Context, id, name string) (*PolicyResponse, error) {
			assert.Equal(t, tenant, id)
			assert.Equal(t, "p1", name)
			return &policy, nil
		},
		updatePolicyFn: func(_ context.Context, id, name string, req *UpdatePolicyRequest) (*PolicyResponse, error) {
			assert.Equal(t, tenant, id)
			assert.Equal(t, "p1", name)
			assert.Equal(t, spec, req.SpecYAML)
			assert.Equal(t, "updated", req.Description)
			assert.Equal(t, int32(8), req.Priority)
			assert.Equal(t, labels, req.Labels)
			updated := policy
			updated.Description = req.Description
			return &updated, nil
		},
		deletePolicyFn: func(_ context.Context, id, name string) error {
			assert.Equal(t, tenant, id)
			assert.Equal(t, "p1", name)
			return nil
		},
		validatePolicyFn: func(_ context.Context, id, yaml string) (*ValidatePolicyResponse, error) {
			assert.Equal(t, tenant, id)
			assert.Equal(t, spec, yaml)
			return &ValidatePolicyResponse{Valid: true}, nil
		},
		testPolicyFn: func(_ context.Context, id string, req *TestPolicyRequest) (*TestPolicyResponse, error) {
			assert.Equal(t, tenant, id)
			assert.Equal(t, "u1", req.SubjectID)
			assert.Equal(t, "read", req.Action)
			assert.Equal(t, "doc", req.Resource)
			assert.Equal(t, []string{"reader"}, req.Roles)
			assert.Equal(t, []string{"docs"}, req.Groups)
			assert.Equal(t, labels, req.Context)
			assert.Equal(t, labels, req.Attributes)
			return &TestPolicyResponse{Allowed: true, MatchedPolicy: "p1", MatchedRule: "r1", EvaluationTimeNs: 4200}, nil
		},
	}
	client := platformv1.NewPlatformIAMServiceClient(sdkRESTConnection(t, adminSessionIAMServer(t, iamClient, &mockPEPClient{})))
	ctx := context.Background()
	check := func(p *platformv1.IAMPolicy, description string) {
		t.Helper()
		require.NotNil(t, p)
		assert.Equal(t, "p1", p.GetName())
		assert.Equal(t, tenant, p.GetTenantId())
		assert.Equal(t, []byte(spec), p.GetSpecYaml())
		assert.Equal(t, description, p.GetDescription())
		assert.Equal(t, int32(8), p.GetPriority())
		assert.Equal(t, labels, p.GetLabels())
	}
	created, err := client.CreatePolicy(ctx, &platformv1.CreateIAMPolicyRequest{TenantId: tenant, Name: "p1", SpecYaml: []byte(spec), Description: "desc", Priority: 8, Labels: labels})
	require.NoError(t, err)
	check(created.GetPolicy(), "desc")
	got, err := client.GetPolicy(ctx, &platformv1.GetIAMPolicyRequest{TenantId: tenant, PolicyName: "p1"})
	require.NoError(t, err)
	check(got.GetPolicy(), "desc")
	listed, err := client.ListPolicies(ctx, &platformv1.ListIAMPoliciesRequest{TenantId: tenant, Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 7}})
	require.NoError(t, err)
	require.Len(t, listed.GetPolicies(), 1)
	check(listed.GetPolicies()[0], "desc")
	assert.Equal(t, int64(8), listed.GetTotal())
	updated, err := client.UpdatePolicy(ctx, &platformv1.UpdateIAMPolicyRequest{TenantId: tenant, PolicyName: "p1", SpecYaml: []byte(spec), Description: "updated", Priority: 8, Labels: labels})
	require.NoError(t, err)
	check(updated.GetPolicy(), "updated")
	validated, err := client.ValidatePolicy(ctx, &platformv1.ValidateIAMPolicyRequest{TenantId: tenant, SpecYaml: []byte(spec)})
	require.NoError(t, err)
	assert.True(t, validated.GetValid())
	tested, err := client.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: tenant, SubjectId: "u1", Action: "read", Resource: "doc", Roles: []string{"reader"}, Groups: []string{"docs"}, Context: labels, Attributes: labels})
	require.NoError(t, err)
	assert.True(t, tested.GetAllowed())
	assert.Equal(t, "p1", tested.GetMatchedPolicy())
	assert.Equal(t, "r1", tested.GetMatchedRule())
	assert.Equal(t, int64(4200), tested.GetEvaluationTimeNs())
	for _, name := range []string{".", ".."} {
		_, err = client.DeletePolicy(ctx, &platformv1.DeleteIAMPolicyRequest{TenantId: tenant, PolicyName: name})
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	deleted, err := client.DeletePolicy(ctx, &platformv1.DeleteIAMPolicyRequest{TenantId: tenant, PolicyName: "p1"})
	require.NoError(t, err)
	assert.True(t, deleted.GetStatus().GetSuccess())
	assert.Equal(t, "policy deleted successfully", deleted.GetStatus().GetMessage())
	_, err = client.GetPolicy(ctx, &platformv1.GetIAMPolicyRequest{TenantId: "tenant-b", PolicyName: "p1"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}
