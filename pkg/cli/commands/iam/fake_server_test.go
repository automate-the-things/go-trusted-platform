package iam

import (
	"context"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeIAMServer is an in-process PlatformIAMService. fail makes every RPC
// return Internal, empty makes lists and lookups return nothing, and
// rejected makes every status-bearing RPC report Success=false.
type fakeIAMServer struct {
	platformv1.UnimplementedPlatformIAMServiceServer
	fail     bool
	empty    bool
	rejected bool

	lastTenantUpdate atomic.Pointer[platformv1.UpdateIAMTenantRequest]
}

var errFakeIAM = status.Error(codes.Internal, "fake iam failure")

func (s *fakeIAMServer) opStatus() *platformv1.Status {
	return &platformv1.Status{Success: !s.rejected, Message: "done"}
}

func (s *fakeIAMServer) user() *platformv1.IAMUser {
	return &platformv1.IAMUser{
		Id: "u1", TenantId: "t1", Email: "u1@example.com", Name: "User One",
		Roles: []string{"admin"}, Groups: []string{"ops"},
		Attributes: map[string]string{"dept": "eng"}, MfaVerified: true,
		CreatedAt: timestamppb.Now(), UpdatedAt: timestamppb.Now(), LastAuth: timestamppb.Now(),
	}
}

func (s *fakeIAMServer) role() *platformv1.IAMRole {
	return &platformv1.IAMRole{
		Id: "r1", TenantId: "t1", Name: "Reader", Description: "read only",
		Permissions: []string{"vm:read", "vm:list"}, CreatedAt: timestamppb.Now(),
	}
}

func (s *fakeIAMServer) group() *platformv1.IAMGroup {
	return &platformv1.IAMGroup{
		Id: "g1", TenantId: "t1", Name: "Ops", Description: "operators",
		Members: []string{"u1"}, CreatedAt: timestamppb.Now(),
	}
}

func (s *fakeIAMServer) tenant() *platformv1.IAMTenant {
	if s.empty {
		return nil
	}
	return &platformv1.IAMTenant{
		Id: "t1", Name: "Acme",
		Settings:  &platformv1.IAMTenantSettings{MaxUsers: 25, MfaRequired: true},
		CreatedAt: timestamppb.Now(),
	}
}

func (s *fakeIAMServer) policy() *platformv1.IAMPolicy {
	return &platformv1.IAMPolicy{
		Name: "p1", TenantId: "t1", Description: "allow reads", Priority: 10,
		SpecYaml: []byte("rules: []"), Labels: map[string]string{"env": "dev"},
		CreatedAt: timestamppb.Now(),
	}
}

func (s *fakeIAMServer) app() *platformv1.IAMApp {
	return &platformv1.IAMApp{
		ClientId: "c1", ClientSecret: "s3cret", TenantId: "t1", Name: "portal",
		RedirectUris: []string{"https://portal/cb"}, GrantTypes: []string{"authorization_code"},
		ResponseTypes: []string{"code"}, ResourcePrefix: "/portal", CreatedAt: timestamppb.Now(),
	}
}

func (s *fakeIAMServer) CreateUser(context.Context, *platformv1.CreateIAMUserRequest) (*platformv1.IAMUserResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMUserResponse{User: s.user()}, nil
}

func (s *fakeIAMServer) GetUser(context.Context, *platformv1.GetIAMUserRequest) (*platformv1.IAMUserResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMUserResponse{User: s.user()}, nil
}

func (s *fakeIAMServer) ListUsers(context.Context, *platformv1.ListIAMUsersRequest) (*platformv1.ListIAMUsersResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.empty {
		return &platformv1.ListIAMUsersResponse{}, nil
	}
	return &platformv1.ListIAMUsersResponse{Users: []*platformv1.IAMUser{s.user()}, Total: 1}, nil
}

func (s *fakeIAMServer) UpdateUser(context.Context, *platformv1.UpdateIAMUserRequest) (*platformv1.IAMUserResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMUserResponse{User: s.user()}, nil
}

func (s *fakeIAMServer) DeleteUser(context.Context, *platformv1.DeleteIAMUserRequest) (*platformv1.DeleteIAMUserResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.DeleteIAMUserResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) AssignRole(context.Context, *platformv1.AssignIAMRoleRequest) (*platformv1.AssignIAMRoleResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.AssignIAMRoleResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) RevokeRole(context.Context, *platformv1.RevokeIAMRoleRequest) (*platformv1.RevokeIAMRoleResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.RevokeIAMRoleResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) CreateRole(context.Context, *platformv1.CreateIAMRoleRequest) (*platformv1.IAMRoleResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMRoleResponse{Role: s.role()}, nil
}

func (s *fakeIAMServer) GetRole(context.Context, *platformv1.GetIAMRoleRequest) (*platformv1.IAMRoleResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMRoleResponse{Role: s.role()}, nil
}

func (s *fakeIAMServer) ListRoles(context.Context, *platformv1.ListIAMRolesRequest) (*platformv1.ListIAMRolesResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.empty {
		return &platformv1.ListIAMRolesResponse{}, nil
	}
	return &platformv1.ListIAMRolesResponse{Roles: []*platformv1.IAMRole{s.role()}, Total: 1}, nil
}

func (s *fakeIAMServer) UpdateRole(context.Context, *platformv1.UpdateIAMRoleRequest) (*platformv1.IAMRoleResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMRoleResponse{Role: s.role()}, nil
}

func (s *fakeIAMServer) DeleteRole(context.Context, *platformv1.DeleteIAMRoleRequest) (*platformv1.DeleteIAMRoleResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.DeleteIAMRoleResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) CreateGroup(context.Context, *platformv1.CreateIAMGroupRequest) (*platformv1.IAMGroupResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMGroupResponse{Group: s.group()}, nil
}

func (s *fakeIAMServer) GetGroup(context.Context, *platformv1.GetIAMGroupRequest) (*platformv1.IAMGroupResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMGroupResponse{Group: s.group()}, nil
}

func (s *fakeIAMServer) ListGroups(context.Context, *platformv1.ListIAMGroupsRequest) (*platformv1.ListIAMGroupsResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.empty {
		return &platformv1.ListIAMGroupsResponse{}, nil
	}
	return &platformv1.ListIAMGroupsResponse{Groups: []*platformv1.IAMGroup{s.group()}, Total: 1}, nil
}

func (s *fakeIAMServer) UpdateGroup(context.Context, *platformv1.UpdateIAMGroupRequest) (*platformv1.IAMGroupResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMGroupResponse{Group: s.group()}, nil
}

func (s *fakeIAMServer) DeleteGroup(context.Context, *platformv1.DeleteIAMGroupRequest) (*platformv1.DeleteIAMGroupResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.DeleteIAMGroupResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) CreateTenant(context.Context, *platformv1.CreateIAMTenantRequest) (*platformv1.IAMTenantResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMTenantResponse{Tenant: s.tenant()}, nil
}

func (s *fakeIAMServer) GetTenant(context.Context, *platformv1.GetIAMTenantRequest) (*platformv1.IAMTenantResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMTenantResponse{Tenant: s.tenant()}, nil
}

func (s *fakeIAMServer) ListTenants(context.Context, *platformv1.ListIAMTenantsRequest) (*platformv1.ListIAMTenantsResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.empty {
		return &platformv1.ListIAMTenantsResponse{}, nil
	}
	unlimited := &platformv1.IAMTenant{Id: "t2", Name: "Free"}
	return &platformv1.ListIAMTenantsResponse{Tenants: []*platformv1.IAMTenant{s.tenant(), unlimited}, Total: 2}, nil
}

func (s *fakeIAMServer) UpdateTenant(_ context.Context, req *platformv1.UpdateIAMTenantRequest) (*platformv1.IAMTenantResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	s.lastTenantUpdate.Store(req)
	return &platformv1.IAMTenantResponse{Tenant: s.tenant()}, nil
}

func (s *fakeIAMServer) DeleteTenant(context.Context, *platformv1.DeleteIAMTenantRequest) (*platformv1.DeleteIAMTenantResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.DeleteIAMTenantResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) CreatePolicy(context.Context, *platformv1.CreateIAMPolicyRequest) (*platformv1.IAMPolicyResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMPolicyResponse{Policy: s.policy()}, nil
}

func (s *fakeIAMServer) GetPolicy(context.Context, *platformv1.GetIAMPolicyRequest) (*platformv1.IAMPolicyResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMPolicyResponse{Policy: s.policy()}, nil
}

func (s *fakeIAMServer) ListPolicies(context.Context, *platformv1.ListIAMPoliciesRequest) (*platformv1.ListIAMPoliciesResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.empty {
		return &platformv1.ListIAMPoliciesResponse{}, nil
	}
	return &platformv1.ListIAMPoliciesResponse{Policies: []*platformv1.IAMPolicy{s.policy()}, Total: 1}, nil
}

func (s *fakeIAMServer) UpdatePolicy(context.Context, *platformv1.UpdateIAMPolicyRequest) (*platformv1.IAMPolicyResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMPolicyResponse{Policy: s.policy()}, nil
}

func (s *fakeIAMServer) DeletePolicy(context.Context, *platformv1.DeleteIAMPolicyRequest) (*platformv1.DeleteIAMPolicyResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.DeleteIAMPolicyResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) ValidatePolicy(context.Context, *platformv1.ValidateIAMPolicyRequest) (*platformv1.ValidateIAMPolicyResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.rejected {
		return &platformv1.ValidateIAMPolicyResponse{Valid: false, Errors: []string{"rules: required"}}, nil
	}
	return &platformv1.ValidateIAMPolicyResponse{Valid: true}, nil
}

func (s *fakeIAMServer) TestPolicy(context.Context, *platformv1.TestIAMPolicyRequest) (*platformv1.TestIAMPolicyResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.rejected {
		return &platformv1.TestIAMPolicyResponse{Allowed: false, EvaluationTimeNs: 1200}, nil
	}
	return &platformv1.TestIAMPolicyResponse{
		Allowed: true, MatchedPolicy: "p1", MatchedRule: "allow-read", EvaluationTimeNs: 1200,
	}, nil
}

func (s *fakeIAMServer) RegisterApp(context.Context, *platformv1.RegisterIAMAppRequest) (*platformv1.IAMAppResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMAppResponse{App: s.app()}, nil
}

func (s *fakeIAMServer) GetApp(context.Context, *platformv1.GetIAMAppRequest) (*platformv1.IAMAppResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMAppResponse{App: s.app()}, nil
}

func (s *fakeIAMServer) ListApps(context.Context, *platformv1.ListIAMAppsRequest) (*platformv1.ListIAMAppsResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	if s.empty {
		return &platformv1.ListIAMAppsResponse{}, nil
	}
	return &platformv1.ListIAMAppsResponse{Apps: []*platformv1.IAMApp{s.app()}, Total: 1}, nil
}

func (s *fakeIAMServer) UpdateApp(context.Context, *platformv1.UpdateIAMAppRequest) (*platformv1.IAMAppResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.IAMAppResponse{App: s.app()}, nil
}

func (s *fakeIAMServer) DeleteApp(context.Context, *platformv1.DeleteIAMAppRequest) (*platformv1.DeleteIAMAppResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.DeleteIAMAppResponse{Status: s.opStatus()}, nil
}

func (s *fakeIAMServer) RotateAppSecret(context.Context, *platformv1.RotateIAMAppSecretRequest) (*platformv1.RotateIAMAppSecretResponse, error) {
	if s.fail {
		return nil, errFakeIAM
	}
	return &platformv1.RotateIAMAppSecretResponse{ClientId: "c1", Name: "portal", ClientSecret: "n3w"}, nil
}

// startFakeIAM serves srv on a unix socket in a temp dir and returns a flags
// factory whose local context dials it.
func startFakeIAM(t *testing.T, srv *fakeIAMServer) func(cli.OutputFormat) *cli.CommonFlags {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	gs := grpc.NewServer()
	platformv1.RegisterPlatformIAMServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	return func(format cli.OutputFormat) *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: format,
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
			},
		}
	}
}
