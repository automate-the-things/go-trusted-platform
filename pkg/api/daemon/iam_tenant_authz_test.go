package daemon

import (
	"context"
	"log/slog"
	"os"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// tenantRecordingIAMClient answers User/Role/Group Get from the tenant it is
// asked for and records that tenant, so a test can prove which tenant a
// request was served from. Every other IAM method is left to the embedded nil
// interface: a call to one panics, which the tests below never make.
type tenantRecordingIAMClient struct {
	quicbaassdk.IAMClient
	servedTenant string
}

func (c *tenantRecordingIAMClient) User() sdkiam.UserClient {
	return tenantRecordingUsers{client: c}
}

func (c *tenantRecordingIAMClient) Role() sdkiam.RoleClient {
	return tenantRecordingRoles{client: c}
}

func (c *tenantRecordingIAMClient) Group() sdkiam.GroupClient {
	return tenantRecordingGroups{client: c}
}

type tenantRecordingUsers struct {
	sdkiam.UserClient
	client *tenantRecordingIAMClient
}

func (u tenantRecordingUsers) Get(_ context.Context, tenantID, userID string) (*sdkiam.User, error) {
	u.client.servedTenant = tenantID
	return &sdkiam.User{ID: userID, TenantID: tenantID}, nil
}

type tenantRecordingRoles struct {
	sdkiam.RoleClient
	client *tenantRecordingIAMClient
}

func (r tenantRecordingRoles) Get(_ context.Context, tenantID, roleID string) (*sdkiam.Role, error) {
	r.client.servedTenant = tenantID
	return &sdkiam.Role{ID: roleID, TenantID: tenantID}, nil
}

type tenantRecordingGroups struct {
	sdkiam.GroupClient
	client *tenantRecordingIAMClient
}

func (g tenantRecordingGroups) Get(_ context.Context, tenantID, groupID string) (*sdkiam.Group, error) {
	g.client.servedTenant = tenantID
	return &sdkiam.Group{ID: groupID, TenantID: tenantID}, nil
}

// ListMembers serves GetGroup's member listing (#2053) for the same tenant.
func (g tenantRecordingGroups) ListMembers(_ context.Context, tenantID, _ string) (*sdkiam.ListMembersResponse, error) {
	g.client.servedTenant = tenantID
	return &sdkiam.ListMembersResponse{}, nil
}

func tokenCallerContext(tenantID string) context.Context {
	return grpcapi.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: tenantID})
}

// operatorContext is the Unix-socket operator: kernel-verified peer
// credentials and no tenant binding.
func operatorContext() context.Context {
	return peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: 0})
}

// tenantSession is a REST IAM session bound to one tenant.
type tenantSession struct {
	webiam.IAMSession
	tenant string
}

func (s tenantSession) TenantID() string { return s.tenant }

func TestUnboundCallerDenied(t *testing.T) {
	srv := NewTenantGRPCServer()
	srv.SetSystemTenant("system")
	helpers := map[string]func(context.Context) error{
		"authorizeIAMTenant": func(ctx context.Context) error { return authorizeIAMTenant(ctx, "tenant-a") },
		"authorizeSystemCaller": func(ctx context.Context) error {
			return authorizeSystemCaller(ctx, "system", "ListTenants")
		},
		"authorizeTenant":     func(ctx context.Context) error { return srv.authorizeTenant(ctx, "tenant-a") },
		"authorizeTenantName": func(ctx context.Context) error { return srv.authorizeTenantName(ctx, "tenant-a") },
	}
	for name, check := range helpers {
		t.Run(name+" denies a caller with no credentials", func(t *testing.T) {
			if code := status.Code(check(context.Background())); code != codes.PermissionDenied {
				t.Fatalf("code = %v, want PermissionDenied", code)
			}
		})
		t.Run(name+" admits a peer-credential operator", func(t *testing.T) {
			if err := check(operatorContext()); err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
		})
		t.Run(name+" refuses a peer that is neither the service account nor root", func(t *testing.T) {
			ctx := peercred.ContextWithUnixCredentials(context.Background(),
				peercred.UnixCredentials{UID: uint32(os.Geteuid()) + 1})
			if code := status.Code(check(ctx)); code != codes.PermissionDenied {
				t.Fatalf("code = %v, want PermissionDenied", code)
			}
		})
		t.Run(name+" admits the daemon's own uid", func(t *testing.T) {
			if err := check(peercred.ContextWithProcessCredentials(context.Background())); err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
		})
	}
}

func TestCallerTenant(t *testing.T) {
	tests := []struct {
		name       string
		ctx        context.Context
		wantTenant string
		wantBound  bool
	}{
		{
			name:       "gRPC platform token",
			ctx:        tokenCallerContext("tenant-a"),
			wantTenant: "tenant-a",
			wantBound:  true,
		},
		{
			name:       "QUIC platform token",
			ctx:        quic.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: "tenant-q"}),
			wantTenant: "tenant-q",
			wantBound:  true,
		},
		{
			name:       "mTLS client certificate",
			ctx:        context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "tenant-m"}),
			wantTenant: "tenant-m",
			wantBound:  true,
		},
		{
			name:       "REST platform token",
			ctx:        webiam.SetAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: "tenant-r"}),
			wantTenant: "tenant-r",
			wantBound:  true,
		},
		{
			name:       "REST IAM session",
			ctx:        webiam.SetSessionInContext(context.Background(), tenantSession{tenant: "tenant-s"}),
			wantTenant: "tenant-s",
			wantBound:  true,
		},
		{
			name:      "Unix peer credentials are not a tenant binding",
			ctx:       operatorContext(),
			wantBound: false,
		},
		{
			name:      "unbound caller with no credentials",
			ctx:       context.Background(),
			wantBound: false,
		},
		{
			name:      "nil REST token context is not a binding",
			ctx:       webiam.SetAuthorizedContext(context.Background(), nil),
			wantBound: false,
		},
		{
			name:      "nil token context is not a binding",
			ctx:       grpcapi.ContextWithAuthorizedContext(context.Background(), nil),
			wantBound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenant, bound := callerTenant(tt.ctx)
			if bound != tt.wantBound || tenant != tt.wantTenant {
				t.Fatalf("callerTenant() = (%q, %v), want (%q, %v)", tenant, bound, tt.wantTenant, tt.wantBound)
			}
		})
	}
}

func TestAuthorizeIAMTenant(t *testing.T) {
	t.Run("own tenant is allowed", func(t *testing.T) {
		if err := authorizeIAMTenant(tokenCallerContext("tenant-a"), "tenant-a"); err != nil {
			t.Fatalf("authorizeIAMTenant() = %v, want nil", err)
		}
	})

	t.Run("unbound caller is denied", func(t *testing.T) {
		err := authorizeIAMTenant(context.Background(), "tenant-a")
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("code = %v, want PermissionDenied (err %v)", status.Code(err), err)
		}
	})

	t.Run("peer-credential operator is allowed", func(t *testing.T) {
		if err := authorizeIAMTenant(operatorContext(), "tenant-a"); err != nil {
			t.Fatalf("authorizeIAMTenant() = %v, want nil", err)
		}
	})

	t.Run("another tenant is refused", func(t *testing.T) {
		err := authorizeIAMTenant(tokenCallerContext("tenant-a"), "tenant-b")
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("code = %v, want PermissionDenied (err %v)", status.Code(err), err)
		}
		want := ErrIAMTenantForbidden{Requested: "tenant-b"}.Error()
		if got := status.Convert(err).Message(); got != want {
			t.Fatalf("message = %q, want %q", got, want)
		}
	})

	t.Run("tenant-less token does not match a named tenant", func(t *testing.T) {
		err := authorizeIAMTenant(tokenCallerContext(""), "tenant-b")
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("code = %v, want PermissionDenied (err %v)", status.Code(err), err)
		}
	})

	t.Run("tenant-less token with no requested tenant is refused", func(t *testing.T) {
		err := authorizeIAMTenant(tokenCallerContext(""), "")
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("code = %v, want PermissionDenied (err %v)", status.Code(err), err)
		}
	})
}

// TestIAMGRPCService_TenantBinding is the gRPC half of #401: the same three
// cases the SDK REST adapter test asserts over HTTP. A tenant-bound caller is
// served from its own tenant, refused with PermissionDenied for another one,
// and refused with InvalidArgument when the tenant is missing.
func TestIAMGRPCService_TenantBinding(t *testing.T) {
	type getter func(s *IAMGRPCService, ctx context.Context, tenantID string) error

	getters := map[string]getter{
		"GetUser": func(s *IAMGRPCService, ctx context.Context, tenantID string) error {
			_, err := s.GetUser(ctx, &platformv1.GetIAMUserRequest{TenantId: tenantID, UserId: "u-1"})
			return err
		},
		"GetRole": func(s *IAMGRPCService, ctx context.Context, tenantID string) error {
			_, err := s.GetRole(ctx, &platformv1.GetIAMRoleRequest{TenantId: tenantID, RoleId: "r-1"})
			return err
		},
		"GetGroup": func(s *IAMGRPCService, ctx context.Context, tenantID string) error {
			_, err := s.GetGroup(ctx, &platformv1.GetIAMGroupRequest{TenantId: tenantID, GroupId: "g-1"})
			return err
		},
	}

	cases := []struct {
		name          string
		tenantID      string
		wantCode      codes.Code
		wantServedFor string
	}{
		{name: "matching tenant", tenantID: "tenant-a", wantCode: codes.OK, wantServedFor: "tenant-a"},
		{name: "mismatched tenant", tenantID: "tenant-b", wantCode: codes.PermissionDenied},
		{name: "missing tenant", tenantID: "", wantCode: codes.InvalidArgument},
	}

	for method, get := range getters {
		for _, tc := range cases {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				client := &tenantRecordingIAMClient{}
				svc := NewIAMGRPCService(slog.Default(), client, nil)

				err := get(svc, tokenCallerContext("tenant-a"), tc.tenantID)
				if status.Code(err) != tc.wantCode {
					t.Fatalf("code = %v, want %v (err %v)", status.Code(err), tc.wantCode, err)
				}
				if client.servedTenant != tc.wantServedFor {
					t.Fatalf("served from tenant %q, want %q", client.servedTenant, tc.wantServedFor)
				}
			})
		}
	}
}

// TestIAMGRPCService_CrossTenantRPCsAreSystemOnly pins the REST
// RequireSystemTenant rule on the shared IAM service every transport calls:
// only the system tenant creates or lists IAM tenants, and a refused create
// leaves no tenant behind.
func TestIAMGRPCService_CrossTenantRPCsAreSystemOnly(t *testing.T) {
	cases := []struct {
		name         string
		systemTenant string
		ctx          context.Context
		wantCode     codes.Code
	}{
		{name: "system tenant", systemTenant: "system", ctx: tokenCallerContext("system"), wantCode: codes.OK},
		{name: "unix-socket operator", systemTenant: "system", ctx: operatorContext(), wantCode: codes.OK},
		{name: "unbound caller without peer credentials", systemTenant: "system", ctx: context.Background(), wantCode: codes.PermissionDenied},
		{name: "other tenant", systemTenant: "system", ctx: tokenCallerContext("tenant-a"), wantCode: codes.PermissionDenied},
		{name: "unset system tenant", systemTenant: "", ctx: tokenCallerContext("system"), wantCode: codes.PermissionDenied},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewIAMGRPCService(slog.Default(), newMemIAM(), nil)
			svc.SetSystemTenant(tc.systemTenant)

			_, err := svc.CreateTenant(tc.ctx, &platformv1.CreateIAMTenantRequest{Id: "acme", Name: "Acme"})
			if status.Code(err) != tc.wantCode {
				t.Fatalf("CreateTenant code = %v, want %v (err %v)", status.Code(err), tc.wantCode, err)
			}
			_, err = svc.ListTenants(tc.ctx, &platformv1.ListIAMTenantsRequest{})
			if status.Code(err) != tc.wantCode {
				t.Fatalf("ListTenants code = %v, want %v (err %v)", status.Code(err), tc.wantCode, err)
			}

			listed, err := svc.ListTenants(operatorContext(), &platformv1.ListIAMTenantsRequest{})
			if err != nil {
				t.Fatalf("ListTenants as the local caller: %v", err)
			}
			wantTenants := 0
			if tc.wantCode == codes.OK {
				wantTenants = 1
			}
			if len(listed.GetTenants()) != wantTenants {
				t.Fatalf("tenants after CreateTenant = %d, want %d", len(listed.GetTenants()), wantTenants)
			}
		})
	}
}

const (
	// accountsSystemTenant is the operating tenant of the accounts tests.
	accountsSystemTenant = "system"
	// accountsOtherTenant is a tenant that is not the operating one.
	accountsOtherTenant = "tenant-b"
)

// accountsIAMClient is an in-memory IAM client that counts how often a user,
// role or policy client is asked for and keeps the tenants its policy client
// is asked about, so a test can prove whether a request left the service and
// for which tenant.
type accountsIAMClient struct {
	*memIAM
	reached       int
	policyTenants []string
}

func (c *accountsIAMClient) User() sdkiam.UserClient {
	c.reached++
	return c.memIAM.User()
}

func (c *accountsIAMClient) Role() sdkiam.RoleClient {
	c.reached++
	return c.memIAM.Role()
}

func (c *accountsIAMClient) Policy() sdkiam.PolicyClient {
	c.reached++
	return accountsPolicies{client: c}
}

// accountsPolicies answers every policy call and notes its tenant.
type accountsPolicies struct {
	sdkiam.PolicyClient
	client *accountsIAMClient
}

func (p accountsPolicies) policy(tenantID, name string) *sdkiam.Policy {
	p.client.policyTenants = append(p.client.policyTenants, tenantID)
	return &sdkiam.Policy{Name: name, TenantID: tenantID}
}

func (p accountsPolicies) Create(_ context.Context, tenantID string, req *sdkiam.CreatePolicyRequest) (*sdkiam.Policy, error) {
	return p.policy(tenantID, req.Name), nil
}

func (p accountsPolicies) Get(_ context.Context, tenantID, name string) (*sdkiam.Policy, error) {
	return p.policy(tenantID, name), nil
}

func (p accountsPolicies) List(_ context.Context, tenantID string, _ *sdkiam.ListPoliciesRequest) (*sdkiam.ListPoliciesResponse, error) {
	return &sdkiam.ListPoliciesResponse{Policies: []sdkiam.Policy{*p.policy(tenantID, "p-1")}, TotalCount: 1}, nil
}

func (p accountsPolicies) Update(_ context.Context, tenantID, name string, _ *sdkiam.UpdatePolicyRequest) (*sdkiam.Policy, error) {
	return p.policy(tenantID, name), nil
}

func (p accountsPolicies) Delete(_ context.Context, tenantID, name string) error {
	p.policy(tenantID, name)
	return nil
}

func (p accountsPolicies) Validate(_ context.Context, tenantID string, _ *sdkiam.Policy) (*sdkiam.ValidationResult, error) {
	p.policy(tenantID, "")
	return &sdkiam.ValidationResult{Valid: true}, nil
}

func (p accountsPolicies) Test(_ context.Context, tenantID string, _ *sdkiam.TestPolicyRequest) (*sdkiam.TestPolicyResponse, error) {
	p.policy(tenantID, "")
	return &sdkiam.TestPolicyResponse{Results: []sdkiam.TestCaseResult{{ActualResult: sdkiam.EffectAllow}}}, nil
}

// accountsFixture is the IAM and the invitation service over clients that hold
// one user, one role and one invitation of one tenant.
type accountsFixture struct {
	iam         *IAMGRPCService
	invitations *InvitationGRPCService
	client      *accountsIAMClient
	servicer    *fakeInvitationServicer
}

func newAccountsFixture(t *testing.T, systemTenant, tenantID string) *accountsFixture {
	t.Helper()
	ctx := context.Background()
	mem := newMemIAM()
	if _, err := mem.User().Create(ctx, tenantID, &sdkiam.CreateUserRequest{Username: "u-1", Email: "u-1"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := mem.Role().Create(ctx, tenantID, &sdkiam.CreateRoleRequest{ID: "r-1", Name: "Role"}); err != nil {
		t.Fatalf("seed role: %v", err)
	}
	invitation := newTestInvitation()
	invitation.TenantID = tenantID
	f := &accountsFixture{
		client: &accountsIAMClient{memIAM: mem},
		servicer: &fakeInvitationServicer{
			createResult:     invitation,
			getByIDResult:    invitation,
			getByTokenResult: invitation,
			listResult:       []*entities.Invitation{invitation},
		},
	}
	f.iam = NewIAMGRPCService(slog.Default(), f.client, nil)
	f.iam.SetSystemTenant(systemTenant)
	f.invitations = NewInvitationGRPCService(logging.DefaultLogger(), f.servicer)
	f.invitations.SetSystemTenant(systemTenant)
	return f
}

// changedInvitations is how many invitation creates, lists, revokes and
// deletes reached the servicer.
func (f *accountsFixture) changedInvitations() int {
	calls := f.servicer.calls()
	return calls.createCalls + calls.listCalls + calls.revokeCalls + calls.deleteCalls
}

// accountsVerb is one user, role, policy or invitation verb, asked for the
// record the fixture holds in a tenant.
type accountsVerb func(ctx context.Context, f *accountsFixture, tenantID string) error

// accountsVerbs is every verb on a tenant's users, roles, policies and
// invitations that names its tenant or a record of it.
func accountsVerbs() map[string]accountsVerb {
	return map[string]accountsVerb{
		"CreateUser": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.CreateUser(ctx, &platformv1.CreateIAMUserRequest{TenantId: tenantID, Email: "new@example.test"})
			return err
		},
		"GetUser": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.GetUser(ctx, &platformv1.GetIAMUserRequest{TenantId: tenantID, UserId: "u-1"})
			return err
		},
		"ListUsers": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.ListUsers(ctx, &platformv1.ListIAMUsersRequest{TenantId: tenantID})
			return err
		},
		"UpdateUser": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.UpdateUser(ctx, &platformv1.UpdateIAMUserRequest{TenantId: tenantID, UserId: "u-1", Name: "New"})
			return err
		},
		"DeleteUser": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.DeleteUser(ctx, &platformv1.DeleteIAMUserRequest{TenantId: tenantID, UserId: "u-1"})
			return err
		},
		"CreateRole": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.CreateRole(ctx, &platformv1.CreateIAMRoleRequest{TenantId: tenantID, Id: "r-2", Name: "New"})
			return err
		},
		"GetRole": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.GetRole(ctx, &platformv1.GetIAMRoleRequest{TenantId: tenantID, RoleId: "r-1"})
			return err
		},
		"ListRoles": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.ListRoles(ctx, &platformv1.ListIAMRolesRequest{TenantId: tenantID})
			return err
		},
		"UpdateRole": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.UpdateRole(ctx, &platformv1.UpdateIAMRoleRequest{TenantId: tenantID, RoleId: "r-1", Name: "New"})
			return err
		},
		"DeleteRole": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.DeleteRole(ctx, &platformv1.DeleteIAMRoleRequest{TenantId: tenantID, RoleId: "r-1"})
			return err
		},
		"AssignRole": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.AssignRole(ctx, &platformv1.AssignIAMRoleRequest{TenantId: tenantID, UserId: "u-1", RoleId: "r-1"})
			return err
		},
		"RevokeRole": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.RevokeRole(ctx, &platformv1.RevokeIAMRoleRequest{TenantId: tenantID, UserId: "u-1", RoleId: "r-1"})
			return err
		},
		"CreatePolicy": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.CreatePolicy(ctx, &platformv1.CreateIAMPolicyRequest{TenantId: tenantID, Name: "p-1", SpecYaml: []byte("rules: []")})
			return err
		},
		"GetPolicy": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.GetPolicy(ctx, &platformv1.GetIAMPolicyRequest{TenantId: tenantID, PolicyName: "p-1"})
			return err
		},
		"ListPolicies": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.ListPolicies(ctx, &platformv1.ListIAMPoliciesRequest{TenantId: tenantID})
			return err
		},
		"UpdatePolicy": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.UpdatePolicy(ctx, &platformv1.UpdateIAMPolicyRequest{TenantId: tenantID, PolicyName: "p-1", Description: "new"})
			return err
		},
		"DeletePolicy": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.DeletePolicy(ctx, &platformv1.DeleteIAMPolicyRequest{TenantId: tenantID, PolicyName: "p-1"})
			return err
		},
		"ValidatePolicy": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.ValidatePolicy(ctx, &platformv1.ValidateIAMPolicyRequest{TenantId: tenantID, SpecYaml: []byte("rules: []")})
			return err
		},
		"TestPolicy": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.iam.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: tenantID, SubjectId: "u-1", Action: "read", Resource: "doc/1"})
			return err
		},
		"CreateInvitation": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.invitations.CreateInvitation(ctx, &platformv1.CreateInvitationRequest{TenantId: tenantID, Email: "new@example.test", Role: "member", InvitedById: 7})
			return err
		},
		"GetInvitation": func(ctx context.Context, f *accountsFixture, _ string) error {
			_, err := f.invitations.GetInvitation(ctx, &platformv1.GetInvitationRequest{InvitationId: 42})
			return err
		},
		"ListInvitations": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.invitations.ListInvitations(ctx, &platformv1.ListInvitationsRequest{TenantId: tenantID})
			return err
		},
		"ListInvitations pending": func(ctx context.Context, f *accountsFixture, tenantID string) error {
			_, err := f.invitations.ListInvitations(ctx, &platformv1.ListInvitationsRequest{TenantId: tenantID, PendingOnly: true})
			return err
		},
		"RevokeInvitation": func(ctx context.Context, f *accountsFixture, _ string) error {
			_, err := f.invitations.RevokeInvitation(ctx, &platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: 7})
			return err
		},
		"DeleteInvitation": func(ctx context.Context, f *accountsFixture, _ string) error {
			_, err := f.invitations.DeleteInvitation(ctx, &platformv1.DeleteInvitationRequest{InvitationId: 42})
			return err
		},
	}
}

// requireAccountsRefused runs every accounts verb as ctx for the records of
// tenantID and requires PermissionDenied naming that tenant, with nothing
// asked of the IAM client and no invitation created, listed or changed.
func requireAccountsRefused(t *testing.T, ctx context.Context, systemTenant, tenantID string) {
	t.Helper()
	want := ErrIAMTenantForbidden{Requested: tenantID}.Error()
	for verb, call := range accountsVerbs() {
		t.Run(verb, func(t *testing.T) {
			f := newAccountsFixture(t, systemTenant, tenantID)
			err := call(ctx, f, tenantID)
			if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != want {
				t.Fatalf("err = %v, want PermissionDenied %q", err, want)
			}
			if f.client.reached != 0 {
				t.Fatalf("the refused request reached the IAM client %d times", f.client.reached)
			}
			if n := f.changedInvitations(); n != 0 {
				t.Fatalf("the refused request reached the invitation servicer %d times", n)
			}
		})
	}
}

// TestIAMAccounts_SystemTenantForAnotherRefused: a caller of the system
// tenant, and the local operator, who acts in it, are refused every user,
// role, policy and invitation verb on another tenant.
func TestIAMAccounts_SystemTenantForAnotherRefused(t *testing.T) {
	callers := map[string]context.Context{
		"gRPC token": tokenCallerContext(accountsSystemTenant),
		"QUIC token": quic.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: accountsSystemTenant}),
		"client certificate": context.WithValue(context.Background(), ContextKeyIdentity,
			&auth.Identity{TenantID: accountsSystemTenant}),
		"unix operator":  operatorContext(),
		"daemon process": peercred.ContextWithProcessCredentials(context.Background()),
	}
	for name, ctx := range callers {
		t.Run(name, func(t *testing.T) {
			requireAccountsRefused(t, ctx, accountsSystemTenant, accountsOtherTenant)
		})
	}
}

// TestIAMAccounts_OperatorActsInTheSystemTenant: the local operator is served
// every user, role, policy and invitation verb in the system tenant, as that
// tenant's own caller is, and a tenant's own caller is served in its tenant.
func TestIAMAccounts_OperatorActsInTheSystemTenant(t *testing.T) {
	callers := map[string]struct {
		ctx      context.Context
		tenantID string
	}{
		"unix operator":         {ctx: operatorContext(), tenantID: accountsSystemTenant},
		"system tenant's user":  {ctx: verifiedUserContext(accountsSystemTenant, "7"), tenantID: accountsSystemTenant},
		"another tenant's user": {ctx: verifiedUserContext(accountsOtherTenant, "7"), tenantID: accountsOtherTenant},
	}
	for name, caller := range callers {
		for verb, call := range accountsVerbs() {
			t.Run(name+"/"+verb, func(t *testing.T) {
				f := newAccountsFixture(t, accountsSystemTenant, caller.tenantID)
				if err := call(caller.ctx, f, caller.tenantID); err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				for _, asked := range f.client.policyTenants {
					if asked != caller.tenantID {
						t.Fatalf("policy asked for in tenant %q, want %q", asked, caller.tenantID)
					}
				}
			})
		}
	}
}

// TestIAMAccounts_OperatorWithoutASystemTenantRefused: where no system tenant
// is configured the local operator has no tenant, so every user, role, policy
// and invitation verb is refused.
func TestIAMAccounts_OperatorWithoutASystemTenantRefused(t *testing.T) {
	for _, tenantID := range []string{accountsSystemTenant, accountsOtherTenant} {
		t.Run(tenantID, func(t *testing.T) {
			requireAccountsRefused(t, operatorContext(), "", tenantID)
		})
	}
}

// TestIAMAccounts_NoCredentialsRefused: a caller with neither a tenant nor
// peer credentials is refused, also for the system tenant.
func TestIAMAccounts_NoCredentialsRefused(t *testing.T) {
	for verb, call := range accountsVerbs() {
		t.Run(verb, func(t *testing.T) {
			f := newAccountsFixture(t, accountsSystemTenant, accountsSystemTenant)
			if err := call(context.Background(), f, accountsSystemTenant); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("err = %v, want PermissionDenied", err)
			}
			if f.client.reached != 0 || f.changedInvitations() != 0 {
				t.Fatal("the refused request reached a client")
			}
		})
	}
}

// TestIAMAccounts_InvitationTokenIsTheCredential: the two invitation verbs
// that take the invitation's token answer its bearer in any tenant.
func TestIAMAccounts_InvitationTokenIsTheCredential(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"no credentials": context.Background(),
		"unix operator":  operatorContext(),
	} {
		t.Run(name, func(t *testing.T) {
			f := newAccountsFixture(t, accountsSystemTenant, accountsOtherTenant)
			if _, err := f.invitations.GetInvitationByToken(ctx, &platformv1.GetInvitationByTokenRequest{Token: "tok-1"}); err != nil {
				t.Fatalf("GetInvitationByToken: %v", err)
			}
			if _, err := f.invitations.AcceptInvitation(ctx, &platformv1.AcceptInvitationRequest{Token: "tok-1", UserId: 7}); err != nil {
				t.Fatalf("AcceptInvitation: %v", err)
			}
		})
	}
}

// TestIAMTenantLifecycle_OperatorKeepsIt: the local operator creates, reads,
// lists, updates and deletes every IAM tenant, with and without a configured
// system tenant.
func TestIAMTenantLifecycle_OperatorKeepsIt(t *testing.T) {
	for _, systemTenant := range []string{accountsSystemTenant, ""} {
		t.Run("system tenant "+systemTenant, func(t *testing.T) {
			ctx := operatorContext()
			svc := NewIAMGRPCService(slog.Default(), iamTenantOnlyClient{tenants: newMockIAMClientForTenant()}, nil)
			svc.SetSystemTenant(systemTenant)

			if _, err := svc.CreateTenant(ctx, &platformv1.CreateIAMTenantRequest{Id: accountsOtherTenant, Name: "B"}); err != nil {
				t.Fatalf("CreateTenant: %v", err)
			}
			got, err := svc.GetTenant(ctx, &platformv1.GetIAMTenantRequest{TenantId: accountsOtherTenant})
			if err != nil || got.GetTenant().GetId() != accountsOtherTenant {
				t.Fatalf("GetTenant = %v, %v", got, err)
			}
			listed, err := svc.ListTenants(ctx, &platformv1.ListIAMTenantsRequest{})
			if err != nil || len(listed.GetTenants()) != 1 {
				t.Fatalf("ListTenants = %v, %v; want the one tenant", listed, err)
			}
			if _, err := svc.UpdateTenant(ctx, &platformv1.UpdateIAMTenantRequest{TenantId: accountsOtherTenant, Name: "B2"}); err != nil {
				t.Fatalf("UpdateTenant: %v", err)
			}
			if _, err := svc.DeleteTenant(ctx, &platformv1.DeleteIAMTenantRequest{TenantId: accountsOtherTenant}); err != nil {
				t.Fatalf("DeleteTenant: %v", err)
			}
		})
	}
}

// TestIAMGroups_Unchanged: the group verbs and CheckPermission serve the local
// operator in the tenant the request names, serve a tenant's own caller, and
// refuse a caller of another tenant.
func TestIAMGroups_Unchanged(t *testing.T) {
	verbs := map[string]func(ctx context.Context, s *IAMGRPCService) error{
		"CreateGroup": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.CreateGroup(ctx, &platformv1.CreateIAMGroupRequest{TenantId: accountsOtherTenant, Id: "g-2", Name: "New"})
			return err
		},
		"GetGroup": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.GetGroup(ctx, &platformv1.GetIAMGroupRequest{TenantId: accountsOtherTenant, GroupId: "g-1"})
			return err
		},
		"ListGroups": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.ListGroups(ctx, &platformv1.ListIAMGroupsRequest{TenantId: accountsOtherTenant})
			return err
		},
		"UpdateGroup": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.UpdateGroup(ctx, &platformv1.UpdateIAMGroupRequest{TenantId: accountsOtherTenant, GroupId: "g-1", Name: "New"})
			return err
		},
		"DeleteGroup": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.DeleteGroup(ctx, &platformv1.DeleteIAMGroupRequest{TenantId: accountsOtherTenant, GroupId: "g-1"})
			return err
		},
		"AddGroupMember": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.AddGroupMember(ctx, &platformv1.AddGroupMemberRequest{TenantId: accountsOtherTenant, GroupId: "g-1", UserId: "u-1"})
			return err
		},
		"RemoveGroupMember": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.RemoveGroupMember(ctx, &platformv1.RemoveGroupMemberRequest{TenantId: accountsOtherTenant, GroupId: "g-1", UserId: "u-1"})
			return err
		},
		"CheckPermission": func(ctx context.Context, s *IAMGRPCService) error {
			_, err := s.CheckPermission(ctx, &platformv1.CheckIAMPermissionRequest{
				TenantId: accountsOtherTenant, SubjectId: "u-1", Action: "device:read", Resource: "device://rack-1",
			})
			return err
		},
	}
	callers := map[string]struct {
		ctx          context.Context
		systemTenant string
		want         codes.Code
	}{
		"unix operator":                         {ctx: operatorContext(), systemTenant: accountsSystemTenant, want: codes.OK},
		"unix operator without a system tenant": {ctx: operatorContext(), want: codes.OK},
		"own tenant":                            {ctx: tokenCallerContext(accountsOtherTenant), systemTenant: accountsSystemTenant, want: codes.OK},
		"system tenant":                         {ctx: tokenCallerContext(accountsSystemTenant), systemTenant: accountsSystemTenant, want: codes.PermissionDenied},
		"no credentials":                        {ctx: context.Background(), systemTenant: accountsSystemTenant, want: codes.PermissionDenied},
	}
	for name, caller := range callers {
		for verb, call := range verbs {
			t.Run(name+"/"+verb, func(t *testing.T) {
				ctx := context.Background()
				mem := newMemIAM()
				if _, err := mem.User().Create(ctx, accountsOtherTenant, &sdkiam.CreateUserRequest{Username: "u-1", Email: "u-1"}); err != nil {
					t.Fatalf("seed user: %v", err)
				}
				if _, err := mem.Group().Create(ctx, accountsOtherTenant, &sdkiam.CreateGroupRequest{ID: "g-1", Name: "Group"}); err != nil {
					t.Fatalf("seed group: %v", err)
				}
				svc := NewIAMGRPCService(slog.Default(), mem, mem.PEP())
				svc.SetSystemTenant(caller.systemTenant)
				if err := call(caller.ctx, svc); status.Code(err) != caller.want {
					t.Fatalf("err = %v, want %v", err, caller.want)
				}
			})
		}
	}
}

// TestVPNTenantDecision_Unchanged: a VPN request takes the decision that
// serves the local operator in any tenant and refuses another tenant's caller.
func TestVPNTenantDecision_Unchanged(t *testing.T) {
	callers := map[string]struct {
		ctx  context.Context
		want codes.Code
	}{
		"unix operator":  {ctx: operatorContext(), want: codes.OK},
		"own tenant":     {ctx: tokenCallerContext(accountsOtherTenant), want: codes.OK},
		"system tenant":  {ctx: tokenCallerContext(accountsSystemTenant), want: codes.PermissionDenied},
		"no credentials": {ctx: context.Background(), want: codes.PermissionDenied},
	}
	for name, caller := range callers {
		t.Run(name, func(t *testing.T) {
			if err := authorizeVPNTenant(caller.ctx, accountsOtherTenant); status.Code(err) != caller.want {
				t.Fatalf("err = %v, want %v", err, caller.want)
			}
		})
	}
}
