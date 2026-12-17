package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeInitialAdminInviter records the request the tenant gRPC server hands
// to the owner-minting path.
type fakeInitialAdminInviter struct {
	calls int
	got   *platformservice.CreateInvitationRequest
	// stored holds every owner invitation created.
	stored []*entities.Invitation
	// owned and ownedErr answer TenantHasOwner.
	owned    bool
	ownedErr error
}

func (f *fakeInitialAdminInviter) TenantHasOwner(context.Context, string) (bool, error) {
	return f.owned, f.ownedErr
}

// fakePermissions answers the owner-invitation path's tenant:write check
// and records what it was asked.
type fakePermissions struct {
	allow bool
	err   error
	got   *iamsdk.CheckRequest
}

func (p *fakePermissions) Check(_ context.Context, req *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error) {
	p.got = req
	if p.err != nil {
		return nil, p.err
	}
	return &iamsdk.CheckResponse{Allowed: p.allow}, nil
}

func (f *fakeInitialAdminInviter) CreateInitialAdmin(
	_ context.Context,
	req *platformservice.CreateInvitationRequest,
) (*entities.Invitation, error) {
	f.calls++
	f.got = req
	now := time.Now()
	inv := &entities.Invitation{
		ID:           uint64(f.calls),
		Token:        "token-1",
		TenantID:     req.TenantID,
		Email:        req.Email,
		Role:         "owner",
		Status:       entities.InvitationStatusPending,
		InitialAdmin: true,
		ExpiresAt:    now.Add(time.Hour),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	f.stored = append(f.stored, inv)
	return inv, nil
}

// The daemon hands the registry's invitation service to the tenant server
// by a type assertion; this keeps the concrete service on the capability.
var _ initialAdminInviter = (*platformservice.InvitationService)(nil)

const initialAdminSystemTenant = "system"

// systemAdminCallerContext is a system-tenant platform-token caller whose
// token subject is the given user id.
func systemAdminCallerContext(subject string) context.Context {
	return grpcapi.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
		TenantID: initialAdminSystemTenant,
		Subject:  subject,
	})
}

func newInitialAdminServer(inviter initialAdminInviter) *TenantGRPCServer {
	s := NewTenantGRPCServer()
	s.SetSystemTenant(initialAdminSystemTenant)
	cfg := tenant.DefaultConfig()
	cfg.EnableDEKIsolation = false
	mgr, err := tenant.NewManager(&tenant.ManagerConfig{
		IAMTenantClient: newMockIAMClientForServer(),
		IAMRoleClient:   newMockIAMClientForServer(),
		Config:          cfg,
	})
	if err != nil {
		panic(err)
	}
	if _, err := mgr.CreateTenant(context.Background(), &tenant.CreateTenantRequest{Name: initialAdminTenantName}); err != nil {
		panic(err)
	}
	s.SetManager(mgr)
	if inviter != nil {
		s.SetInitialAdminInviter(inviter)
	}
	s.SetPermissionDecider(&fakePermissions{allow: true})
	return s
}

// initialAdminTenantName names the one tenant newInitialAdminServer creates.
const initialAdminTenantName = "tenant-a"

// initialAdminTenantID is the stored id of the tenant newInitialAdminServer
// creates: an owner invitation names an existing tenant (#2362).
func initialAdminTenantID(s *TenantGRPCServer) string {
	entity, err := s.manager.GetTenantByName(context.Background(), initialAdminTenantName)
	if err != nil {
		panic(err)
	}
	return entity.ID
}

// TestCreateInitialAdminInvitation_UnknownTenantIsNotFound: an owner
// invitation for a tenant that does not exist answers NotFound and stores
// nothing (#2362).
func TestCreateInitialAdminInvitation_UnknownTenantIsNotFound(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s := newInitialAdminServer(fake)
	_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("42"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: "no-such-tenant", Email: "owner@example.com"})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("unknown tenant: code = %v (%v), want NotFound", status.Code(err), err)
	}
	if fake.calls != 0 {
		t.Fatalf("inviter calls = %d, want 0", fake.calls)
	}
}

// TestCreateInitialAdminInvitation_OneOwnerPerTenant: a tenant with a live
// or accepted owner invitation is refused a second one (AlreadyExists), so a
// tenant never gets two owners; an expired or revoked one does not count.
func TestCreateInitialAdminInvitation_OneOwnerPerTenant(t *testing.T) {
	ctx := systemAdminCallerContext("42")
	cases := map[string]struct {
		owned    bool
		ownedErr error
		wantCode codes.Code
	}{
		"owned":                {owned: true, wantCode: codes.AlreadyExists},
		"no owner":             {wantCode: codes.OK},
		"ownership unreadable": {ownedErr: errors.New("store down"), wantCode: codes.Internal},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInitialAdminInviter{owned: tc.owned, ownedErr: tc.ownedErr}
			s := newInitialAdminServer(fake)
			_, err := s.CreateInitialAdminInvitation(ctx,
				&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
			if status.Code(err) != tc.wantCode {
				t.Fatalf("owner invitation: code = %v (%v), want %v", status.Code(err), err, tc.wantCode)
			}
			wantCalls := 0
			if tc.wantCode == codes.OK {
				wantCalls = 1
			}
			if fake.calls != wantCalls {
				t.Fatalf("inviter calls = %d, want %d", fake.calls, wantCalls)
			}
		})
	}
}

// TestCreateInitialAdminInvitation_NeedsTenantWrite: membership of the system
// tenant is not enough; the resolved caller needs tenant:write from the IAM
// decision point, and no decision point, a denial or a failed check refuses
// before anything is created.
func TestCreateInitialAdminInvitation_NeedsTenantWrite(t *testing.T) {
	ctx := systemAdminCallerContext("42")
	cases := map[string]permissionDecider{
		"denied":            &fakePermissions{allow: false},
		"check failed":      &fakePermissions{err: errors.New("pep down")},
		"no decision point": nil,
	}
	for name, pep := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInitialAdminInviter{}
			s := newInitialAdminServer(fake)
			s.SetPermissionDecider(pep)
			_, err := s.CreateInitialAdminInvitation(ctx,
				&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("code = %v (%v), want PermissionDenied", status.Code(err), err)
			}
			if fake.calls != 0 {
				t.Fatalf("an invitation was created without tenant:write")
			}
		})
	}

	pep := &fakePermissions{allow: true}
	s := newInitialAdminServer(&fakeInitialAdminInviter{})
	s.SetPermissionDecider(pep)
	if _, err := s.CreateInitialAdminInvitation(ctx,
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"}); err != nil {
		t.Fatalf("granted: %v", err)
	}
	if pep.got == nil || pep.got.Subject.ID != "42" || pep.got.Subject.TenantID != initialAdminSystemTenant ||
		pep.got.Resource != "tenant" || pep.got.Action != "write" {
		t.Fatalf("check asked %+v, want subject 42 of %q on tenant/write", pep.got, initialAdminSystemTenant)
	}
}

// TestCreateInitialAdminInvitation_MalformedEmailIsInvalidArgument: an
// address registration would refuse is refused before anything is stored.
func TestCreateInitialAdminInvitation_MalformedEmailIsInvalidArgument(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s := newInitialAdminServer(fake)
	_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("42"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "not-an-address"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %v (%v), want InvalidArgument", status.Code(err), err)
	}
	if fake.calls != 0 {
		t.Fatalf("an invitation was created for a malformed address")
	}
}

func TestTenantGRPCServer_CreateInitialAdminInvitation_SystemTenantOnly(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s := newInitialAdminServer(fake)
	req := &platformv1.CreateInitialAdminInvitationRequest{
		TenantId: initialAdminTenantID(s),
		Email:    "owner@example.com",
	}

	_, err := s.CreateInitialAdminInvitation(tokenCallerContext("tenant-a"), req)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("own-tenant caller: got %v, want PermissionDenied", err)
	}
	if fake.calls != 0 {
		t.Fatalf("own-tenant caller reached the inviter %d times", fake.calls)
	}

	resp, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("42"), req)
	if err != nil {
		t.Fatalf("system tenant: %v", err)
	}
	if resp.GetInvitation().GetTenantId() != initialAdminTenantID(s) {
		t.Fatalf("invitation tenant = %q, want %q", resp.GetInvitation().GetTenantId(), initialAdminTenantID(s))
	}
	if fake.calls != 1 || fake.got.TenantID != initialAdminTenantID(s) || fake.got.Email != "owner@example.com" {
		t.Fatalf("inviter saw calls=%d req=%+v", fake.calls, fake.got)
	}
}

func TestTenantGRPCServer_CreateInitialAdminInvitation_RequiresEmail(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s := newInitialAdminServer(fake)
	_, err := s.CreateInitialAdminInvitation(tokenCallerContext(initialAdminSystemTenant),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s)})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("got %v, want InvalidArgument", err)
	}
	if fake.calls != 0 {
		t.Fatalf("inviter called without an email")
	}
}

func TestTenantGRPCServer_CreateInitialAdminInvitation_NoInviter(t *testing.T) {
	s := newInitialAdminServer(nil)
	_, err := s.CreateInitialAdminInvitation(tokenCallerContext(initialAdminSystemTenant),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
}

// The invitation service refuses an empty role and a zero inviter, so the
// handler must supply the tenant owner role and the caller's user id.
func TestCreateInitialAdminInvitation_SendsOwnerRoleAndInviter(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s := newInitialAdminServer(fake)
	_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("42"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
	if err != nil {
		t.Fatalf("system tenant: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("inviter calls = %d, want 1", fake.calls)
	}
	if fake.got.Role != platformservice.DefaultTenantOwnerRole {
		t.Fatalf("role = %q, want %q", fake.got.Role, platformservice.DefaultTenantOwnerRole)
	}
	if fake.got.InvitedByID != 42 {
		t.Fatalf("invited_by = %d, want 42", fake.got.InvitedByID)
	}
}

func TestCreateInitialAdminInvitation_NoNumericCallerIDIsRefused(t *testing.T) {
	for _, subject := range []string{"", "alice", "0"} {
		fake := &fakeInitialAdminInviter{}
		s := newInitialAdminServer(fake)
		_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext(subject),
			&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("subject %q: got %v, want FailedPrecondition", subject, err)
		}
		if fake.calls != 0 {
			t.Fatalf("subject %q reached the inviter %d times", subject, fake.calls)
		}
	}
}

// TestCreateInitialAdminInvitation_RESTIdentityRecordsInviter pins that the
// webservice REST identity (a verified platform token or an IAM session)
// reaches callerUserID, so a system-tenant admin calling over REST is
// recorded as the inviter rather than refused with FailedPrecondition.
func TestCreateInitialAdminInvitation_RESTIdentityRecordsInviter(t *testing.T) {
	cases := map[string]context.Context{
		"platform token": webiam.SetAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
			TenantID: initialAdminSystemTenant,
			Subject:  "42",
		}),
		"iam session": webiam.SetSessionInContext(context.Background(),
			webiam.NewIAMSession(&iamsdk.User{ID: "42", TenantID: initialAdminSystemTenant})),
	}
	for name, ctx := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInitialAdminInviter{}
			s := newInitialAdminServer(fake)
			_, err := s.CreateInitialAdminInvitation(ctx,
				&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
			if status.Code(err) == codes.FailedPrecondition {
				t.Fatalf("REST caller refused as having no user id: %v", err)
			}
			if err != nil {
				t.Fatalf("REST caller: %v", err)
			}
			if fake.got.InvitedByID != 42 {
				t.Fatalf("invited_by = %d, want 42", fake.got.InvitedByID)
			}
		})
	}
}

// fakeInviterResolver maps a login email to a stored IAM user, as the
// platform user service does.
type fakeInviterResolver struct {
	users     map[string]*entities.User
	usernames map[string]*entities.User
	calls     int
	// emailCalls and usernameCalls count the lookups by kind.
	emailCalls    int
	usernameCalls int
}

func (f *fakeInviterResolver) GetByEmail(_ context.Context, email string) (*entities.User, error) {
	f.calls++
	f.emailCalls++
	if u, ok := f.users[email]; ok {
		return u, nil
	}
	return nil, platformservice.ErrUserNotFound{Email: email}
}

func (f *fakeInviterResolver) GetByUsername(_ context.Context, username string) (*entities.User, error) {
	f.calls++
	f.usernameCalls++
	if u, ok := f.usernames[username]; ok {
		return u, nil
	}
	return nil, platformservice.ErrUserNotFound{}
}

const initialAdminInviterEmail = "admin@example.com"

// initialAdminInviterUsername is the system admin's certificate subject: a
// bare username, which resolves through the SDK's FindByUsername.
const initialAdminInviterUsername = "admin"

func newResolvingInitialAdminServer(inviter initialAdminInviter) (*TenantGRPCServer, *fakeInviterResolver) {
	s := newInitialAdminServer(inviter)
	r := &fakeInviterResolver{
		users: map[string]*entities.User{
			initialAdminInviterEmail: {ID: 7, Email: initialAdminInviterEmail},
		},
		usernames: map[string]*entities.User{
			initialAdminInviterUsername: {ID: 9},
		},
	}
	s.SetInviterResolver(r)
	return s, r
}

// A real session keeps the login name (email) as the subject and an mTLS
// identity carries the certificate email, so neither is a decimal user id.
// Each resolves to the stored IAM user before the inviter is recorded.
func TestCreateInitialAdminInvitation_EmailSubjectResolvesInviter(t *testing.T) {
	cases := map[string]context.Context{
		"platform token": systemAdminCallerContext(initialAdminInviterEmail),
		"webiam platform token": webiam.SetAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
			TenantID: initialAdminSystemTenant,
			Subject:  initialAdminInviterEmail,
		}),
		"webiam session": webiam.SetSessionInContext(context.Background(),
			webiam.NewIAMSession(&iamsdk.User{ID: initialAdminInviterEmail, Email: initialAdminInviterEmail, TenantID: initialAdminSystemTenant})),
		"mtls identity": context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{
			ID:       initialAdminInviterEmail,
			TenantID: initialAdminSystemTenant,
			Email:    initialAdminInviterEmail,
			Name:     "Admin",
		}),
	}
	for name, ctx := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInitialAdminInviter{}
			s, _ := newResolvingInitialAdminServer(fake)
			_, err := s.CreateInitialAdminInvitation(ctx,
				&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
			if err != nil {
				t.Fatalf("email caller: %v", err)
			}
			if fake.got == nil || fake.got.InvitedByID != 7 {
				t.Fatalf("invited_by = %+v, want 7", fake.got)
			}
		})
	}
}

func TestCreateInitialAdminInvitation_UnknownEmailIsRefused(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s, r := newResolvingInitialAdminServer(fake)
	_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("stranger@example.com"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
	if fake.calls != 0 {
		t.Fatalf("unknown caller reached the inviter %d times", fake.calls)
	}
	if r.calls == 0 {
		t.Fatalf("the resolver was not consulted")
	}
}

// The system admin's mTLS subject is the bare username: it resolves to the
// system tenant's IAM user by username, never by email.
func TestCreateInitialAdminInvitation_UsernameSubjectResolvesInviter(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s, r := newResolvingInitialAdminServer(fake)
	if _, err := s.CreateInitialAdminInvitation(systemAdminCallerContext(initialAdminInviterUsername),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"}); err != nil {
		t.Fatalf("username caller: %v", err)
	}
	if fake.got == nil || fake.got.InvitedByID != 9 {
		t.Fatalf("invited_by = %+v, want 9", fake.got)
	}
	if r.usernameCalls != 1 || r.emailCalls != 0 {
		t.Fatalf("lookups: username %d email %d; want 1, 0", r.usernameCalls, r.emailCalls)
	}
}

// An email subject still resolves by email, never by username.
func TestCreateInitialAdminInvitation_EmailSubjectUsesGetByEmail(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s, r := newResolvingInitialAdminServer(fake)
	if _, err := s.CreateInitialAdminInvitation(systemAdminCallerContext(initialAdminInviterEmail),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"}); err != nil {
		t.Fatalf("email caller: %v", err)
	}
	if r.emailCalls != 1 || r.usernameCalls != 0 {
		t.Fatalf("lookups: email %d username %d; want 1, 0", r.emailCalls, r.usernameCalls)
	}
}

func TestCreateInitialAdminInvitation_UnknownUsernameIsRefused(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s, r := newResolvingInitialAdminServer(fake)
	_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("stranger"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
	if fake.calls != 0 {
		t.Fatalf("unknown caller reached the inviter %d times", fake.calls)
	}
	if r.usernameCalls != 1 {
		t.Fatalf("username lookups = %d, want 1", r.usernameCalls)
	}
}

// A system-tenant caller with no identity (the Unix-socket operator) has no
// name to resolve: it is refused and the resolver is never called.
func TestCreateInitialAdminInvitation_IdentitylessCallerIsRefused(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s, r := newResolvingInitialAdminServer(fake)
	_, err := s.CreateInitialAdminInvitation(tokenCallerContext(initialAdminSystemTenant),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
	if fake.calls != 0 || r.calls != 0 {
		t.Fatalf("inviter calls %d, resolver calls %d; want 0, 0", fake.calls, r.calls)
	}
}

// failingInviterResolver answers every lookup with err.
type failingInviterResolver struct {
	err   error
	calls int
}

func (f *failingInviterResolver) GetByEmail(_ context.Context, _ string) (*entities.User, error) {
	f.calls++
	return nil, f.err
}

func (f *failingInviterResolver) GetByUsername(_ context.Context, _ string) (*entities.User, error) {
	f.calls++
	return nil, f.err
}

// An IAM user whose canonical id is not a positive decimal cannot be
// recorded as the inviter: the RPC refuses it FailedPrecondition (#2362).
func TestCreateInitialAdminInvitation_UnusableInviterIDIsFailedPrecondition(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s := newInitialAdminServer(fake)
	r := &failingInviterResolver{err: ErrInviterIDNotUsable{ID: "usr-abc"}}
	s.SetInviterResolver(r)
	_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext(initialAdminInviterEmail),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
	if fake.calls != 0 {
		t.Fatalf("an unusable inviter id reached the inviter %d times", fake.calls)
	}
	if r.calls == 0 {
		t.Fatalf("the resolver was not consulted")
	}
}

// Owner question 5 (ruling 2040): a caller with no IAM identity is refused
// with the typed ErrCallerNotSignedIn, FailedPrecondition, which tells it to
// sign in. That covers a caller with no identity at all (the Unix-socket
// operator) and one whose name is no stored IAM user.
func TestCreateInitialAdminInvitation_NoIAMIdentityIsToldToSignIn(t *testing.T) {
	cases := map[string]struct {
		ctx  context.Context
		name string
	}{
		"identity-less":    {tokenCallerContext(initialAdminSystemTenant), ""},
		"unknown username": {systemAdminCallerContext("stranger"), "stranger"},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			fake := &fakeInitialAdminInviter{}
			s, _ := newResolvingInitialAdminServer(fake)
			_, err := s.CreateInitialAdminInvitation(tc.ctx,
				&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
			var notSignedIn ErrCallerNotSignedIn
			if !errors.As(err, &notSignedIn) {
				t.Fatalf("got %T %v, want ErrCallerNotSignedIn", err, err)
			}
			if notSignedIn.Name != tc.name {
				t.Fatalf("name = %q, want %q", notSignedIn.Name, tc.name)
			}
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("code = %v, want FailedPrecondition", status.Code(err))
			}
			if !strings.Contains(status.Convert(err).Message(), "sign in") {
				t.Fatalf("message %q does not tell the caller to sign in", status.Convert(err).Message())
			}
			if fake.calls != 0 {
				t.Fatalf("a caller with no IAM identity reached the inviter %d times", fake.calls)
			}
		})
	}
}

// An IAM transport that routes no username lookup (the pinned SDK's embedded
// transport) is refused with the typed ErrInviterLookupUnsupported as
// Unimplemented, not hidden behind an Internal error.
func TestCreateInitialAdminInvitation_UnroutedUsernameLookupIsUnimplemented(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s := newInitialAdminServer(fake)
	cause := embedded.NewUnknownMethodError("quicbaas.IAM.User", "FindByUsername")
	s.SetInviterResolver(&failingInviterResolver{err: ErrInviterLookupUnsupported{Name: "admin", Cause: cause}})
	_, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("admin"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"})
	var unsupported ErrInviterLookupUnsupported
	if !errors.As(err, &unsupported) || unsupported.Name != "admin" {
		t.Fatalf("got %T %v, want ErrInviterLookupUnsupported for admin", err, err)
	}
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("code = %v, want Unimplemented", status.Code(err))
	}
	if fake.calls != 0 {
		t.Fatalf("an unresolved inviter reached the inviter %d times", fake.calls)
	}
}

// A numeric subject is already the user id and needs no lookup.
func TestCreateInitialAdminInvitation_NumericSubjectSkipsResolver(t *testing.T) {
	fake := &fakeInitialAdminInviter{}
	s, r := newResolvingInitialAdminServer(fake)
	if _, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("42"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: initialAdminTenantID(s), Email: "owner@example.com"}); err != nil {
		t.Fatalf("numeric caller: %v", err)
	}
	if fake.got.InvitedByID != 42 || r.calls != 0 {
		t.Fatalf("invited_by = %d, resolver calls = %d; want 42, 0", fake.got.InvitedByID, r.calls)
	}
}
