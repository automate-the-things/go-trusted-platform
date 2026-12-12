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

package backends

import (
	"context"
	"errors"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// recordingBinder is a fake AdminRoleBinder that records each call.
type recordingBinder struct {
	calls  int
	tenant string
	user   string
	err    error
	// issued records whether the certificate was issued before the bind.
	issuer *recordingIssuer
	issued bool
}

func (b *recordingBinder) BindAdminRole(_ context.Context, tenantID, username string) error {
	b.calls++
	b.tenant, b.user = tenantID, username
	if b.issuer != nil {
		b.issued = b.issuer.req != nil
	}
	return b.err
}

func TestAdminBundleIssuer_BindsTheAdminRoleAfterIssuing(t *testing.T) {
	issuer := &recordingIssuer{}
	binder := &recordingBinder{issuer: issuer}
	bundle, err := WithAdminRoleBinder(NewAdminBundleIssuer(issuer, testAdminIdentity), binder).IssueAdminBundle(context.Background())
	if err != nil {
		t.Fatalf("IssueAdminBundle: %v", err)
	}
	if bundle == nil || bundle.CertPEM != "cert" {
		t.Fatalf("bundle = %+v, want the issuer's answer", bundle)
	}
	if binder.calls != 1 {
		t.Fatalf("BindAdminRole calls = %d, want 1", binder.calls)
	}
	if binder.tenant != "system" || binder.user != common.AdminUsername {
		t.Errorf("BindAdminRole(%q, %q), want (system, %s)", binder.tenant, binder.user, common.AdminUsername)
	}
	if !binder.issued {
		t.Error("BindAdminRole ran before the certificate was issued")
	}
}

func TestAdminBundleIssuer_BindingFailureRefusesTheBundle(t *testing.T) {
	cause := errors.New("iam offline")
	binder := &recordingBinder{err: cause}
	bundle, err := WithAdminRoleBinder(NewAdminBundleIssuer(&recordingIssuer{}, testAdminIdentity), binder).IssueAdminBundle(context.Background())
	var bindErr *ErrAdminRoleBinding
	if !errors.As(err, &bindErr) || !errors.Is(err, cause) {
		t.Fatalf("err = %T: %v, want ErrAdminRoleBinding wrapping the cause", err, err)
	}
	if bundle != nil {
		t.Errorf("bundle = %+v, want none on a binding failure", bundle)
	}
	if bindErr.Error() == "" {
		t.Error("ErrAdminRoleBinding has an empty message")
	}
}

func TestAdminBundleIssuer_BindingFailureAfterCAError(t *testing.T) {
	ca := newSigningCA(t)
	ca.err = errors.New("ca offline")
	binder := &recordingBinder{}
	_, err := WithAdminRoleBinder(NewAdminBundleIssuer(PlatformCertIssuer(ca, nil), testAdminIdentity), binder).IssueAdminBundle(context.Background())
	if !errors.Is(err, ca.err) {
		t.Fatalf("err = %v, want the CA error", err)
	}
	if binder.calls != 0 {
		t.Errorf("BindAdminRole calls = %d, want 0 when no certificate was issued", binder.calls)
	}
}

func TestWithAdminRoleBinder_NilBinderKeepsTheIssuer(t *testing.T) {
	issuer := NewAdminBundleIssuer(&recordingIssuer{}, testAdminIdentity)
	got := WithAdminRoleBinder(issuer, nil)
	if got != issuer {
		t.Fatalf("WithAdminRoleBinder(issuer, nil) = %v, want the issuer unchanged", got)
	}
	bundle, err := got.IssueAdminBundle(context.Background())
	if err != nil || bundle == nil {
		t.Fatalf("IssueAdminBundle = %v, %v; want today's bundle", bundle, err)
	}
	if WithAdminRoleBinder(nil, &recordingBinder{}) != nil {
		t.Error("WithAdminRoleBinder(nil, binder) is not nil")
	}
}

// fakeIAM is an iamsdk.Client whose Role and User clients are in-memory.
type fakeIAM struct {
	iamsdk.Client
	roles *fakeRoles
	users *fakeUsers
}

func (f *fakeIAM) Role() iamsdk.RoleClient { return f.roles }
func (f *fakeIAM) User() iamsdk.UserClient { return f.users }

type fakeRoles struct {
	iamsdk.RoleClient
	roles []iamsdk.Role
	err   error
}

func (r *fakeRoles) List(context.Context, string, *iamsdk.ListRolesRequest) (*iamsdk.ListRolesResponse, error) {
	if r.err != nil {
		return nil, r.err
	}
	return &iamsdk.ListRolesResponse{Roles: r.roles}, nil
}

type assignCall struct{ tenant, user, role string }

type fakeUsers struct {
	iamsdk.UserClient
	user     *iamsdk.User
	findErr  error
	assigned []assignCall
	created  []*iamsdk.CreateUserRequest
}

// List serves the binder's paged username scan: the user (if any) sits
// on a second page behind a filler user, so the scan must follow the token.
func (u *fakeUsers) List(_ context.Context, _ string, req *iamsdk.ListUsersRequest) (*iamsdk.ListUsersResponse, error) {
	if u.findErr != nil {
		return nil, u.findErr
	}
	if req == nil || req.PageToken == "" {
		return &iamsdk.ListUsersResponse{
			Users:      []iamsdk.User{{ID: "u-filler", Username: "someone-else"}},
			Pagination: iamsdk.PaginationInfo{NextPageToken: "p2", HasMore: true},
		}, nil
	}
	if u.user == nil {
		return &iamsdk.ListUsersResponse{}, nil
	}
	return &iamsdk.ListUsersResponse{Users: []iamsdk.User{*u.user}}, nil
}

func (u *fakeUsers) AssignRole(_ context.Context, tenantID, userID, roleID string) error {
	u.assigned = append(u.assigned, assignCall{tenantID, userID, roleID})
	return nil
}

func (u *fakeUsers) Create(_ context.Context, _ string, req *iamsdk.CreateUserRequest) (*iamsdk.User, error) {
	u.created = append(u.created, req)
	return &iamsdk.User{ID: "u-new", Username: req.Username, Roles: req.Roles}, nil
}

func newFakeIAM(user *iamsdk.User) *fakeIAM {
	return &fakeIAM{
		roles: &fakeRoles{roles: []iamsdk.Role{{ID: "r-viewer", Name: "viewer"}, {ID: "r-admin", Name: common.ROLE_ADMIN}}},
		users: &fakeUsers{user: user},
	}
}

func TestIAMAdminRoleBinder_RoleAlreadyHeld(t *testing.T) {
	iam := newFakeIAM(&iamsdk.User{ID: "u1", Username: "admin", Roles: []string{"r-admin"}})
	if err := (&iamAdminRoleBinder{iam: iam}).BindAdminRole(context.Background(), "system", "admin"); err != nil {
		t.Fatalf("BindAdminRole: %v", err)
	}
	if len(iam.users.assigned) != 0 || len(iam.users.created) != 0 {
		t.Errorf("assigned %v, created %v; want neither when the role is held", iam.users.assigned, iam.users.created)
	}
}

func TestIAMAdminRoleBinder_AssignsAMissingRole(t *testing.T) {
	iam := newFakeIAM(&iamsdk.User{ID: "u1", Username: "admin", Roles: []string{"r-viewer"}})
	if err := (&iamAdminRoleBinder{iam: iam}).BindAdminRole(context.Background(), "system", "admin"); err != nil {
		t.Fatalf("BindAdminRole: %v", err)
	}
	want := assignCall{"system", "u1", "r-admin"}
	if len(iam.users.assigned) != 1 || iam.users.assigned[0] != want {
		t.Errorf("assigned = %v, want [%v]", iam.users.assigned, want)
	}
	if len(iam.users.created) != 0 {
		t.Errorf("created = %v, want none for an existing user", iam.users.created)
	}
}

func TestIAMAdminRoleBinder_CreatesAMissingUser(t *testing.T) {
	iam := newFakeIAM(nil)
	if err := (&iamAdminRoleBinder{iam: iam}).BindAdminRole(context.Background(), "system", "admin"); err != nil {
		t.Fatalf("BindAdminRole: %v", err)
	}
	if len(iam.users.created) != 1 {
		t.Fatalf("created = %v, want one user", iam.users.created)
	}
	req := iam.users.created[0]
	if req.Username != "admin" || len(req.Roles) != 1 || req.Roles[0] != "r-admin" {
		t.Errorf("Create request = %+v, want username admin with roles [r-admin]", req)
	}
	if len(iam.users.assigned) != 0 {
		t.Errorf("assigned = %v, want none after a create", iam.users.assigned)
	}
}

func TestIAMAdminRoleBinder_RoleListFailure(t *testing.T) {
	iam := newFakeIAM(&iamsdk.User{ID: "u1", Username: "admin"})
	iam.roles.err = errors.New("role store down")
	err := (&iamAdminRoleBinder{iam: iam}).BindAdminRole(context.Background(), "system", "admin")
	if err == nil || !errors.Is(err, iam.roles.err) {
		t.Fatalf("err = %v, want the role list failure", err)
	}
	if len(iam.users.assigned) != 0 || len(iam.users.created) != 0 {
		t.Error("the binder changed IAM after the role lookup failed")
	}
}

func TestIAMAdminRoleBinder_UserLookupFailure(t *testing.T) {
	iam := newFakeIAM(nil)
	iam.users.findErr = errors.New("user store down")
	err := (&iamAdminRoleBinder{iam: iam}).BindAdminRole(context.Background(), "system", "admin")
	if err == nil || !errors.Is(err, iam.users.findErr) {
		t.Fatalf("err = %v, want the user lookup failure", err)
	}
	if len(iam.users.created) != 0 {
		t.Error("a user was created after a lookup failure that is not NotFound")
	}
}

// truncatingUsers answers one full page of other users with no next-page
// token, as a transport that ignores paging would.
type truncatingUsers struct{ fakeUsers }

func (u *truncatingUsers) List(context.Context, string, *iamsdk.ListUsersRequest) (*iamsdk.ListUsersResponse, error) {
	users := make([]iamsdk.User, adminBinderUserPageSize)
	for i := range users {
		users[i] = iamsdk.User{ID: "u-other", Username: "other"}
	}
	return &iamsdk.ListUsersResponse{Users: users}, nil
}

func TestIAMAdminRoleBinder_TruncatedListingFailsClosed(t *testing.T) {
	users := &truncatingUsers{}
	iam := &truncatingIAM{fakeIAM: newFakeIAM(nil), users: users}
	err := (&iamAdminRoleBinder{iam: iam}).BindAdminRole(context.Background(), "system", "admin")
	if err == nil {
		t.Fatal("BindAdminRole on a truncated listing = nil, want an error")
	}
	if len(users.created) != 0 || len(users.assigned) != 0 {
		t.Errorf("created %v, assigned %v; want no change on a truncated listing", users.created, users.assigned)
	}
}

type truncatingIAM struct {
	*fakeIAM
	users *truncatingUsers
}

func (f *truncatingIAM) User() iamsdk.UserClient { return f.users }

func TestPlatformAdminRoleBinder_NilWithoutARemoteIAM(t *testing.T) {
	cases := map[string]*app.App{
		"nil app":             nil,
		"no quicbaas config":  {},
		"embedded quicbaas":   {QuicBaaSConfig: &quicbaas.Config{Transport: quicbaas.TransportEmbedded}},
		"no SDK client (TCP)": {QuicBaaSConfig: &quicbaas.Config{}},
	}
	for name, a := range cases {
		t.Run(name, func(t *testing.T) {
			if got := PlatformAdminRoleBinder(a); got != nil {
				t.Errorf("PlatformAdminRoleBinder = %T, want nil", got)
			}
		})
	}
}
