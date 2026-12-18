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

package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRoleListClient serves pages of roles keyed by page token.
type fakeRoleListClient struct {
	pages    map[string]*iam.ListRolesResponse
	err      error
	tenants  []string
	tokens   []string
	requests []*iam.ListRolesRequest
}

func (f *fakeRoleListClient) List(_ context.Context, tenantID string, req *iam.ListRolesRequest) (*iam.ListRolesResponse, error) {
	f.tenants = append(f.tenants, tenantID)
	f.tokens = append(f.tokens, req.PageToken)
	f.requests = append(f.requests, req)
	if f.err != nil {
		return nil, f.err
	}
	return f.pages[req.PageToken], nil
}

func rolePage(next string, names ...string) *iam.ListRolesResponse {
	resp := &iam.ListRolesResponse{Pagination: iam.PaginationInfo{NextPageToken: next, HasMore: next != ""}}
	for _, n := range names {
		resp.Roles = append(resp.Roles, iam.Role{Name: n})
	}
	return resp
}

// truncatingRoleListClient behaves as the pinned embedded IAM role list does
// (go-quicbaas transport/embedded handleIAMRoleList): it ignores PageToken,
// returns the first min(PageSize, N) of its sorted roles (PageSize <= 0 means
// 100) and never sets NextPageToken, HasMore or TotalCount.
type truncatingRoleListClient struct {
	roles     []string
	pageSizes []int
}

func (f *truncatingRoleListClient) List(_ context.Context, _ string, req *iam.ListRolesRequest) (*iam.ListRolesResponse, error) {
	f.pageSizes = append(f.pageSizes, req.PageSize)
	size := req.PageSize
	if size <= 0 {
		size = 100
	}
	n := min(size, len(f.roles))
	resp := &iam.ListRolesResponse{}
	for _, name := range f.roles[:n] {
		resp.Roles = append(resp.Roles, iam.Role{Name: name})
	}
	return resp, nil
}

func sortedRoleNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("role-%03d", i)
	}
	return names
}

// A tenant with more roles than one page holds is listed in full even when IAM
// returns no next-page token (Codex P1 on #1998).
func TestInvitationRoleLister_ListsPastFirstPageWithoutToken(t *testing.T) {
	want := sortedRoleNames(250)
	client := &truncatingRoleListClient{roles: want}

	names, err := newInvitationRoleLister(client, nil).RoleNames(context.Background(), "tenant-a")

	require.NoError(t, err)
	assert.Equal(t, want, names)
	assert.Contains(t, names, "role-249")
}

// A full token-less page at the largest page size may be truncated: the lister
// fails closed instead of returning a partial list.
func TestInvitationRoleLister_FullPageAtCapFailsClosed(t *testing.T) {
	client := &truncatingRoleListClient{roles: sortedRoleNames(invitationRoleMaxPageSize + 1)}

	names, err := newInvitationRoleLister(client, nil).RoleNames(context.Background(), "tenant-a")

	require.Error(t, err)
	assert.Nil(t, names)
}

// cappedRoleListClient behaves as the pinned embedded IAM role list does for a
// tenant holding more than 100 roles: whatever PageSize or PageToken it is
// asked for, it returns the first 100 of its sorted roles and never sets
// NextPageToken, HasMore or TotalCount. roles holds every role the tenant has.
type cappedRoleListClient struct {
	roles []string
	err   error
}

func (f *cappedRoleListClient) List(_ context.Context, _ string, _ *iam.ListRolesRequest) (*iam.ListRolesResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	resp := &iam.ListRolesResponse{}
	for _, name := range f.roles[:min(100, len(f.roles))] {
		resp.Roles = append(resp.Roles, iam.Role{Name: name})
	}
	return resp, nil
}

// invitationRoleAccepted answers the invitation role check (platformservice
// checkRoleListed) through the lister the daemon wires in: the role is
// accepted when the tenant's IAM holds a role of that name.
func invitationRoleAccepted(ctx context.Context, l platformservice.InvitationRoleLister, tenantID, role string) (bool, error) {
	if finder, ok := l.(platformservice.InvitationRoleFinder); ok {
		return finder.HasRole(ctx, tenantID, role)
	}
	names, err := l.RoleNames(ctx, tenantID)
	if err != nil {
		return false, err
	}
	for _, name := range names {
		if name == role {
			return true, nil
		}
	}
	return false, nil
}

// cappedRoleStorage is the embedded backend's role storage for a tenant
// holding more than 100 roles: ListRoles returns at most the first 100 of its
// sorted roles whatever it is asked, as the embedded role list does on the
// pinned SDK, while GetRoleByName answers from every role (#2427).
type cappedRoleStorage struct {
	roles []string
	err   error
}

func (s *cappedRoleStorage) CreateRole(context.Context, *qbiam.Role) error {
	return errors.New("not implemented")
}

func (s *cappedRoleStorage) GetRole(context.Context, string, string) (*qbiam.Role, error) {
	return nil, qbiam.ErrRoleNotFound
}

func (s *cappedRoleStorage) GetRoleByName(_ context.Context, tenantID, name string) (*qbiam.Role, error) {
	if s.err != nil {
		return nil, s.err
	}
	for _, role := range s.roles {
		if role == name {
			return &qbiam.Role{ID: "id-" + name, Name: name, TenantID: tenantID}, nil
		}
	}
	return nil, qbiam.ErrRoleNotFound
}

func (s *cappedRoleStorage) UpdateRole(context.Context, *qbiam.Role) error {
	return errors.New("not implemented")
}

func (s *cappedRoleStorage) DeleteRole(context.Context, string, string) error {
	return errors.New("not implemented")
}

func (s *cappedRoleStorage) ListRoles(_ context.Context, tenantID string, _ qbiam.ListOptions) ([]*qbiam.Role, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []*qbiam.Role
	for _, name := range s.roles[:min(100, len(s.roles))] {
		out = append(out, &qbiam.Role{ID: "id-" + name, Name: name, TenantID: tenantID})
	}
	return out, nil
}

// embeddedRoleLister builds the lister the daemon wires on the embedded
// backend: the capped role list client and an identity store over the same
// roles for the by-name lookup.
func embeddedRoleLister(roles []string, err error) *invitationRoleLister {
	store := qbiam.NewIdentityStore(qbiam.IdentityStoreOptions{
		RoleStorage: &cappedRoleStorage{roles: roles, err: err},
	})
	return newInvitationRoleLister(&cappedRoleListClient{roles: roles, err: err}, staticRoleStore{store: store})
}

// staticRoleStore hands out one identity store, as the embedded QuicBaaS
// service does.
type staticRoleStore struct {
	store *qbiam.IdentityStore
}

func (s staticRoleStore) GetIdentityStore(context.Context) (*qbiam.IdentityStore, error) {
	return s.store, nil
}

// An invitation naming a role past the first 100 is accepted even though the
// embedded IAM role list stops at 100 roles (#2427, Codex P1 on #1998).
func TestInvitationRoleLister_RoleBeyondFirstPageAccepted(t *testing.T) {
	ok, err := invitationRoleAccepted(context.Background(), embeddedRoleLister(sortedRoleNames(150), nil), "tenant-a", "role-120")

	require.NoError(t, err)
	assert.True(t, ok, "role-120 exists in the tenant and must be accepted")
}

// TestInvitationRoleLister_NoRoleStoreScansRoleList: without the embedded
// identity store (a remote backend) HasRole falls back to the paged role list.
func TestInvitationRoleLister_NoRoleStoreScansRoleList(t *testing.T) {
	l := newInvitationRoleLister(&cappedRoleListClient{roles: sortedRoleNames(50)}, nil)

	ok, err := l.HasRole(context.Background(), "tenant-a", "role-020")
	require.NoError(t, err)
	assert.True(t, ok)

	ok, err = l.HasRole(context.Background(), "tenant-a", "role-999")
	require.NoError(t, err)
	assert.False(t, ok)
}

// TestInvitationRoleLister_IsRoleFinder: the invitation service looks a role
// up by name only through platformservice.InvitationRoleFinder (#2427).
func TestInvitationRoleLister_IsRoleFinder(t *testing.T) {
	var svc platformservice.InvitationRoleLister = embeddedRoleLister(sortedRoleNames(150), nil)
	_, ok := svc.(platformservice.InvitationRoleFinder)
	require.True(t, ok, "the daemon's lister must look roles up by name")
}

// A role the tenant does not hold is still refused (#2427).
func TestInvitationRoleLister_UnknownRoleRefused(t *testing.T) {
	ok, err := invitationRoleAccepted(context.Background(), embeddedRoleLister(sortedRoleNames(150), nil), "tenant-a", "role-999")

	require.NoError(t, err)
	assert.False(t, ok)
}

// An empty role name is never accepted, and is refused without a lookup,
// even when the embedded identity store is wired (#2427).
func TestInvitationRoleLister_EmptyNameRefused(t *testing.T) {
	ok, err := embeddedRoleLister(sortedRoleNames(150), nil).HasRole(context.Background(), "tenant-a", "")

	require.NoError(t, err)
	assert.False(t, ok)
}

// failingRoleStore is an identityStoreProvider that cannot reach the store.
type failingRoleStore struct {
	err error
}

func (s failingRoleStore) GetIdentityStore(context.Context) (*qbiam.IdentityStore, error) {
	return nil, s.err
}

// An identity store that cannot be reached refuses the role with that error
// (#2427).
func TestInvitationRoleLister_StoreErrorReturned(t *testing.T) {
	cause := errors.New("identity store unavailable")
	l := newInvitationRoleLister(&cappedRoleListClient{roles: sortedRoleNames(150)}, failingRoleStore{err: cause})

	ok, err := l.HasRole(context.Background(), "tenant-a", "role-120")

	require.ErrorIs(t, err, cause)
	assert.False(t, ok)
}

// A provider that hands back no identity store refuses the role with an
// error, never an acceptance (#2427).
func TestInvitationRoleLister_NilStoreRefused(t *testing.T) {
	l := newInvitationRoleLister(&cappedRoleListClient{roles: sortedRoleNames(150)}, staticRoleStore{})

	ok, err := l.HasRole(context.Background(), "tenant-a", "role-120")

	require.Error(t, err)
	assert.False(t, ok)
}

// Without an App there is no embedded identity store, so the lister stays on
// the paged role-list fallback (#2427).
func TestEmbeddedIdentityStores_NilAppHasNoProvider(t *testing.T) {
	assert.Nil(t, embeddedIdentityStores(nil))
}

// A failed role lookup refuses the invitation: the error is returned, never
// an acceptance (#2427).
func TestInvitationRoleLister_LookupErrorRefuses(t *testing.T) {
	cause := errors.New("iam unavailable")

	ok, err := invitationRoleAccepted(context.Background(), embeddedRoleLister(sortedRoleNames(150), cause), "tenant-a", "role-120")

	require.ErrorIs(t, err, cause)
	assert.False(t, ok)
}

// TestInvitationRoleLister_ReadsEveryPage verifies the adapter returns the
// names from every page of the tenant's IAM role list, system roles included
// (#1992).
func TestInvitationRoleLister_ReadsEveryPage(t *testing.T) {
	client := &fakeRoleListClient{pages: map[string]*iam.ListRolesResponse{
		"":   rolePage("p2", "admin", "member"),
		"p2": rolePage("p3", "viewer"),
		"p3": rolePage("", "auditor"),
	}}

	names, err := newInvitationRoleLister(client, nil).RoleNames(context.Background(), "tenant-a")

	require.NoError(t, err)
	assert.Equal(t, []string{"admin", "member", "viewer", "auditor"}, names)
	assert.Equal(t, []string{"", "p2", "p3"}, client.tokens)
	assert.Equal(t, []string{"tenant-a", "tenant-a", "tenant-a"}, client.tenants)
	for _, req := range client.requests {
		assert.True(t, req.IncludeSystem)
	}
}

// TestInvitationRoleLister_StopsOnRepeatedToken verifies a server that hands
// back the same page token does not loop the adapter forever.
func TestInvitationRoleLister_StopsOnRepeatedToken(t *testing.T) {
	client := &fakeRoleListClient{pages: map[string]*iam.ListRolesResponse{
		"":   rolePage("p2", "admin"),
		"p2": rolePage("p2", "member"),
	}}

	names, err := newInvitationRoleLister(client, nil).RoleNames(context.Background(), "tenant-a")

	require.NoError(t, err)
	assert.Equal(t, []string{"admin", "member"}, names)
	assert.Equal(t, []string{"", "p2"}, client.tokens)
}

// TestInvitationRoleLister_NilPageStops verifies an empty response ends the
// listing.
func TestInvitationRoleLister_NilPageStops(t *testing.T) {
	client := &fakeRoleListClient{pages: map[string]*iam.ListRolesResponse{}}

	names, err := newInvitationRoleLister(client, nil).RoleNames(context.Background(), "tenant-a")

	require.NoError(t, err)
	assert.Empty(t, names)
	assert.Equal(t, []string{""}, client.tokens)
}

// TestInvitationRoleLister_ListError verifies a failed list call is returned.
func TestInvitationRoleLister_ListError(t *testing.T) {
	cause := errors.New("iam unavailable")
	client := &fakeRoleListClient{err: cause}

	names, err := newInvitationRoleLister(client, nil).RoleNames(context.Background(), "tenant-a")

	require.ErrorIs(t, err, cause)
	assert.Nil(t, names)
}

// TestWireInvitationRoleLister_NoIAMClientLeavesCreateRefused verifies the
// daemon wiring tolerates a disabled IAM service: no lister is set, so the
// invitation service still refuses Create instead of accepting any role.
func TestWireInvitationRoleLister_NoIAMClientLeavesCreateRefused(t *testing.T) {
	svc, err := platformservice.NewInvitationService(logging.NewLogger(slog.LevelWarn, os.Stderr), newSharedOwnerStore().invitations, nil)
	require.NoError(t, err)

	wireInvitationRoleLister(nil, svc, nil, nil)

	_, err = svc.Create(context.Background(), &platformservice.CreateInvitationRequest{
		TenantID: "tenant-a", Email: "a@example.com", Role: "member", InvitedByID: 1,
	})
	var unavailable platformservice.ErrInvitationRolesUnavailable
	require.ErrorAs(t, err, &unavailable)
}
