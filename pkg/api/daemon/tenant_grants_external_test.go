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

package daemon_test

import (
	"context"
	"errors"
	"testing"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// extIAMTenants is the IAM tenant directory the tenant manager writes to.
type extIAMTenants struct {
	tenants map[string]*iamsdk.Tenant
}

func (m *extIAMTenants) Reconcile(_ context.Context, tenantID string) (*iamsdk.ReconcileRolesResponse, error) {
	return &iamsdk.ReconcileRolesResponse{TenantID: tenantID}, nil
}

func (m *extIAMTenants) Create(_ context.Context, req *iamsdk.CreateTenantRequest) (*iamsdk.Tenant, error) {
	t := &iamsdk.Tenant{ID: req.Name + "-id", Name: req.Name}
	m.tenants[t.ID] = t
	return t, nil
}

func (m *extIAMTenants) Get(_ context.Context, tenantID string) (*iamsdk.Tenant, error) {
	if t, ok := m.tenants[tenantID]; ok {
		return t, nil
	}
	return nil, errors.New("tenant not found")
}

func (m *extIAMTenants) List(context.Context, *iamsdk.ListTenantsRequest) (*iamsdk.ListTenantsResponse, error) {
	out := &iamsdk.ListTenantsResponse{}
	for _, t := range m.tenants {
		out.Tenants = append(out.Tenants, *t)
	}
	out.Pagination.TotalCount = len(out.Tenants)
	return out, nil
}

func (m *extIAMTenants) Update(_ context.Context, tenantID string, _ *iamsdk.UpdateTenantRequest) (*iamsdk.Tenant, error) {
	return m.Get(context.Background(), tenantID)
}

func (m *extIAMTenants) Delete(_ context.Context, tenantID string) error {
	delete(m.tenants, tenantID)
	return nil
}

// extOwnerInviter mints the owner invitation the server asks for.
type extOwnerInviter struct{ calls int }

func (f *extOwnerInviter) TenantHasOwner(context.Context, string) (bool, error) { return false, nil }

func (f *extOwnerInviter) CreateInitialAdmin(_ context.Context, req *platformservice.CreateInvitationRequest) (*entities.Invitation, error) {
	f.calls++
	now := time.Now()
	return &entities.Invitation{
		ID: 1, Token: "token-1", TenantID: req.TenantID, Email: req.Email, Role: "owner",
		Status: entities.InvitationStatusPending, InitialAdmin: true,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}, nil
}

// extAllow grants every permission check.
type extAllow struct{}

func (extAllow) Check(context.Context, *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error) {
	return &iamsdk.CheckResponse{Allowed: true}, nil
}

// extGrants holds the one IAM user the caller is.
type extGrants struct{ asked int }

func (g *extGrants) GetUser(_ context.Context, _, userID string) (*iamsdk.User, error) {
	g.asked++
	if userID != "42" {
		return nil, errors.New("user not found")
	}
	return &iamsdk.User{ID: "42", Lifecycle: "active", Status: iamsdk.UserStatusActive}, nil
}

// TestTenantServer_OwnerInvitationWiredFromOutsidePackage: a caller outside
// package daemon builds a tenant server with the exported setters only, and
// an allowed system-tenant caller is issued an owner invitation. Before
// SetGrantsResolver was exported no outside caller could wire the grants, so
// every owner invitation such a server answered was refused (#3359).
func TestTenantServer_OwnerInvitationWiredFromOutsidePackage(t *testing.T) {
	cfg := tenant.DefaultConfig()
	cfg.EnableDEKIsolation = false
	iam := &extIAMTenants{tenants: map[string]*iamsdk.Tenant{}}
	mgr, err := tenant.NewManager(&tenant.ManagerConfig{IAMTenantClient: iam, IAMRoleClient: iam, Config: cfg})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	created, err := mgr.CreateTenant(context.Background(), &tenant.CreateTenantRequest{Name: "tenant-a"})
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	inviter := &extOwnerInviter{}
	grants := &extGrants{}
	s := daemon.NewTenantGRPCServer()
	s.SetSystemTenant("system")
	s.SetManager(mgr)
	s.SetInitialAdminInviter(inviter)
	s.SetPermissionDecider(extAllow{})
	s.SetGrantsResolver(grants)

	ctx := grpcapi.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
		TenantID: "system",
		Subject:  "42",
	})
	resp, err := s.CreateInitialAdminInvitation(ctx,
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: created.ID, Email: "owner@example.com"})
	if err != nil {
		t.Fatalf("owner invitation: %v", err)
	}
	if inviter.calls != 1 {
		t.Fatalf("inviter calls = %d, want 1", inviter.calls)
	}
	if grants.asked == 0 {
		t.Fatal("the caller's grants were never read")
	}
	if resp == nil {
		t.Fatal("owner invitation: nil response")
	}
}
