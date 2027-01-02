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

package iam

import (
	"context"
	"testing"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	qberrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov964NotFound is the typed not-found error the fake SDK clients return
// for an unknown ID, the way the real SDK clients do.
type cov964NotFound struct {
	Kind string
	ID   string
}

func (e cov964NotFound) Error() string { return e.Kind + " not found: " + e.ID }

// cov964Unavailable is the error a fake returns when told the store is down.
type cov964Unavailable struct{}

func (cov964Unavailable) Error() string { return "iam store unavailable" }

// cov964Users is an in-memory UserClient keyed by user ID.
type cov964Users struct {
	iamsdk.UserClient
	users   map[string]*iamsdk.User
	updated *iamsdk.UpdateUserRequest
	listed  *iamsdk.ListUsersRequest
}

func (c *cov964Users) Get(_ context.Context, _, userID string) (*iamsdk.User, error) {
	if u, ok := c.users[userID]; ok {
		return u, nil
	}
	return nil, cov964NotFound{Kind: "user", ID: userID}
}

func (c *cov964Users) GetByEmail(_ context.Context, _, email string) (*iamsdk.User, error) {
	for _, u := range c.users {
		if u.Email == email {
			return u, nil
		}
	}
	return nil, cov964NotFound{Kind: "user", ID: email}
}

func (c *cov964Users) List(_ context.Context, _ string, req *iamsdk.ListUsersRequest) (*iamsdk.ListUsersResponse, error) {
	c.listed = req
	resp := &iamsdk.ListUsersResponse{}
	for _, u := range c.users {
		resp.Users = append(resp.Users, *u)
	}
	return resp, nil
}

func (c *cov964Users) Update(ctx context.Context, tenantID, userID string, req *iamsdk.UpdateUserRequest) (*iamsdk.User, error) {
	c.updated = req
	return c.Get(ctx, tenantID, userID)
}

func (c *cov964Users) Delete(_ context.Context, _, userID string) error {
	if _, ok := c.users[userID]; !ok {
		return cov964NotFound{Kind: "user", ID: userID}
	}
	delete(c.users, userID)
	return nil
}

// cov964Groups is an in-memory GroupClient keyed by group ID; members maps a
// group ID to its member user IDs.
type cov964Groups struct {
	iamsdk.GroupClient
	groups  map[string]*iamsdk.Group
	members map[string][]string
}

func (c *cov964Groups) Create(_ context.Context, tenantID string, _ *iamsdk.CreateGroupRequest) (*iamsdk.Group, error) {
	g := &iamsdk.Group{ID: "group-new", TenantID: tenantID}
	c.groups[g.ID] = g
	return g, nil
}

func (c *cov964Groups) Get(_ context.Context, _, groupID string) (*iamsdk.Group, error) {
	if g, ok := c.groups[groupID]; ok {
		return g, nil
	}
	return nil, cov964NotFound{Kind: "group", ID: groupID}
}

func (c *cov964Groups) List(_ context.Context, _ string, _ *iamsdk.ListGroupsRequest) (*iamsdk.ListGroupsResponse, error) {
	resp := &iamsdk.ListGroupsResponse{}
	for _, g := range c.groups {
		resp.Groups = append(resp.Groups, *g)
	}
	return resp, nil
}

func (c *cov964Groups) Update(ctx context.Context, tenantID, groupID string, _ *iamsdk.UpdateGroupRequest) (*iamsdk.Group, error) {
	return c.Get(ctx, tenantID, groupID)
}

func (c *cov964Groups) Delete(_ context.Context, _, groupID string) error {
	if _, ok := c.groups[groupID]; !ok {
		return cov964NotFound{Kind: "group", ID: groupID}
	}
	delete(c.groups, groupID)
	return nil
}

func (c *cov964Groups) AddMember(_ context.Context, _, groupID, userID string) error {
	if _, ok := c.groups[groupID]; !ok {
		return cov964NotFound{Kind: "group", ID: groupID}
	}
	c.members[groupID] = append(c.members[groupID], userID)
	return nil
}

func (c *cov964Groups) RemoveMember(_ context.Context, _, groupID, userID string) error {
	kept := make([]string, 0, len(c.members[groupID]))
	found := false
	for _, m := range c.members[groupID] {
		if m == userID {
			found = true
			continue
		}
		kept = append(kept, m)
	}
	if !found {
		return cov964NotFound{Kind: "member", ID: userID}
	}
	c.members[groupID] = kept
	return nil
}

// cov964Roles is an in-memory RoleClient keyed by role ID.
type cov964Roles struct {
	iamsdk.RoleClient
	roles map[string]*iamsdk.Role
}

func (c *cov964Roles) Create(_ context.Context, tenantID string, _ *iamsdk.CreateRoleRequest) (*iamsdk.Role, error) {
	r := &iamsdk.Role{ID: "role-new", TenantID: tenantID}
	c.roles[r.ID] = r
	return r, nil
}

func (c *cov964Roles) Get(_ context.Context, _, roleID string) (*iamsdk.Role, error) {
	if r, ok := c.roles[roleID]; ok {
		return r, nil
	}
	return nil, cov964NotFound{Kind: "role", ID: roleID}
}

func (c *cov964Roles) List(_ context.Context, _ string, _ *iamsdk.ListRolesRequest) (*iamsdk.ListRolesResponse, error) {
	resp := &iamsdk.ListRolesResponse{}
	for _, r := range c.roles {
		resp.Roles = append(resp.Roles, *r)
	}
	return resp, nil
}

func (c *cov964Roles) Update(ctx context.Context, tenantID, roleID string, _ *iamsdk.UpdateRoleRequest) (*iamsdk.Role, error) {
	return c.Get(ctx, tenantID, roleID)
}

func (c *cov964Roles) Delete(_ context.Context, _, roleID string) error {
	if _, ok := c.roles[roleID]; !ok {
		return cov964NotFound{Kind: "role", ID: roleID}
	}
	delete(c.roles, roleID)
	return nil
}

// cov964Tenants is an in-memory TenantClient that records the requests it
// was sent; err, when set, fails every call.
type cov964Tenants struct {
	iamsdk.TenantClient
	tenants map[string]*iamsdk.Tenant
	created *iamsdk.CreateTenantRequest
	updated *iamsdk.UpdateTenantRequest
	listed  *iamsdk.ListTenantsRequest
	err     error
}

func (c *cov964Tenants) Create(_ context.Context, req *iamsdk.CreateTenantRequest) (*iamsdk.Tenant, error) {
	c.created = req
	if c.err != nil {
		return nil, c.err
	}
	t := &iamsdk.Tenant{ID: req.ID, Name: req.Name, Settings: req.Settings, CreatedAt: time.Unix(1700000000, 0).UTC()}
	c.tenants[t.ID] = t
	return t, nil
}

func (c *cov964Tenants) Get(_ context.Context, tenantID string) (*iamsdk.Tenant, error) {
	if c.err != nil {
		return nil, c.err
	}
	if t, ok := c.tenants[tenantID]; ok {
		return t, nil
	}
	return nil, cov964NotFound{Kind: "tenant", ID: tenantID}
}

func (c *cov964Tenants) Update(ctx context.Context, tenantID string, req *iamsdk.UpdateTenantRequest) (*iamsdk.Tenant, error) {
	c.updated = req
	t, err := c.Get(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	t.Settings = req.Settings
	t.UpdatedAt = time.Unix(1700000100, 0).UTC()
	return t, nil
}

func (c *cov964Tenants) Delete(_ context.Context, tenantID string) error {
	if _, ok := c.tenants[tenantID]; !ok {
		return cov964NotFound{Kind: "tenant", ID: tenantID}
	}
	delete(c.tenants, tenantID)
	return nil
}

func (c *cov964Tenants) List(_ context.Context, req *iamsdk.ListTenantsRequest) (*iamsdk.ListTenantsResponse, error) {
	c.listed = req
	if c.err != nil {
		return nil, c.err
	}
	resp := &iamsdk.ListTenantsResponse{}
	for _, t := range c.tenants {
		resp.Tenants = append(resp.Tenants, *t)
	}
	return resp, nil
}

// cov964Policies is an in-memory PolicyClient keyed by policy name that
// records the requests it was sent; err, when set, fails every call.
type cov964Policies struct {
	iamsdk.PolicyClient
	policies  map[string]*iamsdk.Policy
	created   *iamsdk.CreatePolicyRequest
	updated   *iamsdk.UpdatePolicyRequest
	listed    *iamsdk.ListPoliciesRequest
	validated *iamsdk.Policy
	tested    *iamsdk.TestPolicyRequest
	validRes  *iamsdk.ValidationResult
	testRes   *iamsdk.TestPolicyResponse
	err       error
}

func (c *cov964Policies) Create(_ context.Context, tenantID string, req *iamsdk.CreatePolicyRequest) (*iamsdk.Policy, error) {
	c.created = req
	if c.err != nil {
		return nil, c.err
	}
	p := &iamsdk.Policy{
		Name:        req.Name,
		TenantID:    tenantID,
		Description: req.Description,
		Priority:    req.Priority,
		SpecYAML:    req.SpecYAML,
		CreatedAt:   time.Unix(1700000000, 0).UTC(),
	}
	c.policies[p.Name] = p
	return p, nil
}

func (c *cov964Policies) Get(_ context.Context, _, policyName string) (*iamsdk.Policy, error) {
	if c.err != nil {
		return nil, c.err
	}
	if p, ok := c.policies[policyName]; ok {
		return p, nil
	}
	return nil, cov964NotFound{Kind: "policy", ID: policyName}
}

func (c *cov964Policies) Update(ctx context.Context, tenantID, policyName string, req *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	c.updated = req
	p, err := c.Get(ctx, tenantID, policyName)
	if err != nil {
		return nil, err
	}
	if req.Description != nil {
		p.Description = *req.Description
	}
	if req.Priority != nil {
		p.Priority = *req.Priority
	}
	p.UpdatedAt = time.Unix(1700000100, 0).UTC()
	return p, nil
}

func (c *cov964Policies) Delete(_ context.Context, _, policyName string) error {
	if _, ok := c.policies[policyName]; !ok {
		return cov964NotFound{Kind: "policy", ID: policyName}
	}
	delete(c.policies, policyName)
	return nil
}

func (c *cov964Policies) List(_ context.Context, _ string, req *iamsdk.ListPoliciesRequest) (*iamsdk.ListPoliciesResponse, error) {
	c.listed = req
	if c.err != nil {
		return nil, c.err
	}
	resp := &iamsdk.ListPoliciesResponse{}
	for _, p := range c.policies {
		resp.Policies = append(resp.Policies, *p)
	}
	return resp, nil
}

func (c *cov964Policies) Validate(_ context.Context, _ string, policy *iamsdk.Policy) (*iamsdk.ValidationResult, error) {
	c.validated = policy
	if c.err != nil {
		return nil, c.err
	}
	return c.validRes, nil
}

func (c *cov964Policies) Test(_ context.Context, tenantID string, req *iamsdk.TestPolicyRequest) (*iamsdk.TestPolicyResponse, error) {
	c.tested = req
	// The pinned SDK's policyClient.Test validates the request before it
	// reaches the server; mirror that check so the fake cannot certify a
	// request the real client rejects.
	switch {
	case tenantID == "":
		return nil, qberrors.NewInvalidInput("iam.Policy.Test", "tenant ID is required")
	case req == nil:
		return nil, qberrors.NewInvalidInput("iam.Policy.Test", "request is required")
	case req.PolicyName == "":
		return nil, qberrors.NewInvalidInput("iam.Policy.Test", "policy name is required")
	case len(req.TestCases) == 0:
		return nil, qberrors.NewInvalidInput("iam.Policy.Test", "at least one test case is required")
	}
	if c.err != nil {
		return nil, c.err
	}
	return c.testRes, nil
}

// cov964Apps is an in-memory AppClient keyed by client ID; err, when set,
// fails List and RotateSecret.
type cov964Apps struct {
	iamsdk.AppClient
	apps map[string]*iamsdk.Application
	err  error
}

func (c *cov964Apps) Register(_ context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
	app := &iamsdk.Application{ClientID: "client-new", TenantID: tenantID, ClientSecret: "s3cret-new", ResourcePrefix: req.ResourcePrefix}
	c.apps[app.ClientID] = app
	return app, nil
}

// Get answers a missing app as the SDK does, an explicit NotFound: the
// adapter decides an ID the tenant's list does not hold by its Get (#3416).
func (c *cov964Apps) Get(_ context.Context, _, clientID string) (*iamsdk.Application, error) {
	if app, ok := c.apps[clientID]; ok {
		return app, nil
	}
	return nil, qberrors.NewNotFound("iam.app.get", "app "+clientID+" not found")
}

func (c *cov964Apps) Update(ctx context.Context, tenantID, clientID string, _ *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	return c.Get(ctx, tenantID, clientID)
}

func (c *cov964Apps) Delete(_ context.Context, _, clientID string) error {
	if _, ok := c.apps[clientID]; !ok {
		return cov964NotFound{Kind: "app", ID: clientID}
	}
	delete(c.apps, clientID)
	return nil
}

func (c *cov964Apps) List(_ context.Context, _ string) (*iamsdk.ListAppsResponse, error) {
	if c.err != nil {
		return nil, c.err
	}
	resp := &iamsdk.ListAppsResponse{}
	for _, app := range c.apps {
		resp.Applications = append(resp.Applications, *app)
	}
	resp.TotalCount = len(resp.Applications)
	return resp, nil
}

func (c *cov964Apps) RotateSecret(_ context.Context, _, clientID string) (*iamsdk.RotateSecretResponse, error) {
	if c.err != nil {
		return nil, c.err
	}
	if _, ok := c.apps[clientID]; !ok {
		return nil, cov964NotFound{Kind: "app", ID: clientID}
	}
	return &iamsdk.RotateSecretResponse{ClientID: clientID, ClientSecret: "rotated-secret"}, nil
}

// cov964Client is an SDK IAM client over the in-memory fakes above.
type cov964Client struct {
	iamsdk.Client
	users    *cov964Users
	groups   *cov964Groups
	roles    *cov964Roles
	tenants  *cov964Tenants
	policies *cov964Policies
	apps     *cov964Apps
}

func (c *cov964Client) User() iamsdk.UserClient { return c.users }

func (c *cov964Client) Group() iamsdk.GroupClient { return c.groups }

func (c *cov964Client) Role() iamsdk.RoleClient { return c.roles }

func (c *cov964Client) Tenant() iamsdk.TenantClient { return c.tenants }

func (c *cov964Client) Policy() iamsdk.PolicyClient { return c.policies }

func (c *cov964Client) App() iamsdk.AppClient { return c.apps }

// cov964NewClient seeds one of each resource in tenant-a.
func cov964NewClient() *cov964Client {
	return &cov964Client{
		users: &cov964Users{users: map[string]*iamsdk.User{
			"user-1": {ID: "user-1", TenantID: "tenant-a", Email: "ada@example.com"},
		}},
		groups: &cov964Groups{
			groups:  map[string]*iamsdk.Group{"group-1": {ID: "group-1", TenantID: "tenant-a", Name: "ops"}},
			members: map[string][]string{},
		},
		roles: &cov964Roles{roles: map[string]*iamsdk.Role{
			"role-1": {ID: "role-1", TenantID: "tenant-a", Name: "viewer"},
		}},
		tenants: &cov964Tenants{tenants: map[string]*iamsdk.Tenant{
			"tenant-a": {ID: "tenant-a", Name: "Tenant A"},
		}},
		policies: &cov964Policies{policies: map[string]*iamsdk.Policy{
			"read-only": {Name: "read-only", Description: "reads", Priority: 3, SpecYAML: []byte("rules: []")},
		}},
		apps: &cov964Apps{apps: map[string]*iamsdk.Application{
			"client-1": {
				ClientID:     "client-1",
				TenantID:     "tenant-a",
				Name:         "portal",
				RedirectURIs: []string{"https://portal.example.com/cb"},
				GrantTypes:   []iamsdk.GrantType{iamsdk.ParseGrantType("client_credentials")},
				CreatedAt:    time.Unix(1700000000, 0).UTC(),
				UpdatedAt:    time.Unix(1700000100, 0).UTC(),
			},
		}},
	}
}

func cov964RequireNotFound(t *testing.T, err error, kind, id string) {
	t.Helper()
	var nf cov964NotFound
	require.ErrorAs(t, err, &nf)
	assert.Equal(t, cov964NotFound{Kind: kind, ID: id}, nf)
}

// cov964RequireAppNotFound requires the adapter's own application miss for
// tenant-a's id: GetApp decides ownership from the tenant's list, so an ID
// the tenant does not list never reaches the SDK's Get.
func cov964RequireAppNotFound(t *testing.T, err error, id string) {
	t.Helper()
	var miss ErrAppNotFound
	require.ErrorAs(t, err, &miss)
	assert.Equal(t, ErrAppNotFound{TenantID: "tenant-a", AppID: id}, miss)
}
