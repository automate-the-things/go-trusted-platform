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
	"slices"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// wireInvitationRoleLister gives the invitation service the tenant IAM role
// list its Create checks a role against (#1992). Without an IAM client the
// service keeps no lister and refuses every invitation, because no role can
// be checked.
func wireInvitationRoleLister(logger *logging.Logger, svc platformservice.InvitationServicer, client iam.Client, stores identityStoreProvider) {
	settable, ok := svc.(interface {
		SetRoleLister(platformservice.InvitationRoleLister)
	})
	if !ok {
		return
	}
	if client == nil {
		if logger != nil {
			logger.Warn("IAM service disabled: invitation roles cannot be checked, invitations are refused")
		}
		return
	}
	settable.SetRoleLister(newInvitationRoleLister(client.Role(), stores))
}

// invitationRolePageSize is the page size the role lister asks IAM for.
const invitationRolePageSize = 100

// invitationRoleMaxPageSize is the largest page size the role lister grows to
// when IAM returns a full page with no next-page token; a full page at this
// size may be truncated, so the lister fails closed.
const invitationRoleMaxPageSize = 10000

// roleListClient is the part of the QuicBaaS IAM role client the invitation
// role lister needs (iam.RoleClient satisfies it).
type roleListClient interface {
	List(ctx context.Context, tenantID string, req *iam.ListRolesRequest) (*iam.ListRolesResponse, error)
}

// invitationRoleLister names the roles in a tenant's IAM role list, the list
// an invitation's role is checked against (#1992). It satisfies
// platformservice.InvitationRoleLister.
type invitationRoleLister struct {
	roles  roleListClient
	stores identityStoreProvider
}

// identityStoreProvider is the embedded QuicBaaS service's view of its IAM
// identity store, the store the embedded transport answers IAM requests from.
type identityStoreProvider interface {
	GetIdentityStore(ctx context.Context) (*qbiam.IdentityStore, error)
}

// embeddedIdentityStores returns the identity store provider of the embedded
// QuicBaaS server behind the App's datastore, or nil on a remote backend (or
// when the embedded service exposes no identity store).
func embeddedIdentityStores(application *app.App) identityStoreProvider {
	if application == nil {
		return nil
	}
	factory, ok := application.DAOFactory().(*quicbaas.Factory)
	if !ok || factory == nil {
		return nil
	}
	server := factory.EmbeddedServer()
	if server == nil {
		return nil
	}
	return lazyIdentityStores{server: server}
}

// lazyIdentityStores resolves the embedded service at each lookup: the
// embedded server's service exists only once the server has started.
type lazyIdentityStores struct {
	server *quicbaas.EmbeddedServer
}

func (l lazyIdentityStores) GetIdentityStore(ctx context.Context) (*qbiam.IdentityStore, error) {
	provider, ok := l.server.Service().(identityStoreProvider)
	if !ok {
		return nil, errors.New("embedded QuicBaaS service exposes no IAM identity store")
	}
	return provider.GetIdentityStore(ctx)
}

// HasRole reports whether the tenant holds an IAM role of this name. With the
// embedded identity store it looks the role up by name (#2427): the embedded
// role list ignores the page size asked for and stops at the store's first
// page, so a role past it cannot be found by listing. Without the store (a
// remote backend) it scans RoleNames. It satisfies
// platformservice.InvitationRoleFinder.
func (l *invitationRoleLister) HasRole(ctx context.Context, tenantID, name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	if l.stores == nil {
		names, err := l.RoleNames(ctx, tenantID)
		if err != nil {
			return false, err
		}
		return slices.Contains(names, name), nil
	}
	store, err := l.stores.GetIdentityStore(ctx)
	if err != nil {
		return false, err
	}
	if store == nil {
		return false, errors.New("embedded QuicBaaS IAM identity store is not available")
	}
	if _, err := store.GetRoleByName(ctx, tenantID, name); err != nil {
		if qbiam.IsRoleNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// authFactorRoleDirectory is the auth-factor IAM directory with a direct role
// lookup (restapi.AuthFactorRoleFinder) on the embedded identity store: the
// pinned embedded role list answers only its first page with no token, so a
// role past it is looked up by id and by name instead (#3333).
type authFactorRoleDirectory struct {
	restapi.AuthFactorDirectory
	stores identityStoreProvider
}

// authFactorDirectory returns dir with a direct role lookup when the embedded
// identity store exists (stores is not nil), and dir alone otherwise (a
// remote backend), whose role listing is then read with its completeness rule.
func authFactorDirectory(dir restapi.AuthFactorDirectory, stores identityStoreProvider) restapi.AuthFactorDirectory {
	if dir == nil || stores == nil {
		return dir
	}
	return authFactorRoleDirectory{AuthFactorDirectory: dir, stores: stores}
}

// FindRoles returns every role of tenantID whose id or name is value: the
// role stored under that id and the role of that name, once each. No match is
// an empty result; a store fault is an error.
func (d authFactorRoleDirectory) FindRoles(ctx context.Context, tenantID, value string) ([]iam.Role, error) {
	if value == "" {
		return nil, nil
	}
	store, err := d.stores.GetIdentityStore(ctx)
	if err != nil {
		return nil, fmt.Errorf("open the identity store to find role %q of tenant %q: %w", value, tenantID, err)
	}
	if store == nil {
		return nil, errors.New("embedded QuicBaaS IAM identity store is not available")
	}
	var out []iam.Role
	add := func(role *qbiam.Role, err error) error {
		switch {
		case err != nil && qbiam.IsRoleNotFound(err):
			return nil
		case err != nil:
			return err
		case role == nil:
			return nil
		}
		for _, have := range out {
			if have.ID == role.ID {
				return nil
			}
		}
		// The fields the embedded role list answers, so a role reads the
		// same through either path.
		out = append(out, iam.Role{
			ID:                 role.ID,
			Name:               role.Name,
			TenantID:           role.TenantID,
			Description:        role.Description,
			Permissions:        role.Permissions,
			RetiredPermissions: role.RetiredPermissions,
			CreatedAt:          role.Created,
			UpdatedAt:          role.Updated,
		})
		return nil
	}
	if err := add(store.GetRole(ctx, tenantID, value)); err != nil {
		return nil, fmt.Errorf("find role %q of tenant %q by id: %w", value, tenantID, err)
	}
	if err := add(store.GetRoleByName(ctx, tenantID, value)); err != nil {
		return nil, fmt.Errorf("find role %q of tenant %q by name: %w", value, tenantID, err)
	}
	return out, nil
}

func newInvitationRoleLister(roles roleListClient, stores identityStoreProvider) *invitationRoleLister {
	return &invitationRoleLister{roles: roles, stores: stores}
}

// RoleNames returns the name of every role in the tenant's IAM role list,
// system roles included, reading every page. It stops on an empty response,
// or on an empty or repeated next-page token after a page shorter than the
// page size asked for. A full page with no usable token may hide more roles,
// so the listing restarts with the page size doubled, up to
// invitationRoleMaxPageSize; a full page at that size is an error, never a
// partial list.
func (l *invitationRoleLister) RoleNames(ctx context.Context, tenantID string) ([]string, error) {
	pageSize := invitationRolePageSize
	for {
		names, complete, err := l.listRoles(ctx, tenantID, pageSize)
		if err != nil {
			return nil, err
		}
		if complete {
			return names, nil
		}
		if pageSize >= invitationRoleMaxPageSize {
			return nil, fmt.Errorf("IAM role list for tenant %s may be truncated at %d roles", tenantID, len(names))
		}
		pageSize = min(pageSize*2, invitationRoleMaxPageSize)
	}
}

// listRoles reads the tenant's role list from the first page with the given
// page size, following next-page tokens. complete is false when the listing
// ended on a full page with an empty or repeated token and no TotalCount that
// matches: IAM may hold more roles than it returned (the embedded IAM path
// ignores page tokens and never sets one).
func (l *invitationRoleLister) listRoles(ctx context.Context, tenantID string, pageSize int) (names []string, complete bool, err error) {
	seen := map[string]bool{}
	token := ""
	for {
		seen[token] = true
		resp, err := l.roles.List(ctx, tenantID, &iam.ListRolesRequest{
			PageSize:      pageSize,
			PageToken:     token,
			IncludeSystem: true,
		})
		if err != nil {
			return nil, false, err
		}
		if resp == nil {
			return names, true, nil
		}
		for _, role := range resp.Roles {
			names = append(names, role.Name)
		}
		token = resp.Pagination.NextPageToken
		if token != "" && !seen[token] {
			continue
		}
		total := resp.Pagination.TotalCount
		if len(resp.Roles) < pageSize || (total > 0 && total == len(names)) {
			return names, true, nil
		}
		return names, false, nil
	}
}
