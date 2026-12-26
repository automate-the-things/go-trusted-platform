//go:build iam

package daemon

import (
	"cmp"
	"context"
	"errors"
	"slices"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// The parts of the stored policies ErrStoredPoliciesUnreadable names.
const (
	storedPolicyTenantManager = "tenant manager"
	storedPolicyEngine        = "policy engine"
	storedPolicyClient        = "IAM client"
	storedPolicyTenantList    = "tenant list"
	storedPolicyList          = "policy list"
	storedPolicyDocument      = "policy document"
)

// Causes of ErrStoredPoliciesUnreadable that no backend call returns.
var (
	errStoredPolicyServiceMissing  = errors.New("the IAM service does not provide it")
	errStoredPolicyDocumentMissing = errors.New("the IAM service returned the policy without its document")
	errStoredPolicyCursor          = errors.New("the IAM service reported more entries without a new cursor")
)

// storedPolicyProvider is the part of the embedded QuicBaaS service that
// reaches every tenant's stored policies.
type storedPolicyProvider interface {
	GetPolicyEngine(ctx context.Context) (*qbiam.PolicyEngine, error)
	GetTenantManager(ctx context.Context) (qbiam.TenantManager, error)
}

// embeddedPolicies is the embedded service's stored policies, or nil when the
// IAM backend is remote or not started.
func embeddedPolicies(application *app.App) storedPolicyProvider {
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
	provider, _ := server.Service().(storedPolicyProvider)
	return provider
}

// checkStoredPolicies checks the stored policies of the service's IAM
// backend, embedded or remote. A service without an IAM client has none.
func (s *IAMService) checkStoredPolicies(ctx context.Context) error {
	if s.iamClient == nil {
		return nil
	}
	if s.embedded {
		return checkStoredGroupPolicies(ctx, embeddedPolicies(s.app))
	}
	return checkRemoteGroupPolicies(ctx, s.iamClient)
}

// checkStoredGroupPolicies reads every tenant's stored policies and returns
// ErrStoredPoliciesNameGroups when any names a group, or
// ErrStoredPoliciesUnreadable when any part of them cannot be read.
func checkStoredGroupPolicies(ctx context.Context, provider storedPolicyProvider) error {
	if provider == nil {
		return ErrStoredPoliciesUnreadable{Part: storedPolicyEngine, Cause: errStoredPolicyServiceMissing}
	}
	tenants, err := provider.GetTenantManager(ctx)
	if err != nil || tenants == nil {
		return ErrStoredPoliciesUnreadable{Part: storedPolicyTenantManager, Cause: cmp.Or(err, errStoredPolicyServiceMissing)}
	}
	engine, err := provider.GetPolicyEngine(ctx)
	if err != nil || engine == nil {
		return ErrStoredPoliciesUnreadable{Part: storedPolicyEngine, Cause: cmp.Or(err, errStoredPolicyServiceMissing)}
	}
	// A zero Limit lists every entry, for tenants and for policies.
	list, err := tenants.ListTenants(ctx, qbiam.ListOptions{})
	if err != nil {
		return ErrStoredPoliciesUnreadable{Part: storedPolicyTenantList, Cause: err}
	}
	var named []StoredPolicyRef
	for _, tenant := range list {
		// The store answers a tenant's policies to a context bound to it: any
		// other context reads an empty list.
		policies, err := engine.ListPolicies(tenantctx.WithTenant(ctx, tenant.ID), tenant.ID, qbiam.ListOptions{})
		if err != nil {
			return ErrStoredPoliciesUnreadable{Part: storedPolicyList, TenantID: tenant.ID, Cause: err}
		}
		for _, policy := range policies {
			// A flagged record is listed without its rules and subjects.
			if policy.LoadError != nil {
				return ErrStoredPoliciesUnreadable{
					Part: storedPolicyDocument, TenantID: tenant.ID, Policy: policy.Metadata.Name, Cause: policy.LoadError,
				}
			}
			if policySpecNamesGroup(&policy.Spec) {
				named = append(named, StoredPolicyRef{TenantID: tenant.ID, Name: policy.Metadata.Name})
			}
		}
	}
	return groupPoliciesError(named)
}

// checkRemoteGroupPolicies is checkStoredGroupPolicies over the SDK client of
// a remote IAM service. The SDK's list carries no subjects and no conditions,
// so each policy is read by name and decided from its document. A policy
// returned without its document cannot be decided and is unreadable.
func checkRemoteGroupPolicies(ctx context.Context, client quicbaassdk.IAMClient) error {
	tenantClient, policyClient := client.Tenant(), client.Policy()
	if tenantClient == nil || policyClient == nil {
		return ErrStoredPoliciesUnreadable{Part: storedPolicyClient, Cause: errStoredPolicyServiceMissing}
	}
	tenants, err := remoteTenantIDs(ctx, tenantClient)
	if err != nil {
		return ErrStoredPoliciesUnreadable{Part: storedPolicyTenantList, Cause: err}
	}
	var named []StoredPolicyRef
	for _, tenantID := range tenants {
		// The service answers a tenant's policies to a caller bound to it.
		bound := tenantctx.WithTenant(ctx, tenantID)
		names, err := remotePolicyNames(bound, policyClient, tenantID)
		if err != nil {
			return ErrStoredPoliciesUnreadable{Part: storedPolicyList, TenantID: tenantID, Cause: err}
		}
		for _, name := range names {
			namesGroup, err := remotePolicyNamesGroup(bound, policyClient, tenantID, name)
			if err != nil {
				return ErrStoredPoliciesUnreadable{Part: storedPolicyDocument, TenantID: tenantID, Policy: name, Cause: err}
			}
			if namesGroup {
				named = append(named, StoredPolicyRef{TenantID: tenantID, Name: name})
			}
		}
	}
	return groupPoliciesError(named)
}

// remoteTenantIDs reads every page of the tenant list.
func remoteTenantIDs(ctx context.Context, client quicbaassdk.IAMTenantClient) ([]string, error) {
	return allPages(ctx, func(ctx context.Context, cursor string) ([]string, string, bool, error) {
		resp, err := client.List(ctx, &sdkiam.ListTenantsRequest{PageToken: cursor})
		if err != nil || resp == nil {
			return nil, "", false, cmp.Or(err, errStoredPolicyServiceMissing)
		}
		ids := make([]string, 0, len(resp.Tenants))
		for i := range resp.Tenants {
			ids = append(ids, resp.Tenants[i].ID)
		}
		return ids, resp.Pagination.NextPageToken, resp.Pagination.HasMore, nil
	})
}

// remotePolicyNames reads every page of one tenant's policy list.
func remotePolicyNames(ctx context.Context, client quicbaassdk.IAMPolicyClient, tenantID string) ([]string, error) {
	return allPages(ctx, func(ctx context.Context, cursor string) ([]string, string, bool, error) {
		resp, err := client.List(ctx, tenantID, &sdkiam.ListPoliciesRequest{Cursor: cursor})
		if err != nil || resp == nil {
			return nil, "", false, cmp.Or(err, errStoredPolicyServiceMissing)
		}
		names := make([]string, 0, len(resp.Policies))
		for i := range resp.Policies {
			names = append(names, resp.Policies[i].Name)
		}
		return names, resp.NextCursor, resp.HasMore, nil
	})
}

// allPages collects the entries of every page. A page that reports more
// entries without a new cursor is an error: the rest cannot be read.
func allPages(ctx context.Context, page func(ctx context.Context, cursor string) (entries []string, next string, more bool, err error)) ([]string, error) {
	var all []string
	seen := map[string]bool{"": true}
	for cursor := ""; ; {
		entries, next, more, err := func() ([]string, string, bool, error) {
			callCtx, cancel := context.WithTimeout(ctx, iamRequestTimeout)
			defer cancel()
			return page(callCtx, cursor)
		}()
		if err != nil {
			return nil, err
		}
		all = append(all, entries...)
		if !more && next == "" {
			return all, nil
		}
		if seen[next] {
			return nil, errStoredPolicyCursor
		}
		seen[next] = true
		cursor = next
	}
}

// remotePolicyNamesGroup reads one policy and decides it from its document.
func remotePolicyNamesGroup(ctx context.Context, client quicbaassdk.IAMPolicyClient, tenantID, name string) (bool, error) {
	callCtx, cancel := context.WithTimeout(ctx, iamRequestTimeout)
	defer cancel()
	policy, err := client.Get(callCtx, tenantID, name)
	if err != nil {
		return false, err
	}
	if policy == nil || len(policy.SpecYAML) == 0 {
		return false, errStoredPolicyDocumentMissing
	}
	parsed, err := qbiam.ParsePolicyYAML(policy.SpecYAML, qbiam.PolicyMetadata{Name: name, Tenant: tenantID})
	if err != nil {
		return false, err
	}
	return policySpecNamesGroup(&parsed.Spec), nil
}

// groupPoliciesError is the error for the policies that name a group, sorted
// by tenant and name, or nil when there are none.
func groupPoliciesError(named []StoredPolicyRef) error {
	if len(named) == 0 {
		return nil
	}
	slices.SortFunc(named, func(a, b StoredPolicyRef) int {
		return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.Name, b.Name))
	})
	return ErrStoredPoliciesNameGroups{Policies: named}
}
