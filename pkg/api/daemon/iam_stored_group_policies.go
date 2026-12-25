//go:build iam

package daemon

import (
	"context"
	"log/slog"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// storedPolicyProvider is the part of the embedded QuicBaaS service that
// reaches every tenant's stored policies. The SDK's policy list carries
// neither subjects nor conditions, so the check at start cannot use it.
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

// warnStoredGroupPolicies logs one warning for each stored policy that names
// a group. A policy created before such policies were refused stays stored
// and does not apply as written. A store that cannot be read is logged: it
// does not stop the daemon.
func warnStoredGroupPolicies(ctx context.Context, logger *slog.Logger, provider storedPolicyProvider) {
	const unchecked = "stored IAM policies not checked for groups"
	if provider == nil {
		logger.Info(unchecked, "reason", "no embedded policy store")
		return
	}
	tenants, err := provider.GetTenantManager(ctx)
	if err != nil || tenants == nil {
		logger.Warn(unchecked, "reason", "no tenant manager", "error", err)
		return
	}
	engine, err := provider.GetPolicyEngine(ctx)
	if err != nil || engine == nil {
		logger.Warn(unchecked, "reason", "no policy engine", "error", err)
		return
	}
	list, err := tenants.ListTenants(ctx, qbiam.ListOptions{})
	if err != nil {
		logger.Warn(unchecked, "reason", "tenants cannot be listed", "error", err)
		return
	}
	for _, tenant := range list {
		policies, err := engine.ListPolicies(ctx, tenant.ID, qbiam.ListOptions{})
		if err != nil {
			logger.Warn(unchecked, "reason", "policies cannot be listed", "tenant_id", tenant.ID, "error", err)
			continue
		}
		for _, policy := range policies {
			if policySpecNamesGroup(&policy.Spec) {
				logger.Warn("stored IAM policy names a group and does not apply as written: IAM groups are not supported",
					"tenant_id", tenant.ID, "policy", policy.Metadata.Name)
			}
		}
	}
}
