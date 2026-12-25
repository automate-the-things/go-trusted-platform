//go:build iam

package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// memoryPolicies is a stored policy provider over IAM's in-memory storage.
type memoryPolicies struct {
	storage   *qbiam.MemoryStorage
	tenantErr error
}

// memoryTenants lists the tenants of the storage; nothing else is called.
type memoryTenants struct {
	qbiam.TenantManager
	storage *qbiam.MemoryStorage
}

func (m memoryTenants) ListTenants(ctx context.Context, opts qbiam.ListOptions) ([]*qbiam.Tenant, error) {
	return m.storage.ListTenants(ctx, opts)
}

func (m memoryPolicies) GetTenantManager(context.Context) (qbiam.TenantManager, error) {
	if m.tenantErr != nil {
		return nil, m.tenantErr
	}
	return memoryTenants{storage: m.storage}, nil
}

func (m memoryPolicies) GetPolicyEngine(context.Context) (*qbiam.PolicyEngine, error) {
	return qbiam.NewPolicyEngine(qbiam.PolicyEngineOptions{Storage: m.storage}), nil
}

// TestWarnStoredGroupPolicies: each stored policy that names a group gets one
// warning with its tenant and name, and no other policy gets one.
func TestWarnStoredGroupPolicies(t *testing.T) {
	ctx := context.Background()
	storage := qbiam.NewMemoryStorage()
	store := func(tenantID, name, spec string) {
		policy, err := qbiam.ParsePolicyYAML([]byte(spec), qbiam.PolicyMetadata{Name: name, Tenant: tenantID})
		require.NoError(t, err)
		require.NoError(t, storage.CreatePolicy(ctx, tenantID, policy))
	}
	for _, id := range []string{"acme", "globex"} {
		require.NoError(t, storage.CreateTenant(ctx, &qbiam.Tenant{ID: id, Name: id}))
	}
	store("acme", "by-group", groupPolicyDocuments["subjects"])
	store("acme", "by-role", "subjects: {roles: [ops]}\n"+policyRuleYAML+"}\n")
	store("globex", "by-condition", groupPolicyDocuments["when"])

	var out bytes.Buffer
	warnStoredGroupPolicies(ctx, slog.New(slog.NewTextHandler(&out, nil)), memoryPolicies{storage: storage})

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 2, out.String())
	for _, want := range []string{"tenant_id=acme policy=by-group", "tenant_id=globex policy=by-condition"} {
		require.Equal(t, 1, strings.Count(out.String(), want), out.String())
	}
	for _, line := range lines {
		require.Contains(t, line, "level=WARN")
	}
}

// TestWarnStoredGroupPoliciesUnreadable: a store that cannot be read is
// logged, never fatal and never silent.
func TestWarnStoredGroupPoliciesUnreadable(t *testing.T) {
	for name, provider := range map[string]storedPolicyProvider{
		"no embedded store": nil,
		"tenant manager":    memoryPolicies{tenantErr: errors.New("boom")},
	} {
		var out bytes.Buffer
		warnStoredGroupPolicies(context.Background(), slog.New(slog.NewTextHandler(&out, nil)), provider)
		require.Contains(t, out.String(), "stored IAM policies not checked for groups", name)
	}
}

// TestEmbeddedServiceProvidesStoredPolicies: the running embedded service is
// the provider the check at start asks, so the check is not skipped there.
func TestEmbeddedServiceProvidesStoredPolicies(t *testing.T) {
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, f.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require.NoError(t, f.Stop(stopCtx))
	})
	provider, ok := f.EmbeddedServer().Service().(storedPolicyProvider)
	require.True(t, ok, "%T", f.EmbeddedServer().Service())

	var out bytes.Buffer
	warnStoredGroupPolicies(ctx, slog.New(slog.NewTextHandler(&out, nil)), provider)
	require.Empty(t, out.String())
}
