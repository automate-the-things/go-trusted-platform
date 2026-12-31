package daemon

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
)

// callSystemTenant is the system tenant the tests configure. It differs from
// the name QuicBaaS gives its own, so a test sees one translated to the other.
const callSystemTenant = "platform-operators"

// callerOf returns, by transport, a context that carries a verified caller of
// the tenant.
func callerOf(tenantID string) map[string]context.Context {
	bg := context.Background()
	grant := &platformtoken.AuthorizedContext{TenantID: tenantID}
	return map[string]context.Context{
		"gRPC": grpcapi.ContextWithAuthorizedContext(bg, grant),
		"QUIC": quic.ContextWithAuthorizedContext(bg, grant),
		"MCP":  mcp.ContextWithAuthorizedContext(bg, grant),
		"REST": webiam.SetSessionInContext(bg, tenantSession{tenant: tenantID}),
	}
}

func assertBoundTenant(t *testing.T, ctx context.Context, want string) {
	t.Helper()
	embedded, _ := tenantctx.Lookup(ctx)
	assert.Equal(t, want, embedded, "the tenant the embedded service reads")
	assert.Equal(t, want, sdktransport.TenantFromContext(ctx), "the tenant the remote transports read")
}

func TestTenantCall_BindsTheCallersTenant(t *testing.T) {
	for transport, ctx := range callerOf("tenant-a") {
		t.Run(transport, func(t *testing.T) {
			// A tenant already on the context is not the caller's word.
			bound, scope, err := tenantCall(bindTenant(ctx, "tenant-b"), callSystemTenant)
			require.NoError(t, err)
			assertBoundTenant(t, bound, "tenant-a")
			assert.False(t, scope.system)
		})
	}
	for transport, ctx := range callerOf(callSystemTenant) {
		t.Run(transport+" system tenant", func(t *testing.T) {
			bound, scope, err := tenantCall(ctx, callSystemTenant)
			require.NoError(t, err)
			assertBoundTenant(t, bound, "system")
			assert.True(t, scope.system)
		})
	}
}

func TestTenantCall_NoTenantRefused(t *testing.T) {
	refused := map[string]context.Context{
		"no identity": context.Background(),
		"another uid": peercred.ContextWithUnixCredentials(context.Background(),
			peercred.UnixCredentials{UID: uint32(os.Geteuid()) + 1}),
	}
	for transport, ctx := range callerOf("") {
		refused[transport+" identity without a tenant"] = ctx
	}
	for transport, ctx := range callerOf("system") {
		refused[transport+" QuicBaaS's own name for a system tenant"] = ctx
	}
	for name, ctx := range refused {
		t.Run(name, func(t *testing.T) {
			_, _, err := tenantCall(ctx, callSystemTenant)
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "err = %v", err)
		})
	}
	for transport, ctx := range callerOf("") {
		t.Run(transport+" no system tenant configured", func(t *testing.T) {
			_, _, err := tenantCall(ctx, "")
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "err = %v", err)
		})
	}
}

func TestTenantCall_OperatorIsTheSystemTenant(t *testing.T) {
	operators := map[string]context.Context{
		"root":             operatorContext(),
		"the daemon's uid": peercred.ContextWithProcessCredentials(context.Background()),
	}
	for name, ctx := range operators {
		t.Run(name, func(t *testing.T) {
			bound, scope, err := tenantCall(ctx, callSystemTenant)
			require.NoError(t, err)
			assertBoundTenant(t, bound, "system")
			assert.True(t, scope.system)

			_, _, err = tenantCall(ctx, "")
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "no system tenant configured: %v", err)
		})
	}
}

func TestTenantScope_Names(t *testing.T) {
	system, tenant := tenantScope{system: true}, tenantScope{}
	tests := []struct {
		name           string
		system, tenant bool
	}{
		{"db/password", true, true},
		{"tenants/list", true, true},
		{"app/tenant/x", true, true},
		{"a..b/.hidden", true, true},
		{"tenant/tenant-b/db", false, true},
		{"tenant", false, true},
		{"/tenant/tenant-b/db", false, true},
		{"//tenant/tenant-b/db", false, true},
		{"../tenant-b/db", false, false},
		{"app/../tenant/tenant-b/db", false, false},
		{"./tenant/tenant-b/db", false, false},
		{"app/..", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.system, system.admits(tt.name), "system tenant")
			assert.Equal(t, tt.tenant, tenant.admits(tt.name), "another tenant")
			if !tt.system {
				assert.Equal(t, codes.NotFound, status.Code(system.check(tt.name)))
			}
		})
	}
	assert.Equal(t, []string{"b", "a"}, system.filter([]string{"b", "tenant/tenant-b/x", "a"}))
}
