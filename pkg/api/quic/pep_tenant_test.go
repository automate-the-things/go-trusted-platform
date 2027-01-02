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

//go:build codec_msgpack

package quic

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// tenantChecker decides in a named tenant.
type tenantChecker struct {
	mockQUICAuthorizationChecker
	tenant string
}

func (c *tenantChecker) CheckTenantPermission(ctx context.Context, token, resource, action string) (string, bool, error) {
	allowed, err := c.CheckPermission(ctx, token, resource, action)
	return c.tenant, allowed, err
}

// GuardRequest gives the handler the tenant the PEP admitted the token in, and
// names no tenant for a request it refuses or a checker that knows none.
func TestGuardRequest_PEPTenant(t *testing.T) {
	for name, tc := range map[string]struct {
		checker AuthorizationChecker
		status  byte
		tenant  string
	}{
		"allowed":        {checker: &tenantChecker{mockQUICAuthorizationChecker{allowed: true}, "tenant-a"}, tenant: "tenant-a"},
		"no tenant":      {checker: &tenantChecker{mockQUICAuthorizationChecker{allowed: true}, ""}},
		"tenant unknown": {checker: &mockQUICAuthorizationChecker{allowed: true}},
		"denied":         {checker: &tenantChecker{mockQUICAuthorizationChecker{}, "tenant-a"}, status: quicwire.StatusPermissionDenied},
		"not decided":    {checker: &tenantChecker{mockQUICAuthorizationChecker{allowed: true, err: errors.New("down")}, "tenant-a"}, status: quicwire.StatusInternalError},
	} {
		t.Run(name, func(t *testing.T) {
			m := NewAuthMiddleware(WithQUICRequireAuth(true), WithQUICTokenValidator(&mockQUICTokenValidator{valid: true}),
				WithQUICAuthorizationChecker(tc.checker))
			ctx, resp := m.GuardRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpSDNGetTopology, Token: "legacy"})
			if tc.status != 0 {
				require.NotNil(t, resp)
				assert.Equal(t, tc.status, resp.Status)
			} else {
				require.Nil(t, resp)
			}
			if ctx == nil {
				ctx = context.Background()
			}
			tenant, ok := PEPTenantForScope(ctx, "sdn:read")
			assert.Equal(t, tc.tenant, tenant)
			assert.Equal(t, tc.tenant != "", ok)

			// The decision is for the scope the PEP was asked, and no other.
			for _, other := range []string{"sdn:write", "sdn", ""} {
				tenant, ok = PEPTenantForScope(ctx, other)
				assert.Empty(t, tenant, "scope %q", other)
				assert.False(t, ok, "scope %q", other)
			}
		})
	}
}
