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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// localQUICAuth is the production QUIC middleware over the local token
// validator, for the token of user 42 with role in tenant. The IAM PEP allows
// that user action on sdn and records what it was asked in last.
func localQUICAuth(t *testing.T, tenant, role, action string, last **sdkiam.CheckRequest) *quic.AuthMiddleware {
	t.Helper()
	config := failClosedConfig()
	config.App = remoteQuicBaaSApp()
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{claims: jwt.TokenClaims{
		UserIDStr: "42", TenantID: tenant, Roles: []string{role},
	}}
	mw, _, err := selectQUICAuth(config, nil, pepAllowing("42", "sdn", action, last), nil, logging.DefaultLogger())
	require.NoError(t, err)
	return mw
}

// A QUIC token without scope claims is decided by the IAM PEP; the handler
// still needs the principal it names, or it refuses every caller.
func TestGatewayBGP_LocalQUICTokensCarryTheirPrincipal(t *testing.T) {
	for name, tc := range map[string]struct {
		tenant, role string
		want         codes.Code
	}{
		"system administrator":           {iamRESTSystemTenant, common.ROLE_ADMIN, codes.OK},
		"system user":                    {iamRESTSystemTenant, "user", codes.PermissionDenied},
		"administrator of tenant A only": {iamRESTTenantA, common.ROLE_ADMIN, codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			var last *sdkiam.CheckRequest
			ctx, refused := localQUICAuth(t, tc.tenant, tc.role, "read", &last).GuardRequest(context.Background(), bgpStatusRequest("jwt"))
			require.Nil(t, refused)
			require.NotNil(t, last, "the IAM check was skipped")

			routing := &fakeRouting{}
			svc := NewGatewayService(WithBGP(routing), WithGatewaySystemTenant(iamRESTSystemTenant))
			assert.Equal(t, allBGPVerbs(tc.want), bgpServiceVerbs(ctx, svc))
			if tc.want != codes.OK {
				assert.Zero(t, routing.calls.Load(), "a refused caller reached the routing process")
			}
		})
	}
}

// changingJWTVerifier answers with the next claims on every call and repeats
// the last.
type changingJWTVerifier struct {
	calls  int
	claims []jwt.TokenClaims
}

func (v *changingJWTVerifier) VerifyTokenClaims(string) (*jwt.TokenClaims, error) {
	claims := v.claims[min(v.calls, len(v.claims)-1)]
	v.calls++
	return &claims, nil
}

// The handler acts for the principal the IAM check admitted, not for one read
// from the token afterwards.
func TestLocalQUICAuth_BindsThePrincipalTheIAMCheckDecidedOn(t *testing.T) {
	named := func(user, role string) jwt.TokenClaims {
		return jwt.TokenClaims{UserIDStr: user, TenantID: iamRESTSystemTenant, Roles: []string{role}}
	}
	verifier := &changingJWTVerifier{claims: []jwt.TokenClaims{
		named("42", "user"), named("42", "user"), named("43", common.ROLE_ADMIN),
	}}
	config := failClosedConfig()
	config.App = remoteQuicBaaSApp()
	config.PlatformJWTVerifier = verifier
	var last *sdkiam.CheckRequest
	mw, _, err := selectQUICAuth(config, nil, pepAllowing("42", "sdn", "read", &last), nil, logging.DefaultLogger())
	require.NoError(t, err)

	ctx, refused := mw.GuardRequest(context.Background(), bgpStatusRequest("jwt"))
	require.Nil(t, refused)
	bound, ok := quic.AuthorizedContextFromContext(ctx)
	require.True(t, ok, "no principal was bound")
	require.NotNil(t, last, "the IAM check was skipped")
	assert.Equal(t, last.Subject.ID, bound.Subject)
	assert.Equal(t, last.Subject.Roles, bound.Roles)
	assert.Equal(t, last.Subject.TenantID, bound.TenantID)
	assert.Equal(t, 2, verifier.calls, "one call authenticates the token and one resolves its principal")
}

// The principal a local QUIC token names is bound for every service, not only
// for BGP. A caller of a tenant still reads the bridges, and an administrator
// of the system tenant still sets a host port; a caller of a tenant does not
// set one, as gRPC refuses the same caller.
func TestQUICService_LocalTokensAreServedOutsideBGP(t *testing.T) {
	setPort, err := quicwire.EncodePayload(&platformv1.SetPortStateRequest{BridgeId: "br0", PortId: "port0", AdminState: "down"})
	require.NoError(t, err)
	listBridges, err := quicwire.EncodePayload(&platformv1.ListBridgesRequest{})
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		tenant, action string
		opcode         byte
		payload        []byte
		want           byte
	}{
		"a tenant lists the bridges":        {iamRESTTenantA, "read", quicwire.OpSDNListBridges, listBridges, quicwire.StatusOK},
		"the system tenant lists them":      {iamRESTSystemTenant, "read", quicwire.OpSDNListBridges, listBridges, quicwire.StatusOK},
		"the system tenant sets a port":     {iamRESTSystemTenant, "write", quicwire.OpSDNSetPortState, setPort, quicwire.StatusOK},
		"a tenant does not set a host port": {iamRESTTenantA, "write", quicwire.OpSDNSetPortState, setPort, quicwire.StatusPermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			var last *sdkiam.CheckRequest
			mw := localQUICAuth(t, tc.tenant, common.ROLE_ADMIN, tc.action, &last)
			h, err := NewQUICServiceHandler(logging.DefaultLogger(), WithQUICAuthMiddleware(mw))
			require.NoError(t, err)
			sdn := newSetPortStateTestService(NewConfigurableMockOVSClient())
			sdn.systemTenantID = iamRESTSystemTenant
			h.SetSDNService(sdn)

			resp := h.HandleRequest(context.Background(), &quicwire.Request{Opcode: tc.opcode, Payload: tc.payload, Token: "jwt"})
			assert.Equal(t, tc.want, resp.Status, "%s", resp.Payload)
			require.NotNil(t, last, "the IAM check was skipped")
		})
	}
}
