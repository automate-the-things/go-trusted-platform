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

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// operatorOf resolves every token to a net-operator of the tenant it names.
type operatorOf string

func (o operatorOf) ResolvePrincipal(context.Context, string) (*tokenPrincipal, error) {
	return &tokenPrincipal{Subject: "7301", TenantID: string(o), Roles: []string{"net-operator"}}, nil
}

// TestDeletePort_TenantOfThePEPDecision pins who deletes a host port with a
// QUIC token whose validator answers only yes or no: the caller that the IAM
// PEP allowed sdn:delete in the system tenant, and nobody else.
func TestDeletePort_TenantOfThePEPDecision(t *testing.T) {
	pepOf := func(tenantID, action string) quic.AuthorizationChecker {
		return &iamTokenAuthorizer{
			principals: operatorOf(tenantID),
			pep:        pepGrantingRole("net-operator", "sdn", action, new([]*sdkiam.CheckRequest)),
		}
	}
	for name, tc := range map[string]struct {
		checker quic.AuthorizationChecker
		opcode  uint8
		want    codes.Code
	}{
		"system tenant":              {checker: pepOf("system", "delete"), opcode: quicwire.OpSDNDeletePort},
		"another tenant":             {checker: pepOf("acme", "delete"), opcode: quicwire.OpSDNDeletePort, want: codes.PermissionDenied},
		"decision for another scope": {checker: pepOf("system", "write"), opcode: quicwire.OpSDNSetPortState, want: codes.PermissionDenied},
		"no decision":                {checker: vpnAllowAllChecker{}, opcode: quicwire.OpSDNDeletePort, want: codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			guard := quic.NewAuthMiddleware(quic.WithQUICRequireAuth(true),
				quic.WithQUICTokenValidator(boolTokenValidator{}), quic.WithQUICAuthorizationChecker(tc.checker))
			ctx, refused := guard.GuardRequest(context.Background(), &quicwire.Request{Opcode: tc.opcode, Token: "legacy"})
			require.Nil(t, refused)

			svc, mockClient := deletePortFixture(&ovs.Port{UUID: "uuid-port0", Name: "port0"})
			svc.systemTenantID = "system"
			_, err := svc.DeletePort(ctx, &platformv1.DeletePortRequest{BridgeId: "br0", PortId: "port0"})

			require.Equal(t, tc.want, status.Code(err), "%v", err)
			if tc.want == codes.OK {
				assert.Equal(t, 1, mockClient.GetCallCount("DeletePortByUUID"))
				return
			}
			for _, call := range []string{"ListBridges", "ListPorts", "DeletePortByUUID"} {
				assert.Zero(t, mockClient.GetCallCount(call), call)
			}
		})
	}
}
