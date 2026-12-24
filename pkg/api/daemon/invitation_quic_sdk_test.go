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

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// connectInvitationQUIC serves server through the daemon's QUIC handler,
// which authorizes each invitation sub-opcode with the scope its gRPC method
// requires, and connects the SDK's QUIC adapter as a caller holding scopes.
func connectInvitationQUIC(t *testing.T, server platformv1.InvitationServiceServer, scopes ...string) grpc.ClientConnInterface {
	t.Helper()
	// The caller is bound to the tenant the parity requests name (#2009)
	// and is the verified user they name as inviter and revoker.
	validator := &quicScopeValidator{scopes: scopes, tenant: "tenant-1", subject: "99"}
	handler, err := NewQUICServiceHandler(logging.DefaultLogger(),
		WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICTokenValidator(validator))))
	if err != nil {
		t.Fatalf("NewQUICServiceHandler: %v", err)
	}
	handler.SetInvitationServer(server)
	bundle := testutil.GenerateTestTLSBundle(t)
	return newPhase35QUICClient(t, handler, bundle, platform.WithBearerToken("operator-token")).Connection()
}

// TestSDKQUIC_InvitationMethods drives every InvitationService method
// through the SDK's QUIC adapter and the daemon's OpIAMCategory handler.
func TestSDKQUIC_InvitationMethods(t *testing.T) {
	testSDKInvitationMethods(t, "QUIC", connectInvitationQUIC)
}

// TestSDKQUIC_InvitationMethodsRefuse checks the QUIC path refuses a missing
// scope and a missing invitation with the codes gRPC gives.
func TestSDKQUIC_InvitationMethodsRefuse(t *testing.T) {
	testSDKInvitationRefusesScope(t, "QUIC", connectInvitationQUIC)
	testSDKInvitationRefusesNotFound(t, "QUIC", connectInvitationQUIC)
}

// TestSDKQUIC_InvitationWrongStateIsFailedPrecondition checks that an
// invitation whose state refuses the call reaches the QUIC caller as
// FailedPrecondition, the code gRPC gives, and not as InvalidArgument.
func TestSDKQUIC_InvitationWrongStateIsFailedPrecondition(t *testing.T) {
	tests := []struct {
		name   string
		method string
		refuse func(f *fakeInvitationServicer)
	}{
		{
			name:   "accept of an accepted invitation",
			method: platformv1.InvitationService_AcceptInvitation_FullMethodName,
			refuse: func(f *fakeInvitationServicer) {
				f.acceptReturned = platformservice.ErrInvitationAlreadyAccepted{Token: "tok-1"}
			},
		},
		{
			name:   "accept of an expired invitation",
			method: platformv1.InvitationService_AcceptInvitation_FullMethodName,
			refuse: func(f *fakeInvitationServicer) {
				f.acceptReturned = platformservice.ErrInvitationExpired{Token: "tok-1"}
			},
		},
		{
			name:   "revoke of a revoked invitation",
			method: platformv1.InvitationService_RevokeInvitation_FullMethodName,
			refuse: func(f *fakeInvitationServicer) {
				f.revokeReturned = platformservice.ErrInvitationAlreadyRevoked{ID: 42}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := invitationSDKRequests()[tt.method]

			direct := newInvitationSDKFixture()
			tt.refuse(direct.svc)
			_, err := invokeInvitationServer(direct.server, tt.method, req)
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "gRPC: %v", err)

			via := newInvitationSDKFixture()
			tt.refuse(via.svc)
			conn := connectInvitationQUIC(t, via.server, "*:*")
			err = conn.Invoke(context.Background(), tt.method, req, invitationSDKReplies()[tt.method])
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "QUIC: %v", err)
		})
	}
}
