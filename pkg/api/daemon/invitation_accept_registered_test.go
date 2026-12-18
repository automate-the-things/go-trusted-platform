package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestAcceptInvitation_NeedsTheUserRegisteredAgainstIt: the RPC accepts an
// invitation only for an existing user whose InvitationID and email match,
// so an accepted record always names the user that completes it (#3359).
func TestAcceptInvitation_NeedsTheUserRegisteredAgainstIt(t *testing.T) {
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	logger := logging.DefaultLogger()
	users := quicbaas.NewUserDAO(storage, logger)
	invitations, err := platformservice.NewInvitationService(logger, quicbaas.NewInvitationDAO(storage, logger), users)
	require.NoError(t, err)
	inv, err := invitations.CreateInitialAdmin(ctx, &platformservice.CreateInvitationRequest{
		TenantID: "tenant-a", Email: "a@x", Role: "admin", InvitedByID: 1,
	})
	require.NoError(t, err)
	svc := NewInvitationGRPCService(logger, invitations)

	_, err = svc.AcceptInvitation(operatorContext(), &platformv1.AcceptInvitationRequest{Token: inv.Token, UserId: 999})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "no user 999: %v", err)

	require.NoError(t, users.Save(ctx, &entities.User{ID: 7, Email: "b@x", TenantID: "tenant-a",
		InvitationID: inv.ID, InvitationIssuanceID: inv.IssuanceID, CreatedAt: time.Now().UTC()}))
	_, err = svc.AcceptInvitation(operatorContext(), &platformv1.AcceptInvitationRequest{Token: inv.Token, UserId: 7})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "another email: %v", err)

	require.NoError(t, users.Save(ctx, &entities.User{ID: 8, Email: "a@x", TenantID: "tenant-a",
		InvitationID: inv.ID, InvitationIssuanceID: inv.IssuanceID, IsTenantOwner: true, CreatedAt: time.Now().UTC()}))
	resp, err := svc.AcceptInvitation(operatorContext(), &platformv1.AcceptInvitationRequest{Token: inv.Token, UserId: 8})
	require.NoError(t, err)
	require.Equal(t, platformv1.InvitationStatus_INVITATION_STATUS_ACCEPTED, resp.GetInvitation().GetStatus())
}
