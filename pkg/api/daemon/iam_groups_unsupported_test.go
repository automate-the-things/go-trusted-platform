package daemon

import (
	"log/slog"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/require"
)

// TestIAMGRPCService_GroupsUnsupported pins the go-quicbaas v0.16.2 seam: the
// IAM SDK has no group client, so every group RPC answers the unsupported
// error rather than a fabricated group or member list.
func TestIAMGRPCService_GroupsUnsupported(t *testing.T) {
	ctx := operatorContext()
	svc := NewIAMGRPCService(slog.Default(), newMemIAM(), nil)

	_, err := svc.GetGroup(ctx, &platformv1.GetIAMGroupRequest{TenantId: "acme", GroupId: "ops"})
	require.Error(t, err)
	_, err = svc.ListGroups(ctx, &platformv1.ListIAMGroupsRequest{TenantId: "acme"})
	require.Error(t, err)
}
