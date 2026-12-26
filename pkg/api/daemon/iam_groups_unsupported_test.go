package daemon

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestIAMGRPCService_GroupsUnsupported pins the go-quicbaas v0.16.2 seam: the
// IAM SDK has no group client, so every group RPC answers Unimplemented with
// restiam.ErrGroupsNotSupported, never a fabricated group or member list.
// MCP and QUIC answer through the same service (iamGroupsScript and
// TestQUICIAMGroupsRefused).
func TestIAMGRPCService_GroupsUnsupported(t *testing.T) {
	ctx := operatorContext()
	svc := wiredIAMGRPCService(newMemIAM())

	calls := map[string]func() error{
		"CreateGroup": func() error {
			_, err := svc.CreateGroup(ctx, &platformv1.CreateIAMGroupRequest{TenantId: "acme", Id: "ops", Name: "Ops"})
			return err
		},
		"GetGroup": func() error {
			_, err := svc.GetGroup(ctx, &platformv1.GetIAMGroupRequest{TenantId: "acme", GroupId: "ops"})
			return err
		},
		"ListGroups": func() error {
			_, err := svc.ListGroups(ctx, &platformv1.ListIAMGroupsRequest{TenantId: "acme"})
			return err
		},
		"UpdateGroup": func() error {
			_, err := svc.UpdateGroup(ctx, &platformv1.UpdateIAMGroupRequest{TenantId: "acme", GroupId: "ops", Name: "Ops"})
			return err
		},
		"DeleteGroup": func() error {
			_, err := svc.DeleteGroup(ctx, &platformv1.DeleteIAMGroupRequest{TenantId: "acme", GroupId: "ops"})
			return err
		},
		"AddGroupMember": func() error {
			_, err := svc.AddGroupMember(ctx, &platformv1.AddGroupMemberRequest{TenantId: "acme", GroupId: "ops", UserId: "alice"})
			return err
		},
		"RemoveGroupMember": func() error {
			_, err := svc.RemoveGroupMember(ctx, &platformv1.RemoveGroupMemberRequest{TenantId: "acme", GroupId: "ops", UserId: "alice"})
			return err
		},
	}
	for op, call := range calls {
		t.Run(op, func(t *testing.T) {
			err := call()
			require.Error(t, err)
			require.Equal(t, codes.Unimplemented, status.Code(err), "%v", err)
			require.Contains(t, status.Convert(err).Message(), restiam.ErrGroupsNotSupported.Error())
		})
	}

	// The request's own checks still come first: a group RPC with no
	// tenant is a bad request, not the refusal.
	_, err := svc.GetGroup(ctx, &platformv1.GetIAMGroupRequest{GroupId: "ops"})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
}

// TestQUICIAMGroupsRefused: a QUIC group update answers NotImplemented with
// the refusal's text, as gRPC answers Unimplemented.
func TestQUICIAMGroupsRefused(t *testing.T) {
	handler := newIAMGroupCategoryHandler(t)
	resp := handler.HandleRequest(operatorContext(), iamCategoryRequest(t, quicwire.IAMSubGroupUpdate,
		&platformv1.UpdateIAMGroupRequest{TenantId: "acme", GroupId: "ops", Name: "Ops"}))
	require.Equal(t, quicwire.StatusNotImplemented, resp.Status, "payload %q", resp.Payload)
	require.True(t, strings.Contains(string(resp.Payload), restiam.ErrGroupsNotSupported.Error()), "payload %q", resp.Payload)
}
