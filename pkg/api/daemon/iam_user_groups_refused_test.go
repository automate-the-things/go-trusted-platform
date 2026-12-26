//go:build iam && codec_msgpack

package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// untouchedIAM fails the test when a refused request reaches the user or the
// role client.
type untouchedIAM struct {
	*memIAM
	t *testing.T
}

func (u untouchedIAM) User() sdkiam.UserClient {
	u.t.Error("a refused group request reached the user client")
	return u.memIAM.User()
}

func (u untouchedIAM) Role() sdkiam.RoleClient {
	u.t.Error("a refused group request reached the role client")
	return u.memIAM.Role()
}

// TestIAMUserGroupsRefused: a user request that names a group is refused on
// every transport before IAM is asked, never answered as if no group was named.
func TestIAMUserGroupsRefused(t *testing.T) {
	create := &platformv1.CreateIAMUserRequest{TenantId: "acme", Email: "alice@acme.test", Groups: []string{"ops"}}
	update := &platformv1.UpdateIAMUserRequest{TenantId: "acme", UserId: "alice", Name: "Alice", Groups: []string{"ops"}}
	list := &platformv1.ListIAMUsersRequest{TenantId: "acme", GroupFilter: "ops"}

	t.Run("gRPC", func(t *testing.T) {
		svc := wiredIAMGRPCService(newMemIAM())
		svc.iamClient = untouchedIAM{memIAM: newMemIAM(), t: t}
		calls := map[string]func(context.Context) error{
			"CreateUser": func(ctx context.Context) error { _, err := svc.CreateUser(ctx, create); return err },
			"UpdateUser": func(ctx context.Context) error { _, err := svc.UpdateUser(ctx, update); return err },
			"ListUsers":  func(ctx context.Context) error { _, err := svc.ListUsers(ctx, list); return err },
		}
		for op, call := range calls {
			err := call(operatorContext())
			require.Equal(t, codes.Unimplemented, status.Code(err), "%s: %v", op, err)
			require.Contains(t, status.Convert(err).Message(), restiam.ErrGroupsNotSupported.Error(), op)
		}
	})

	t.Run("QUIC", func(t *testing.T) {
		handler := newIAMGroupCategoryHandler(t)
		for op, msg := range map[byte]any{
			quicwire.OpIAMUserCreate: create,
			quicwire.OpIAMUserUpdate: update,
			quicwire.OpIAMUserList:   list,
		} {
			body, err := quicwire.EncodePayload(msg)
			require.NoError(t, err)
			resp := handler.HandleRequest(operatorContext(), &quicwire.Request{Opcode: op, Payload: body})
			require.Equal(t, quicwire.StatusNotImplemented, resp.Status, "%T: %q", msg, resp.Payload)
			require.Contains(t, string(resp.Payload), restiam.ErrGroupsNotSupported.Error())
		}
	})

	t.Run("MCP", func(t *testing.T) {
		tools := wiredIAMToolRegistry(newMemIAM())
		for name, args := range map[string]map[string]interface{}{
			"iam_create_user": {"tenant_id": "acme", "email": "alice@acme.test", "groups": []interface{}{"ops"}},
			"iam_update_user": {"tenant_id": "acme", "user_id": "alice", "groups": []interface{}{"ops"}},
			"iam_list_users":  {"tenant_id": "acme", "group_filter": "ops"},
		} {
			_, err := tools.ExecuteTool(operatorContext(), name, args)
			require.ErrorContains(t, err, restiam.ErrGroupsNotSupported.Error(), name)
		}
	})
}
