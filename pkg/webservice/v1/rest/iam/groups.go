package iam

import (
	"errors"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// The go-quicbaas v0.16.2 IAM SDK removed groups (Client.Group, GroupClient
// and its request and response types). The REST group surface keeps its wire
// shape on the local types below; the quicbaas adapter answers every group
// call with ErrGroupsNotSupported.

// iamGroup is a tenant group as the REST group endpoints carry it.
type iamGroup struct {
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id"`
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name,omitempty"`
	Description string            `json:"description,omitempty"`
	Roles       []string          `json:"roles,omitempty"`
	MemberCount int               `json:"member_count"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// groupCreateSpec is the body of a create-group call.
type groupCreateSpec struct {
	ID          string            `json:"id,omitempty"`
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name,omitempty"`
	Description string            `json:"description,omitempty"`
	Roles       []string          `json:"roles,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// listGroupsRequest pages through a tenant's groups.
type listGroupsRequest struct {
	PageSize  int    `json:"page_size,omitempty"`
	PageToken string `json:"page_token,omitempty"`
	Filter    string `json:"filter,omitempty"`
	UserID    string `json:"user_id,omitempty"`
}

// listGroupsResponse is one page of groups.
type listGroupsResponse struct {
	Groups     []iamGroup               `json:"groups"`
	Pagination iamsdk.PaginationInfo `json:"pagination"`
}

// groupUpdateSpec is the body of an update-group call.
type groupUpdateSpec struct {
	Name        string            `json:"name,omitempty"`
	DisplayName string            `json:"display_name,omitempty"`
	Description string            `json:"description,omitempty"`
	Roles       []string          `json:"roles,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// listMembersResponse is one page of a group's members.
type listMembersResponse struct {
	Members    []iamsdk.GroupMember  `json:"members"`
	Pagination iamsdk.PaginationInfo `json:"pagination"`
}

// ErrGroupsNotSupported is the refusal every IAM group operation answers:
// the go-quicbaas v0.16.2 IAM SDK has no groups. The adapter carries it in
// an SDK unimplemented error, so REST answers 501 and gRPC Unimplemented,
// and errors.Is finds it.
var ErrGroupsNotSupported = errors.New("IAM groups are not supported by the go-quicbaas v0.16.2 SDK")

// groupsNotSupported is the refusal of the group operation op.
func groupsNotSupported(op string) error {
	return sdkerrors.Wrap(ErrGroupsNotSupported, sdkerrors.CodeUnimplemented, "iam."+op, ErrGroupsNotSupported.Error())
}
