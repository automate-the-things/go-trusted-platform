package iam

import (
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// The go-quicbaas v0.16.2 IAM SDK removed groups (Client.Group, GroupClient
// and its request and response types). The REST group surface keeps its wire
// shape on the local types below; the quicbaas adapter answers every group
// call with errGroupsUnsupported.

// Group is a tenant group as the REST group endpoints carry it.
type Group struct {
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

// CreateGroupRequest is the body of a create-group call.
type CreateGroupRequest struct {
	ID          string            `json:"id,omitempty"`
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name,omitempty"`
	Description string            `json:"description,omitempty"`
	Roles       []string          `json:"roles,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// ListGroupsRequest pages through a tenant's groups.
type ListGroupsRequest struct {
	PageSize  int    `json:"page_size,omitempty"`
	PageToken string `json:"page_token,omitempty"`
	Filter    string `json:"filter,omitempty"`
	UserID    string `json:"user_id,omitempty"`
}

// ListGroupsResponse is one page of groups.
type ListGroupsResponse struct {
	Groups     []Group               `json:"groups"`
	Pagination iamsdk.PaginationInfo `json:"pagination"`
}

// UpdateGroupRequest is the body of an update-group call.
type UpdateGroupRequest struct {
	Name        string            `json:"name,omitempty"`
	DisplayName string            `json:"display_name,omitempty"`
	Description string            `json:"description,omitempty"`
	Roles       []string          `json:"roles,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// ListMembersResponse is one page of a group's members.
type ListMembersResponse struct {
	Members    []iamsdk.GroupMember  `json:"members"`
	Pagination iamsdk.PaginationInfo `json:"pagination"`
}

// errGroupsUnsupported is the unimplemented SDK error the quicbaas adapter
// answers every group operation with: the v0.16.2 IAM SDK has no groups.
func errGroupsUnsupported(op string) error {
	return sdkerrors.NewUnimplemented("iam."+op, "IAM groups are not supported by the go-quicbaas v0.16.2 SDK")
}
