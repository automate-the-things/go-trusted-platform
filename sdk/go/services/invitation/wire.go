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

package invitation

import (
	"encoding/json"
	"io"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// replyJSON decodes the protojson payload of a REST reply. Unknown fields
// are ignored, so a newer server's reply still decodes.
var replyJSON = protojson.UnmarshalOptions{DiscardUnknown: true}

// statusFromProto maps the wire status to the client's InvitationStatus. An
// unmapped status reads as the empty InvitationStatus, which is not valid.
var statusFromProto = map[platformv1.InvitationStatus]InvitationStatus{
	platformv1.InvitationStatus_INVITATION_STATUS_PENDING:  StatusPending,
	platformv1.InvitationStatus_INVITATION_STATUS_ACCEPTED: StatusAccepted,
	platformv1.InvitationStatus_INVITATION_STATUS_EXPIRED:  StatusExpired,
	platformv1.InvitationStatus_INVITATION_STATUS_REVOKED:  StatusRevoked,
}

// errReplyWithoutInvitation is the cause when a success reply carries no
// invitation.
type errReplyWithoutInvitation struct{}

func (errReplyWithoutInvitation) Error() string {
	return "invitation: the reply carries no invitation"
}

// decodeReply decodes the payload of the REST response envelope into msg.
func decodeReply(body io.Reader, msg proto.Message) error {
	var envelope struct {
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.NewDecoder(body).Decode(&envelope); err != nil {
		return err
	}
	return replyJSON.Unmarshal(envelope.Payload, msg)
}

// createRequestToProto builds the wire request. The tenant and the inviter
// come from the caller's session on the server. The wire carries whole
// seconds, so a fraction rounds up rather than becoming 0, the server's
// default.
func createRequestToProto(req *CreateInvitationRequest) *platformv1.CreateInvitationRequest {
	seconds := int64(req.ExpiresIn / time.Second)
	if req.ExpiresIn%time.Second > 0 {
		seconds++
	}
	return &platformv1.CreateInvitationRequest{
		Email:            req.Email,
		Role:             req.Role,
		ExpiresInSeconds: seconds,
	}
}

// invitationFromProto converts the wire invitation to the client type.
func invitationFromProto(inv *platformv1.Invitation) *Invitation {
	out := &Invitation{
		ID:          inv.GetId(),
		Token:       inv.GetToken(),
		TenantID:    inv.GetTenantId(),
		Email:       inv.GetEmail(),
		Role:        inv.GetRole(),
		Status:      statusFromProto[inv.GetStatus()],
		InvitedByID: inv.GetInvitedById(),
		ExpiresAt:   timeFromProto(inv.GetExpiresAt()),
		CreatedAt:   timeFromProto(inv.GetCreatedAt()),
		UpdatedAt:   timeFromProto(inv.GetUpdatedAt()),
	}
	if inv.GetAcceptedAt() != nil {
		acceptedAt := inv.GetAcceptedAt().AsTime()
		out.AcceptedAt = &acceptedAt
	}
	return out
}

// timeFromProto returns the zero time for an absent timestamp, where AsTime
// returns the Unix epoch.
func timeFromProto(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}
