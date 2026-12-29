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

package main

import (
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// InvitationBinding exposes tenant invitation service methods to the Wails
// frontend.
type InvitationBinding struct {
	logger *slog.Logger
	conn   *ConnectionBinding
}

// NewInvitationBinding creates a new InvitationBinding.
func NewInvitationBinding(logger *slog.Logger, conn *ConnectionBinding) *InvitationBinding {
	return &InvitationBinding{logger: logger, conn: conn}
}

// invitationClient returns the connected client's invitation service, or
// the reason there is none.
func (b *InvitationBinding) invitationClient() (platformv1.InvitationServiceClient, error) {
	cl, err := b.conn.loadClient()
	if err != nil {
		return nil, err
	}
	svc := (*cl).Invitation()
	if svc == nil {
		return nil, &ServiceUnavailableError{Service: "Invitation"}
	}
	return svc, nil
}

// decimalID parses an id the frontend sends. Ids are 64-bit hashes, and a
// JavaScript number holds only 53 bits exactly, so an id arrives as a
// json.Number: the decimal string the results carry, or a number when it is
// small. It reports false for zero and for anything that is no 64-bit id.
func decimalID(id json.Number) (uint64, bool) {
	n, err := strconv.ParseUint(id.String(), 10, 64)
	return n, err == nil && n != 0
}

// GetInvitation reads the invitation with the given id
// (InvitationService.GetInvitation, REST GET /api/v1/invitations/{id}).
// The id is the decimal string the invitation's "id" field carries.
// The result is {"invitation": {...}} with camelCase fields; a refusal
// keeps the service's gRPC status.
func (b *InvitationBinding) GetInvitation(invitationID json.Number) (map[string]interface{}, error) {
	id, ok := decimalID(invitationID)
	if !ok {
		return nil, &InvalidInputError{Field: "invitationId", Reason: "a decimal invitation id is required"}
	}
	svc, err := b.invitationClient()
	if err != nil {
		return nil, err
	}
	resp, err := svc.GetInvitation(b.conn.ctx, &platformv1.GetInvitationRequest{InvitationId: id})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// GetInvitationByToken returns the invitation the secure token names
// (InvitationService.GetInvitationByToken, REST GET
// /api/v1/invitations/token/{token}) as { invitation: {...} }.
func (b *InvitationBinding) GetInvitationByToken(token string) (map[string]interface{}, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, &InvalidInputError{Field: "token", Reason: "invitation token is required"}
	}
	svc, err := b.invitationClient()
	if err != nil {
		return nil, err
	}
	resp, err := svc.GetInvitationByToken(b.conn.ctx, &platformv1.GetInvitationByTokenRequest{Token: token})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}

// AcceptInvitation has the user with userID take the invitation named by its
// token (InvitationService.AcceptInvitation, POST /api/v1/invitations/accept)
// and returns the server's answer, which carries the accepted invitation.
// The user id is a decimal string, as in GetInvitation.
func (b *InvitationBinding) AcceptInvitation(token string, userID json.Number) (map[string]interface{}, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, &InvalidInputError{Field: "token", Reason: "invitation token is required"}
	}
	id, ok := decimalID(userID)
	if !ok {
		return nil, &InvalidInputError{Field: "userId", Reason: "a decimal accepting user id is required"}
	}
	svc, err := b.invitationClient()
	if err != nil {
		return nil, err
	}
	resp, err := svc.AcceptInvitation(b.conn.ctx, &platformv1.AcceptInvitationRequest{Token: token, UserId: id})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}
