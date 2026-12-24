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
	"log/slog"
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

// GetInvitation reads the invitation with the given id
// (InvitationService.GetInvitation, REST GET /api/v1/invitations/{id}).
// The result is {"invitation": {...}} with camelCase fields; a refusal
// keeps the service's gRPC status.
func (b *InvitationBinding) GetInvitation(invitationID uint64) (map[string]interface{}, error) {
	if invitationID == 0 {
		return nil, &InvalidInputError{Field: "invitationId", Reason: "invitation id is required"}
	}
	svc, err := b.invitationClient()
	if err != nil {
		return nil, err
	}
	resp, err := svc.GetInvitation(b.conn.ctx, &platformv1.GetInvitationRequest{InvitationId: invitationID})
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
func (b *InvitationBinding) AcceptInvitation(token string, userID uint64) (map[string]interface{}, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, &InvalidInputError{Field: "token", Reason: "invitation token is required"}
	}
	if userID == 0 {
		return nil, &InvalidInputError{Field: "userId", Reason: "accepting user id is required"}
	}
	svc, err := b.invitationClient()
	if err != nil {
		return nil, err
	}
	resp, err := svc.AcceptInvitation(b.conn.ctx, &platformv1.AcceptInvitationRequest{Token: token, UserId: userID})
	if err != nil {
		return nil, err
	}
	return protoToMap(resp)
}
