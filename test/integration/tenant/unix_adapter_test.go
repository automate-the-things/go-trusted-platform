//go:build integration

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

package tenant

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The Unix transport is gRPC over the daemon socket, so fakeInviteClient
// (grpc_adapter_test.go) stands in for the socket's client.
func TestUnixAdapterInitialAdminInvitation(t *testing.T) {
	fake := &fakeInviteClient{resp: &platformv1.CreateInitialAdminInvitationResponse{
		Invitation: &platformv1.Invitation{
			Id:          7,
			Token:       "tok",
			TenantId:    "t-1",
			Email:       "owner@example.com",
			Role:        "owner",
			Status:      platformv1.InvitationStatus_INVITATION_STATUS_PENDING,
			ExpiresAt:   timestamppb.New(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
			CreatedAt:   timestamppb.New(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)),
			InvitedById: 3,
		},
	}}
	a := &UnixAdapter{client: fake}

	data, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com", ExpiresIn: 48 * time.Hour})
	require.NoError(t, err)

	require.NotNil(t, fake.got)
	assert.Equal(t, "t-1", fake.got.GetTenantId())
	assert.Equal(t, "owner@example.com", fake.got.GetEmail())
	assert.Equal(t, int64(48*3600), fake.got.GetExpiresInSeconds())

	assert.Equal(t, uint64(7), data.ID)
	assert.Equal(t, "tok", data.Token)
	assert.Equal(t, "t-1", data.TenantID)
	assert.Equal(t, "owner@example.com", data.Email)
	assert.Equal(t, "owner", data.Role)
	assert.Equal(t, "INVITATION_STATUS_PENDING", data.Status)
	assert.Equal(t, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), data.ExpiresAt)
	assert.Equal(t, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC), data.CreatedAt)
	assert.True(t, data.AcceptedAt.IsZero())
	assert.Equal(t, uint64(3), data.InvitedByID)
}

func TestUnixAdapterInitialAdminInvitation_DefaultExpiry(t *testing.T) {
	fake := &fakeInviteClient{resp: &platformv1.CreateInitialAdminInvitationResponse{
		Invitation: &platformv1.Invitation{Id: 1},
	}}
	a := &UnixAdapter{client: fake}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	require.NoError(t, err)
	assert.Equal(t, int64(0), fake.got.GetExpiresInSeconds())
}

func TestUnixAdapterInitialAdminInvitation_Refused(t *testing.T) {
	fake := &fakeInviteClient{err: status.Error(codes.PermissionDenied, "system tenant only")}
	a := &UnixAdapter{client: fake}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrUnixRPCFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, "CreateInitialAdminInvitation", failed.Method)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestUnixAdapterInitialAdminInvitation_NoInvitation(t *testing.T) {
	fake := &fakeInviteClient{resp: &platformv1.CreateInitialAdminInvitationResponse{}}
	a := &UnixAdapter{client: fake}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrUnixRPCFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, "CreateInitialAdminInvitation", failed.Method)
}
