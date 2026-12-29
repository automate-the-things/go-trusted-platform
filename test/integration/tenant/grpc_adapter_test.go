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
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeInviteClient answers CreateInitialAdminInvitation with resp or err and
// records the request; every other method panics through the nil embedding.
type fakeInviteClient struct {
	platformv1.TenantServiceClient
	got  *platformv1.CreateInitialAdminInvitationRequest
	resp *platformv1.CreateInitialAdminInvitationResponse
	err  error
}

func (f *fakeInviteClient) CreateInitialAdminInvitation(_ context.Context, in *platformv1.CreateInitialAdminInvitationRequest, _ ...grpc.CallOption) (*platformv1.CreateInitialAdminInvitationResponse, error) {
	f.got = in
	return f.resp, f.err
}

// No server needed: the client is a fake.
func TestGRPCAdapterInitialAdminInvitation(t *testing.T) {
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
	a := &GRPCAdapter{client: fake}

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

func TestGRPCAdapterInitialAdminInvitation_DefaultExpiry(t *testing.T) {
	fake := &fakeInviteClient{resp: &platformv1.CreateInitialAdminInvitationResponse{
		Invitation: &platformv1.Invitation{Id: 1},
	}}
	a := &GRPCAdapter{client: fake}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	require.NoError(t, err)
	assert.Equal(t, int64(0), fake.got.GetExpiresInSeconds())
}

func TestGRPCAdapterInitialAdminInvitation_Refused(t *testing.T) {
	fake := &fakeInviteClient{err: status.Error(codes.PermissionDenied, "system tenant only")}
	a := &GRPCAdapter{client: fake}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrGRPCCallFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, "CreateInitialAdminInvitation", failed.Method)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestGRPCAdapterInitialAdminInvitation_NoInvitation(t *testing.T) {
	fake := &fakeInviteClient{resp: &platformv1.CreateInitialAdminInvitationResponse{}}
	a := &GRPCAdapter{client: fake}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrGRPCCallFailed
	require.True(t, errors.As(err, &failed))
}
