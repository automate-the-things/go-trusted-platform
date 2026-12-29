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
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// inviteServer answers POST /api/v1/tenants/t-1/initial-admin-invitation the
// way the daemon's REST handler (pkg/api/rest TenantHandlers) does: a
// protojson request body, and the protojson response (camelCase names) as the
// whole body, with no envelope; a refusal is its TenantErrorResponse. It
// records the decoded request.
func inviteServer(t *testing.T, got *platformv1.CreateInitialAdminInvitationRequest, status int, resp *platformv1.CreateInitialAdminInvitationResponse) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/tenants/t-1/initial-admin-invitation" {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.NoError(t, protojson.Unmarshal(body, got))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if resp == nil {
			_, _ = w.Write([]byte(`{"error":"system tenant only","code":403,"timestamp":"2026-12-07T00:00:00Z"}`))
			return
		}
		out, err := protojson.Marshal(resp)
		require.NoError(t, err)
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// No daemon needed: the server is an httptest stand-in.
func TestRESTAdapterInitialAdminInvitation(t *testing.T) {
	got := &platformv1.CreateInitialAdminInvitationRequest{}
	srv := inviteServer(t, got, http.StatusCreated, &platformv1.CreateInitialAdminInvitationResponse{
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
	})
	a := &RESTAdapter{endpoint: srv.URL, client: srv.Client()}

	data, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com", ExpiresIn: 48 * time.Hour})
	require.NoError(t, err)

	assert.Equal(t, "owner@example.com", got.GetEmail())
	assert.Equal(t, int64(48*3600), got.GetExpiresInSeconds())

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

func TestRESTAdapterInitialAdminInvitation_Refused(t *testing.T) {
	got := &platformv1.CreateInitialAdminInvitationRequest{}
	srv := inviteServer(t, got, http.StatusForbidden, nil)
	a := &RESTAdapter{endpoint: srv.URL, client: srv.Client()}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrRESTRequestFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, http.StatusForbidden, failed.StatusCode)
	assert.Equal(t, int64(0), got.GetExpiresInSeconds())
}

func TestRESTAdapterInitialAdminInvitation_NoInvitation(t *testing.T) {
	got := &platformv1.CreateInitialAdminInvitationRequest{}
	srv := inviteServer(t, got, http.StatusCreated, &platformv1.CreateInitialAdminInvitationResponse{})
	a := &RESTAdapter{endpoint: srv.URL, client: srv.Client()}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrRESTRequestFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, "CreateInitialAdminInvitation", failed.Operation)
	assert.Empty(t, failed.Body)
}

// A 2xx body that does not decode still carries the owner token; the error
// names the operation and the decode failure and never echoes the body.
func TestRESTAdapterInitialAdminInvitation_DecodeErrorOmitsBody(t *testing.T) {
	const secret = "owner-token-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"invitation":{"token":"` + secret + `","id":"not-a-number"}}`))
	}))
	t.Cleanup(srv.Close)
	a := &RESTAdapter{endpoint: srv.URL, client: srv.Client()}

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrRESTRequestFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, "CreateInitialAdminInvitation", failed.Operation)
	assert.Contains(t, failed.Message, "failed to parse response")
	assert.Empty(t, failed.Body)
	assert.NotContains(t, err.Error(), secret)
}
