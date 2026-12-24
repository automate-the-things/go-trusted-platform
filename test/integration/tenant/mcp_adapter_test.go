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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// fakeMCPInviteServer answers tools/call over TLS the way the daemon's MCP
// endpoint does: the tool output is JSON in the result's text block, with
// proto field names (pkg/api/mcp encodeAppToolResult).
type fakeMCPInviteServer struct {
	resp    *platformv1.CreateInitialAdminInvitationResponse
	failMsg string

	tool string
	args map[string]interface{}
}

func (f *fakeMCPInviteServer) start(t *testing.T) *MCPAdapter {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64 `json:"id"`
			Params struct {
				Name      string                 `json:"name"`
				Arguments map[string]interface{} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.tool = req.Params.Name
		f.args = req.Params.Arguments

		var result *mcpwire.CallToolResult
		if f.failMsg != "" {
			result = &mcpwire.CallToolResult{
				Content: []mcpwire.ContentBlock{{Type: mcpwire.ContentTypeText, Text: f.failMsg}},
				IsError: true,
			}
		} else {
			data, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(f.resp)
			require.NoError(t, err)
			result, err = mcpwire.NewCallToolResult(json.RawMessage(data))
			require.NoError(t, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)
	return &MCPAdapter{endpoint: srv.URL, client: srv.Client()}
}

func TestMCPAdapterInitialAdminInvitation(t *testing.T) {
	fake := &fakeMCPInviteServer{resp: &platformv1.CreateInitialAdminInvitationResponse{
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
	a := fake.start(t)

	data, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com", ExpiresIn: 48 * time.Hour})
	require.NoError(t, err)

	assert.Equal(t, "tenant_create_initial_admin_invitation", fake.tool)
	assert.Equal(t, "t-1", fake.args["tenant_id"])
	assert.Equal(t, "owner@example.com", fake.args["email"])
	assert.EqualValues(t, 48*3600, fake.args["expires_in_seconds"])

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

func TestMCPAdapterInitialAdminInvitation_DefaultExpiry(t *testing.T) {
	fake := &fakeMCPInviteServer{resp: &platformv1.CreateInitialAdminInvitationResponse{
		Invitation: &platformv1.Invitation{Id: 1},
	}}
	a := fake.start(t)

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	require.NoError(t, err)
	_, sent := fake.args["expires_in_seconds"]
	assert.False(t, sent, "a zero ExpiresIn keeps the service's default lifetime")
}

func TestMCPAdapterInitialAdminInvitation_Refused(t *testing.T) {
	fake := &fakeMCPInviteServer{failMsg: "system tenant only"}
	a := fake.start(t)

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed *mcpwire.ErrToolFailed
	require.True(t, errors.As(err, &failed), "got %v", err)
	assert.Contains(t, failed.Message, "system tenant only")
}

func TestMCPAdapterInitialAdminInvitation_NoInvitation(t *testing.T) {
	fake := &fakeMCPInviteServer{resp: &platformv1.CreateInitialAdminInvitationResponse{}}
	a := fake.start(t)

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrMCPRequestFailed
	require.True(t, errors.As(err, &failed), "got %v", err)
	assert.Equal(t, "tenant_create_initial_admin_invitation", failed.Operation)
}
