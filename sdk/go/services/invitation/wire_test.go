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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

// writeReply writes msg as the REST server does: protojson with every field,
// inside the response envelope.
func writeReply(t *testing.T, w http.ResponseWriter, msg proto.Message) {
	t.Helper()
	payload, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(msg)
	if err != nil {
		t.Errorf("marshal reply: %v", err)
		return
	}
	if err := json.NewEncoder(w).Encode(restwire.WebServiceResponse{
		Code:    http.StatusOK,
		Success: true,
		Payload: json.RawMessage(payload),
	}); err != nil {
		t.Errorf("write reply: %v", err)
	}
}

// invitationToWire builds the server's message for inv.
func invitationToWire(inv *Invitation) *platformv1.Invitation {
	out := &platformv1.Invitation{
		Id:          inv.ID,
		Token:       inv.Token,
		TenantId:    inv.TenantID,
		Email:       inv.Email,
		Role:        inv.Role,
		InvitedById: inv.InvitedByID,
		ExpiresAt:   timestamppb.New(inv.ExpiresAt),
		CreatedAt:   timestamppb.New(inv.CreatedAt),
		UpdatedAt:   timestamppb.New(inv.UpdatedAt),
	}
	for wire, status := range statusFromProto {
		if status == inv.Status {
			out.Status = wire
		}
	}
	if inv.AcceptedAt != nil {
		out.AcceptedAt = timestamppb.New(*inv.AcceptedAt)
	}
	return out
}

// newReplyClient returns a client whose server answers every request with
// msg in the response envelope.
func newReplyClient(t *testing.T, msg proto.Message) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeReply(t, w, msg)
	}))
	t.Cleanup(server.Close)
	client, err := NewRESTClient(server.URL+"/api/v1", "test-token")
	if err != nil {
		t.Fatalf("NewRESTClient() error = %v", err)
	}
	return client
}

func TestClient_ReadsEveryFieldOfTheReply(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	accepted := created.Add(time.Hour)
	want := &Invitation{
		ID:          12345,
		Token:       "test-token-abc",
		TenantID:    "tenant-123",
		Email:       "test@example.com",
		Role:        "member",
		Status:      StatusAccepted,
		InvitedByID: 7,
		ExpiresAt:   created.Add(24 * time.Hour),
		CreatedAt:   created,
		UpdatedAt:   accepted,
		AcceptedAt:  &accepted,
	}
	wire := invitationToWire(want)
	ctx := context.Background()

	tests := []struct {
		name  string
		reply proto.Message
		call  func(*Client) (*Invitation, error)
	}{
		{"create", &platformv1.CreateInvitationResponse{Invitation: wire}, func(c *Client) (*Invitation, error) {
			return c.Create(ctx, &CreateInvitationRequest{Email: "test@example.com", Role: "member"})
		}},
		{"get", &platformv1.GetInvitationResponse{Invitation: wire}, func(c *Client) (*Invitation, error) {
			return c.Get(ctx, 12345)
		}},
		{"get by token", &platformv1.GetInvitationResponse{Invitation: wire}, func(c *Client) (*Invitation, error) {
			return c.GetByToken(ctx, "test-token-abc")
		}},
		{"list", &platformv1.ListInvitationsResponse{Invitations: []*platformv1.Invitation{wire}}, func(c *Client) (*Invitation, error) {
			invs, err := c.List(ctx)
			if err != nil {
				return nil, err
			}
			if len(invs) != 1 {
				return nil, fmt.Errorf("List() returned %d invitations, want 1", len(invs))
			}
			return invs[0], nil
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.call(newReplyClient(t, tt.reply))
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("invitation = %+v, want %+v", got, want)
			}
		})
	}
}

func TestClient_ReplyWithoutInvitationIsAnError(t *testing.T) {
	ctx := context.Background()

	t.Run("create", func(t *testing.T) {
		client := newReplyClient(t, &platformv1.CreateInvitationResponse{})
		_, err := client.Create(ctx, &CreateInvitationRequest{Email: "test@example.com", Role: "member"})
		var createErr *ErrCreateInvitationFailed
		if !errors.As(err, &createErr) {
			t.Errorf("Create() error = %v (%T), want *ErrCreateInvitationFailed", err, err)
		}
	})
	t.Run("get", func(t *testing.T) {
		client := newReplyClient(t, &platformv1.GetInvitationResponse{})
		_, err := client.Get(ctx, 12345)
		var getErr *ErrGetInvitationFailed
		if !errors.As(err, &getErr) {
			t.Errorf("Get() error = %v (%T), want *ErrGetInvitationFailed", err, err)
		}
	})
	t.Run("get by token", func(t *testing.T) {
		client := newReplyClient(t, &platformv1.GetInvitationResponse{})
		_, err := client.GetByToken(ctx, "test-token-abc")
		var getErr *ErrGetInvitationFailed
		if !errors.As(err, &getErr) {
			t.Errorf("GetByToken() error = %v (%T), want *ErrGetInvitationFailed", err, err)
		}
	})
}

func TestClient_CreateSendsTheExpiry(t *testing.T) {
	tests := []struct {
		name      string
		expiresIn time.Duration
		want      int64
	}{
		{"unset keeps the server default", 0, 0},
		{"whole seconds", 90 * time.Minute, 5400},
		{"a fraction rounds up", 1500 * time.Millisecond, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := &platformv1.CreateInvitationRequest{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read request: %v", err)
				}
				// The server ignores a field it does not know.
				if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, got); err != nil {
					t.Errorf("decode request: %v", err)
				}
				writeReply(t, w, &platformv1.CreateInvitationResponse{Invitation: &platformv1.Invitation{Id: 1}})
			}))
			defer server.Close()

			client, err := NewRESTClient(server.URL+"/api/v1", "test-token")
			if err != nil {
				t.Fatalf("NewRESTClient() error = %v", err)
			}
			if _, err := client.Create(context.Background(), &CreateInvitationRequest{
				Email:     "test@example.com",
				Role:      "member",
				ExpiresIn: tt.expiresIn,
			}); err != nil {
				t.Fatalf("Create() error = %v", err)
			}
			if got.GetExpiresInSeconds() != tt.want {
				t.Errorf("expires_in_seconds = %d, want %d", got.GetExpiresInSeconds(), tt.want)
			}
		})
	}
}
