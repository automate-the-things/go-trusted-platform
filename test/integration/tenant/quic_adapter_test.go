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
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// fakeQUICInviteServer answers every request with answer and records the
// last request it read.
type fakeQUICInviteServer struct {
	mu     sync.Mutex
	got    *quicwire.Request
	answer func(*quicwire.Request) *quicwire.Response
}

func (s *fakeQUICInviteServer) last() *quicwire.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.got
}

func (s *fakeQUICInviteServer) serve(listener *quicgo.Listener) {
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			for {
				stream, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go func() {
					defer stream.Close()
					req, err := quicwire.ReadRequest(stream)
					if err != nil {
						return
					}
					s.mu.Lock()
					s.got = req
					s.mu.Unlock()
					_ = quicwire.WriteResponse(stream, s.answer(req))
				}()
			}
		}()
	}
}

// newQUICAdapterAgainstFake starts an in-process QUIC listener served by
// srv and returns a connected adapter.
func newQUICAdapterAgainstFake(t *testing.T, srv *fakeQUICInviteServer) *QUICAdapter {
	t.Helper()
	bundle := testutil.GenerateTestTLSBundle(t)

	serverTLS := bundle.ServerTLSConfig()
	serverTLS.NextProtos = []string{quicwire.ALPNProtocol}
	listener, err := quicgo.ListenAddr("127.0.0.1:0", serverTLS, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go srv.serve(listener)

	clientTLS := bundle.ClientTLSConfig()
	clientTLS.NextProtos = []string{quicwire.ALPNProtocol}
	a := &QUICAdapter{endpoint: listener.Addr().String(), tlsConfig: clientTLS}
	require.NoError(t, a.Setup(context.Background()))
	t.Cleanup(func() { _ = a.Teardown(context.Background()) })
	return a
}

// okInvite answers with resp encoded the way the daemon encodes it.
func okInvite(t *testing.T, resp *platformv1.CreateInitialAdminInvitationResponse) func(*quicwire.Request) *quicwire.Response {
	return func(*quicwire.Request) *quicwire.Response {
		payload, err := quicwire.EncodePayload(resp)
		require.NoError(t, err)
		return &quicwire.Response{Status: quicwire.StatusOK, Payload: payload}
	}
}

// decodeInviteRequest splits a tenant-category request into its sub-opcode
// and decoded body.
func decodeInviteRequest(t *testing.T, req *quicwire.Request) (byte, *platformv1.CreateInitialAdminInvitationRequest) {
	t.Helper()
	require.NotNil(t, req)
	require.NotEmpty(t, req.Payload)
	var body platformv1.CreateInitialAdminInvitationRequest
	require.NoError(t, quicwire.DecodePayload(req.Payload[1:], &body))
	return req.Payload[0], &body
}

func TestQUICAdapterInitialAdminInvitation(t *testing.T) {
	srv := &fakeQUICInviteServer{}
	srv.answer = okInvite(t, &platformv1.CreateInitialAdminInvitationResponse{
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
	a := newQUICAdapterAgainstFake(t, srv)

	data, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com", ExpiresIn: 48 * time.Hour})
	require.NoError(t, err)

	req := srv.last()
	require.NotNil(t, req)
	assert.Equal(t, quicwire.OpTenantBarrierCategory, req.Opcode)
	sub, body := decodeInviteRequest(t, req)
	assert.Equal(t, quicwire.TenantBarrierSubInitialAdminInvitation, sub)
	assert.Equal(t, "t-1", body.GetTenantId())
	assert.Equal(t, "owner@example.com", body.GetEmail())
	assert.Equal(t, int64(48*3600), body.GetExpiresInSeconds())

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

func TestQUICAdapterInitialAdminInvitation_DefaultExpiry(t *testing.T) {
	srv := &fakeQUICInviteServer{}
	srv.answer = okInvite(t, &platformv1.CreateInitialAdminInvitationResponse{
		Invitation: &platformv1.Invitation{Id: 1},
	})
	a := newQUICAdapterAgainstFake(t, srv)

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	require.NoError(t, err)
	_, body := decodeInviteRequest(t, srv.last())
	assert.Equal(t, int64(0), body.GetExpiresInSeconds())
}

func TestQUICAdapterInitialAdminInvitation_Refused(t *testing.T) {
	srv := &fakeQUICInviteServer{answer: func(*quicwire.Request) *quicwire.Response {
		return &quicwire.Response{Status: quicwire.StatusPermissionDenied, Payload: []byte("system tenant only")}
	}}
	a := newQUICAdapterAgainstFake(t, srv)

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var refused ErrQUICStatus
	require.True(t, errors.As(err, &refused))
	assert.Equal(t, "CreateInitialAdminInvitation", refused.Operation)
	assert.Equal(t, quicwire.StatusPermissionDenied, refused.Status)
}

func TestQUICAdapterInitialAdminInvitation_NoInvitation(t *testing.T) {
	srv := &fakeQUICInviteServer{}
	srv.answer = okInvite(t, &platformv1.CreateInitialAdminInvitationResponse{})
	a := newQUICAdapterAgainstFake(t, srv)

	_, err := a.CreateInitialAdminInvitation(context.Background(), "t-1",
		InitialAdminInvitationOptions{Email: "owner@example.com"})
	var failed ErrQUICRequestFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, "CreateInitialAdminInvitation", failed.Operation)
}
