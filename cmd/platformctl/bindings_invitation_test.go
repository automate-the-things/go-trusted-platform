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
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// getInvitationServer records the GetInvitation request and answers with
// resp or err.
type getInvitationServer struct {
	platformv1.UnimplementedInvitationServiceServer
	got  *platformv1.GetInvitationRequest
	resp *platformv1.GetInvitationResponse
	err  error
}

func (s *getInvitationServer) GetInvitation(_ context.Context, req *platformv1.GetInvitationRequest) (*platformv1.GetInvitationResponse, error) {
	s.got = req
	return s.resp, s.err
}

// invitationBindingOver returns an InvitationBinding whose client reaches
// registry through the SDK's embedded transport.
func invitationBindingOver(t *testing.T, registry *embedded.ServiceRegistry) *InvitationBinding {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(registry),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	conn.SetClient(&cl)
	return NewInvitationBinding(logger, conn)
}

// GetInvitation asks the invitation service for the id and returns the
// invitation as the camelCase object the view renders.
func TestInvitationBinding_GetInvitationReturnsTheInvitation(t *testing.T) {
	server := &getInvitationServer{resp: &platformv1.GetInvitationResponse{
		Invitation: &platformv1.Invitation{
			Id:       7,
			TenantId: "acme",
			Email:    "ada@example.com",
			Role:     "operator",
			Status:   platformv1.InvitationStatus_INVITATION_STATUS_PENDING,
		},
	}}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	result, err := binding.GetInvitation("7")
	if err != nil {
		t.Fatalf("GetInvitation: %v", err)
	}
	if server.got.GetInvitationId() != 7 {
		t.Fatalf("request = %v, want invitation 7", server.got)
	}
	inv, ok := result["invitation"].(map[string]interface{})
	if !ok {
		t.Fatalf("result = %v, want an invitation object", result)
	}
	if inv["email"] != "ada@example.com" || inv["role"] != "operator" || inv["tenantId"] != "acme" ||
		inv["status"] != "INVITATION_STATUS_PENDING" {
		t.Fatalf("invitation = %v, want ada@example.com, operator, acme, pending", inv)
	}
}

// An invitation id is a 64-bit hash. The id the window shows reaches the
// service unchanged, though a JavaScript number cannot hold it; a small id
// may still arrive as a number.
func TestInvitationBinding_IDsKeepAll64Bits(t *testing.T) {
	cases := []struct {
		arg  string // the argument as the frontend encodes it
		want uint64
	}{
		{arg: `"18446744073709551557"`, want: 18446744073709551557},
		{arg: `"9007199254740993"`, want: 9007199254740993},
		{arg: `42`, want: 42},
	}
	for _, c := range cases {
		var id json.Number
		if err := json.Unmarshal([]byte(c.arg), &id); err != nil {
			t.Fatalf("Unmarshal(%s): %v", c.arg, err)
		}

		get := &getInvitationServer{resp: &platformv1.GetInvitationResponse{Invitation: &platformv1.Invitation{Id: c.want}}}
		binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: get})
		result, err := binding.GetInvitation(id)
		if err != nil {
			t.Fatalf("GetInvitation(%s): %v", c.arg, err)
		}
		if got := get.got.GetInvitationId(); got != c.want {
			t.Errorf("GetInvitation(%s) asked for %d, want %d", c.arg, got, c.want)
		}
		inv, ok := result["invitation"].(map[string]interface{})
		if !ok {
			t.Fatalf("result = %v, want an invitation object", result)
		}
		if shown, ok := inv["id"].(string); !ok || shown != strconv.FormatUint(c.want, 10) {
			t.Errorf("shown id = %v, want the string %d", inv["id"], c.want)
		}

		accept := &acceptInvitationServer{resp: &platformv1.AcceptInvitationResponse{}}
		binding = invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: accept})
		if _, err := binding.AcceptInvitation("tok-123", id); err != nil {
			t.Fatalf("AcceptInvitation(%s): %v", c.arg, err)
		}
		if got := accept.got.GetUserId(); got != c.want {
			t.Errorf("AcceptInvitation(%s) named user %d, want %d", c.arg, got, c.want)
		}
	}
}

// An id outside 64 bits, or no whole number, is refused without a call.
func TestInvitationBinding_GetInvitationRefusesAnIDThatIsNo64BitNumber(t *testing.T) {
	server := &getInvitationServer{}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	for _, id := range []json.Number{"", "-1", "1.5", "18446744073709551616"} {
		_, err := binding.GetInvitation(id)
		var invalid *InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "invitationId" {
			t.Errorf("GetInvitation(%q) err = %v, want InvalidInputError{invitationId}", id, err)
		}
	}
	if server.got != nil {
		t.Fatalf("request = %v, want no call", server.got)
	}
}

// A refusal reaches the GUI with its gRPC status intact.
func TestInvitationBinding_GetInvitationReturnsTheRefusal(t *testing.T) {
	server := &getInvitationServer{err: status.Error(codes.NotFound, "invitation not found")}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	result, err := binding.GetInvitation("9")
	if result != nil {
		t.Fatalf("result = %v, want nil", result)
	}
	if status.Code(err) != codes.NotFound {
		t.Fatalf("err = %v, want NotFound", err)
	}
}

// Id zero names no invitation: the binding refuses it without a call.
func TestInvitationBinding_GetInvitationRefusesIDZero(t *testing.T) {
	server := &getInvitationServer{}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	_, err := binding.GetInvitation("0")
	var invalid *InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "invitationId" {
		t.Fatalf("err = %v, want InvalidInputError{invitationId}", err)
	}
	if server.got != nil {
		t.Fatalf("request = %v, want no call", server.got)
	}
}

// A client that has been closed serves no services: Invitation() is nil,
// and the binding refuses instead of dereferencing it.
func TestInvitationBinding_GetInvitationNeedsTheInvitationService(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	conn.SetClient(&cl)
	binding := NewInvitationBinding(logger, conn)

	_, err = binding.GetInvitation("7")
	var unavailable *ServiceUnavailableError
	if !errors.As(err, &unavailable) || unavailable.Service != "Invitation" {
		t.Fatalf("err = %v, want ServiceUnavailableError{Invitation}", err)
	}
}

func TestInvitationBinding_GetInvitationNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewInvitationBinding(logger, NewConnectionBinding(logger))

	_, err := binding.GetInvitation("7")
	var notConnected *NotConnectedError
	if !errors.As(err, &notConnected) {
		t.Fatalf("err = %v, want NotConnectedError", err)
	}
}

// The desktop window exposes the invitation binding to its frontend,
// sharing the window's connection.
func TestNewGUIBindings_ExposesTheInvitationBinding(t *testing.T) {
	conn, bindings := newGUIBindings(slog.New(slog.NewTextHandler(io.Discard, nil)))

	var inv *InvitationBinding
	for _, b := range bindings {
		if found, ok := b.(*InvitationBinding); ok {
			inv = found
		}
	}
	if inv == nil {
		t.Fatalf("bindings = %T, want an *InvitationBinding among them", bindings)
	}
	if inv.conn != conn {
		t.Fatal("the invitation binding does not share the window's connection")
	}
}

// getInvitationByTokenServer answers GetInvitationByToken with a canned
// response and records the request.
type getInvitationByTokenServer struct {
	platformv1.UnimplementedInvitationServiceServer
	got  *platformv1.GetInvitationByTokenRequest
	resp *platformv1.GetInvitationResponse
	err  error
}

func (s *getInvitationByTokenServer) GetInvitationByToken(_ context.Context, req *platformv1.GetInvitationByTokenRequest) (*platformv1.GetInvitationResponse, error) {
	s.got = req
	return s.resp, s.err
}

// GetInvitationByToken asks the invitation service for the token and returns
// the invitation it names.
func TestInvitationBinding_GetInvitationByTokenReturnsTheInvitation(t *testing.T) {
	server := &getInvitationByTokenServer{resp: &platformv1.GetInvitationResponse{
		Invitation: &platformv1.Invitation{
			Id:     7,
			Email:  "ada@example.com",
			Role:   "operator",
			Status: platformv1.InvitationStatus_INVITATION_STATUS_ACCEPTED,
		},
	}}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	result, err := binding.GetInvitationByToken("  tok-123  ")
	if err != nil {
		t.Fatalf("GetInvitationByToken: %v", err)
	}
	if server.got.GetToken() != "tok-123" {
		t.Fatalf("request = %v, want token tok-123", server.got)
	}
	inv, ok := result["invitation"].(map[string]interface{})
	if !ok {
		t.Fatalf("result = %v, want an invitation object", result)
	}
	if inv["email"] != "ada@example.com" || inv["status"] != "INVITATION_STATUS_ACCEPTED" {
		t.Fatalf("invitation = %v, want ada@example.com, accepted", inv)
	}
}

func TestInvitationBinding_GetInvitationByTokenReturnsTheRefusal(t *testing.T) {
	server := &getInvitationByTokenServer{err: status.Error(codes.NotFound, "invitation not found")}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	result, err := binding.GetInvitationByToken("tok-unknown")
	if result != nil {
		t.Fatalf("result = %v, want nil", result)
	}
	if status.Code(err) != codes.NotFound {
		t.Fatalf("err = %v, want NotFound", err)
	}
}

func TestInvitationBinding_GetInvitationByTokenRefusesAnEmptyToken(t *testing.T) {
	server := &getInvitationByTokenServer{}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	_, err := binding.GetInvitationByToken("   ")
	var invalid *InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "token" {
		t.Fatalf("err = %v, want InvalidInputError{token}", err)
	}
	if server.got != nil {
		t.Fatalf("request = %v, want no call", server.got)
	}
}

func TestInvitationBinding_GetInvitationByTokenNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewInvitationBinding(logger, NewConnectionBinding(logger))

	_, err := binding.GetInvitationByToken("tok-123")
	var notConnected *NotConnectedError
	if !errors.As(err, &notConnected) {
		t.Fatalf("err = %v, want NotConnectedError", err)
	}
}

// acceptInvitationServer records the AcceptInvitation request it is sent.
type acceptInvitationServer struct {
	platformv1.UnimplementedInvitationServiceServer
	got  *platformv1.AcceptInvitationRequest
	resp *platformv1.AcceptInvitationResponse
	err  error
}

func (s *acceptInvitationServer) AcceptInvitation(_ context.Context, req *platformv1.AcceptInvitationRequest) (*platformv1.AcceptInvitationResponse, error) {
	s.got = req
	return s.resp, s.err
}

// AcceptInvitation sends the trimmed token and the accepting user's id and
// returns the accepted invitation.
func TestInvitationBinding_AcceptInvitationReturnsTheAcceptedInvitation(t *testing.T) {
	server := &acceptInvitationServer{resp: &platformv1.AcceptInvitationResponse{
		Invitation: &platformv1.Invitation{
			Id:     7,
			Email:  "ada@example.com",
			Status: platformv1.InvitationStatus_INVITATION_STATUS_ACCEPTED,
		},
	}}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	result, err := binding.AcceptInvitation("  tok-123  ", "42")
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	if server.got.GetToken() != "tok-123" || server.got.GetUserId() != 42 {
		t.Fatalf("request = %v, want token tok-123, user 42", server.got)
	}
	inv, ok := result["invitation"].(map[string]interface{})
	if !ok {
		t.Fatalf("result = %v, want an invitation object", result)
	}
	if inv["status"] != "INVITATION_STATUS_ACCEPTED" {
		t.Fatalf("invitation = %v, want accepted", inv)
	}
}

func TestInvitationBinding_AcceptInvitationReturnsTheRefusal(t *testing.T) {
	server := &acceptInvitationServer{err: status.Error(codes.FailedPrecondition, "invitation expired")}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	result, err := binding.AcceptInvitation("tok-123", "42")
	if result != nil {
		t.Fatalf("result = %v, want nil", result)
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("err = %v, want FailedPrecondition", err)
	}
}

func TestInvitationBinding_AcceptInvitationRefusesMissingInput(t *testing.T) {
	server := &acceptInvitationServer{}
	binding := invitationBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, Invitation: server})

	cases := []struct {
		token string
		user  json.Number
		field string
	}{
		{token: "   ", user: "42", field: "token"},
		{token: "tok-123", user: "0", field: "userId"},
	}
	for _, c := range cases {
		_, err := binding.AcceptInvitation(c.token, c.user)
		var invalid *InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != c.field {
			t.Fatalf("AcceptInvitation(%q, %s) err = %v, want InvalidInputError{%s}", c.token, c.user, err, c.field)
		}
	}
	if server.got != nil {
		t.Fatalf("request = %v, want no call", server.got)
	}
}

func TestInvitationBinding_AcceptInvitationNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewInvitationBinding(logger, NewConnectionBinding(logger))

	_, err := binding.AcceptInvitation("tok-123", "42")
	var notConnected *NotConnectedError
	if !errors.As(err, &notConnected) {
		t.Fatalf("err = %v, want NotConnectedError", err)
	}
}
