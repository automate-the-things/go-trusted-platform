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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/socktest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// inviteOwnerServer is the in-process tenant service with the
// owner-invitation RPC: it records every request and answers with an
// invitation built from it, or with refuse when that is set.
type inviteOwnerServer struct {
	*inProcTenantServer
	invMu  sync.Mutex
	reqs   []*platformv1.CreateInitialAdminInvitationRequest
	refuse error
	// lookupFail, when set, is the answer GetTenantByName gives every call.
	lookupFail error
	// lookupAnswer, when set, is the success GetTenantByName gives.
	lookupAnswer *platformv1.GetTenantByNameResponse
	// answer, when set, is the success CreateInitialAdminInvitation gives.
	answer *platformv1.CreateInitialAdminInvitationResponse
}

func (s *inviteOwnerServer) GetTenantByName(ctx context.Context, r *platformv1.GetTenantByNameRequest) (*platformv1.GetTenantByNameResponse, error) {
	if s.lookupFail != nil {
		return nil, s.lookupFail
	}
	if s.lookupAnswer != nil {
		return s.lookupAnswer, nil
	}
	return s.inProcTenantServer.GetTenantByName(ctx, r)
}

func (s *inviteOwnerServer) CreateInitialAdminInvitation(_ context.Context, r *platformv1.CreateInitialAdminInvitationRequest) (*platformv1.CreateInitialAdminInvitationResponse, error) {
	s.invMu.Lock()
	defer s.invMu.Unlock()
	s.reqs = append(s.reqs, r)
	if s.refuse != nil {
		return nil, s.refuse
	}
	if s.answer != nil {
		return s.answer, nil
	}
	return &platformv1.CreateInitialAdminInvitationResponse{Invitation: testInvitation(r.GetTenantId(), r.GetEmail())}, nil
}

func (s *inviteOwnerServer) requests() []*platformv1.CreateInitialAdminInvitationRequest {
	s.invMu.Lock()
	defer s.invMu.Unlock()
	return append([]*platformv1.CreateInitialAdminInvitationRequest(nil), s.reqs...)
}

var (
	testInvCreated = time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC)
	testInvExpires = testInvCreated.Add(72 * time.Hour)
)

func testInvitation(tenantID, email string) *platformv1.Invitation {
	return &platformv1.Invitation{
		Id:          42,
		Token:       "tok-abc",
		TenantId:    tenantID,
		Email:       email,
		Role:        "tenant-owner",
		Status:      platformv1.InvitationStatus_INVITATION_STATUS_PENDING,
		ExpiresAt:   timestamppb.New(testInvExpires),
		CreatedAt:   timestamppb.New(testInvCreated),
		InvitedById: 7,
	}
}

func startInviteOwnerServer(t *testing.T) (*inviteOwnerServer, func(cli.OutputFormat) *cli.CommonFlags) {
	t.Helper()
	sock := filepath.Join(socktest.Dir(t), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	srv := &inviteOwnerServer{inProcTenantServer: &inProcTenantServer{tenants: map[string]*platformv1.Tenant{
		"t-acme": {Id: "t-acme", Name: "acme"},
	}}}
	gs := grpc.NewServer()
	platformv1.RegisterTenantServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	flags := func(format cli.OutputFormat) *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: format,
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
			},
		}
	}
	return srv, flags
}

func TestInviteOwnerCommand_RequiresTenantAndEmail(t *testing.T) {
	dialled := false
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
			GetContext: func() (*cli.Context, error) {
				dialled = true
				return nil, errors.New("no context")
			},
		}
	}

	cmd := NewInviteOwnerCommand(getFlags)
	assert.Equal(t, "invite-owner", cmd.Name())
	require.NotNil(t, cmd.Flags().Lookup("email"))
	require.NotNil(t, cmd.Flags().Lookup("expires-in"))

	// No tenant argument.
	cmd.SetArgs([]string{"--email", "owner@example.com"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	assert.Error(t, cmd.Execute())

	// No --email: refused before any connection opens.
	cmd = NewInviteOwnerCommand(getFlags)
	cmd.SetArgs([]string{"acme"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "email")
	assert.False(t, dialled, "a missing --email must fail before a connection opens")

	// The verb is on the tenant command.
	parent := NewCommand(getFlags)
	sub, _, err := parent.Find([]string{"invite-owner"})
	require.NoError(t, err)
	assert.Equal(t, "invite-owner", sub.Name())
}

// TestRunTenantInviteOwner_RefusesEmailRegistrationRejects asserts the verb
// refuses an address that registration would reject, with the validator
// registration uses (platformservice.ValidateEmail), before a connection
// opens; an address registration accepts reaches the server (Codex finding g).
func TestRunTenantInviteOwner_RefusesEmailRegistrationRejects(t *testing.T) {
	dialled := false
	noDial := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
		GetContext: func() (*cli.Context, error) {
			dialled = true
			return nil, errors.New("no context")
		},
	}
	for _, email := range []string{"not-an-email", "owner@localhost", "owner@example.c", "own er@example.com", "owner@@example.com"} {
		t.Run(email, func(t *testing.T) {
			require.Error(t, platformservice.ValidateEmail(email), "registration rejects %q", email)
			dialled = false
			err := runTenantInviteOwner(noDial, &inviteOwnerOptions{Tenant: "acme", Email: email})
			var invalid platformservice.ErrInvalidEmail
			require.True(t, errors.As(err, &invalid), "got %v", err)
			assert.Equal(t, email, invalid.Email)
			assert.False(t, dialled, "an address registration rejects must fail before a connection opens")
		})
	}

	srv, flags := startInviteOwnerServer(t)
	const accepted = "Owner.Name+tag@sub.example.co"
	require.NoError(t, platformservice.ValidateEmail(accepted))
	require.NoError(t, runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{Tenant: "acme", Email: accepted}))
	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, accepted, reqs[0].GetEmail())
}

func TestRunTenantInviteOwner_SendsRequest(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)

	require.NoError(t, runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant: "acme",
		Email:  "owner@example.com",
	}))

	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "t-acme", reqs[0].GetTenantId(), "the tenant name resolves to its id")
	assert.Equal(t, "owner@example.com", reqs[0].GetEmail())
	assert.Zero(t, reqs[0].GetExpiresInSeconds(), "no --expires-in keeps the service default")
}

func TestRunTenantInviteOwner_UnknownTenant(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)

	err := runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant: "nope",
		Email:  "owner@example.com",
	})
	var nf ErrTenantNotFound
	require.True(t, errors.As(err, &nf), "got %v", err)
	assert.Empty(t, srv.requests())
}

// TestRunTenantInviteOwner_LookupFailureNotNotFound asserts a tenant lookup
// that fails with anything but NotFound is reported as a failed operation
// carrying the cause, not as an unknown tenant.
func TestRunTenantInviteOwner_LookupFailureNotNotFound(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)
	srv.lookupFail = status.Error(codes.Unavailable, "store offline")

	err := runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant: "acme",
		Email:  "owner@example.com",
	})
	require.Error(t, err)
	var nf ErrTenantNotFound
	assert.False(t, errors.As(err, &nf), "a non-NotFound lookup error is not an unknown tenant: %v", err)
	var opErr ErrOperationFailed
	require.True(t, errors.As(err, &opErr), "got %v", err)
	assert.Equal(t, "invite-owner", opErr.Operation)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Empty(t, srv.requests())
}

// TestRunTenantInviteOwner_LookupNotFound asserts a NotFound lookup answer is
// reported as an unknown tenant.
func TestRunTenantInviteOwner_LookupNotFound(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)
	srv.lookupFail = status.Error(codes.NotFound, "tenant not found")

	// The by-name route answers NotFound for a tenant the list holds (the
	// daemon REST listener): the tenant list resolves it.
	require.NoError(t, runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant: "acme",
		Email:  "owner@example.com",
	}))
	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "t-acme", reqs[0].GetTenantId())

	// A name neither the lookup nor the list knows is an unknown tenant.
	err := runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant: "nope",
		Email:  "owner@example.com",
	})
	var nf ErrTenantNotFound
	require.True(t, errors.As(err, &nf), "got %v", err)
	assert.Len(t, srv.requests(), 1)
}


// TestRunTenantInviteOwner_ResolvesTenantByID: slice 1 takes an id or a
// name. After a by-name miss the list fallback matches the id too, so an
// existing tenant's id (distinct from its name) resolves to it (#3359).
func TestRunTenantInviteOwner_ResolvesTenantByID(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)
	srv.lookupFail = status.Error(codes.NotFound, "tenant not found")

	require.NoError(t, runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant: "t-acme",
		Email:  "owner@example.com",
	}))
	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "t-acme", reqs[0].GetTenantId(), "the tenant id resolves to itself")
}

// TestRunTenantInviteOwner_EmptyLookupFails: a by-name lookup that succeeds
// with no tenant fails the command; it neither panics nor mints with an
// empty id.
func TestRunTenantInviteOwner_EmptyLookupFails(t *testing.T) {
	for name, answer := range map[string]*platformv1.GetTenantByNameResponse{
		"no tenant": {},
		"no id":     {Tenant: &platformv1.Tenant{Name: "acme"}},
	} {
		srv, flags := startInviteOwnerServer(t)
		srv.lookupAnswer = answer
		err := runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{Tenant: "acme", Email: "owner@example.com"})
		var opErr ErrOperationFailed
		require.True(t, errors.As(err, &opErr), "%s: got %v", name, err)
		assert.ErrorIs(t, err, errEmptyTenantLookup, name)
		assert.Empty(t, srv.requests(), name)
	}
}

// failingWriter refuses every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

// TestRunTenantInviteOwner_UndeliveredTokenFails: when the invitation cannot
// be written, every format fails the command instead of reporting success.
func TestRunTenantInviteOwner_UndeliveredTokenFails(t *testing.T) {
	saved := inviteOwnerOut
	t.Cleanup(func() { inviteOwnerOut = saved })
	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
		_, flags := startInviteOwnerServer(t)
		inviteOwnerOut = failingWriter{}
		err := runTenantInviteOwner(flags(format), &inviteOwnerOptions{Tenant: "acme", Email: "owner@example.com"})
		var opErr ErrOperationFailed
		require.True(t, errors.As(err, &opErr), "%s: got %v", format, err)
		assert.Contains(t, err.Error(), "token could not be written", format)
	}
	// The table writes the token before the success line.
	var buf bytes.Buffer
	inviteOwnerOut = &buf
	_, flags := startInviteOwnerServer(t)
	require.NoError(t, runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{Tenant: "acme", Email: "owner@example.com"}))
	out := buf.String()
	require.Contains(t, out, "Token: tok-abc")
	require.Contains(t, out, "[SUCCESS]")
	assert.Less(t, strings.Index(out, "Token: tok-abc"), strings.Index(out, "[SUCCESS]"))
}

func TestRunTenantInviteOwner_ExpiresInSeconds(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)

	require.NoError(t, runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant:    "acme",
		Email:     "owner@example.com",
		ExpiresIn: 48 * time.Hour,
	}))
	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, int64(48*3600), reqs[0].GetExpiresInSeconds())

	err := runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant:    "acme",
		Email:     "owner@example.com",
		ExpiresIn: -time.Hour,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expires-in")
	assert.Len(t, srv.requests(), 1, "a negative --expires-in is refused before the call")
}

// TestRunTenantInviteOwner_SubSecondExpiresInRefused asserts a positive
// --expires-in under one second, which would truncate to 0 seconds and so mean
// the service default, is refused before the call.
func TestRunTenantInviteOwner_SubSecondExpiresInRefused(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)

	err := runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant:    "acme",
		Email:     "owner@example.com",
		ExpiresIn: 500 * time.Millisecond,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expires-in")
	assert.Empty(t, srv.requests(), "a sub-second --expires-in is refused before the call")
}

func TestRunTenantInviteOwner_ServerRefusalSurfaced(t *testing.T) {
	srv, flags := startInviteOwnerServer(t)
	srv.invMu.Lock()
	srv.refuse = status.Error(codes.PermissionDenied, "only the system tenant may invite an owner")
	srv.invMu.Unlock()

	err := runTenantInviteOwner(flags(cli.OutputFormatTable), &inviteOwnerOptions{
		Tenant: "acme",
		Email:  "owner@example.com",
	})
	var opErr ErrOperationFailed
	require.True(t, errors.As(err, &opErr), "got %v", err)
	assert.Equal(t, "invite-owner", opErr.Operation)
	assert.Equal(t, "t-acme", opErr.TenantID)
	assert.Contains(t, err.Error(), "only the system tenant may invite an owner")
}

func TestInviteOwner_OutputFormats(t *testing.T) {
	inv := testInvitation("t-acme", "owner@example.com")

	d := toInvitationDetail(inv)
	assert.Equal(t, uint64(42), d.ID)
	assert.Equal(t, "tok-abc", d.Token)
	assert.Equal(t, "t-acme", d.TenantID)
	assert.Equal(t, "owner@example.com", d.Email)
	assert.Equal(t, "tenant-owner", d.Role)
	assert.Equal(t, inv.GetStatus().String(), d.Status)
	assert.Equal(t, testInvExpires.Format(time.RFC3339), d.ExpiresAt)
	assert.Equal(t, testInvCreated.Format(time.RFC3339), d.CreatedAt)
	assert.Equal(t, uint64(7), d.InvitedByID)

	var buf bytes.Buffer
	require.NoError(t, cli.NewPrinterWithWriter(cli.OutputFormatJSON, true, &buf).Print(d))
	var got map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
	for _, k := range []string{"id", "token", "tenant_id", "email", "role", "status", "expires_at", "created_at", "invited_by_id"} {
		assert.Contains(t, got, k)
	}
	assert.Equal(t, "tok-abc", got["token"])

	buf.Reset()
	require.NoError(t, cli.NewPrinterWithWriter(cli.OutputFormatYAML, true, &buf).Print(d))
	assert.Contains(t, buf.String(), "token: tok-abc")

	buf.Reset()
	require.NoError(t, printInvitationDetails(&buf, inv))
	table := buf.String()
	for _, want := range []string{"tok-abc", "t-acme", "owner@example.com", "tenant-owner", testInvExpires.Format(time.RFC3339)} {
		assert.True(t, strings.Contains(table, want), "table lacks %q:\n%s", want, table)
	}
	// The table carries the inviter and every timestamp, field for field.
	updated := testInvCreated.Add(time.Hour)
	accepted := testInvCreated.Add(2 * time.Hour)
	full := testInvitation("t-acme", "owner@example.com")
	full.UpdatedAt = timestamppb.New(updated)
	full.AcceptedAt = timestamppb.New(accepted)
	buf.Reset()
	require.NoError(t, printInvitationDetails(&buf, full))
	table = buf.String()
	for _, row := range [][2]string{
		{"Invited By ID", "7"},
		{"Updated At", updated.Format(time.RFC3339)},
		{"Accepted At", accepted.Format(time.RFC3339)},
	} {
		assert.Regexp(t, row[0]+`:?\s+`+row[1], table, "table row %s", row[0])
	}
	// A pending invitation not yet updated or accepted shows N/A there.
	assert.Regexp(t, `Accepted At:?\s+N/A`, buf2Table(t, inv))

	// A nil invitation in the response prints nothing rather than panicking.
	assert.Equal(t, invitationDetail{}, toInvitationDetail(nil))

	// Every format runs end to end against the server.
	_, flags := startInviteOwnerServer(t)
	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
		require.NoError(t, runTenantInviteOwner(flags(format), &inviteOwnerOptions{Tenant: "acme", Email: "owner@example.com"}), format)
	}
}

// buf2Table renders inv as the invite-owner table.
func buf2Table(t *testing.T, inv *platformv1.Invitation) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, printInvitationDetails(&buf, inv))
	return buf.String()
}

// TestRunTenantInviteOwner_NoInvitationFails asserts a successful answer
// with no invitation, or an invitation with no token, ends the verb with an
// operation error in every format, after one mint and no retry.
func TestRunTenantInviteOwner_NoInvitationFails(t *testing.T) {
	noToken := testInvitation("t-acme", "owner@example.com")
	noToken.Token = ""
	for name, answer := range map[string]*platformv1.CreateInitialAdminInvitationResponse{
		"no invitation": {},
		"no token":      {Invitation: noToken},
	} {
		for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
			srv, flags := startInviteOwnerServer(t)
			srv.invMu.Lock()
			srv.answer = answer
			srv.invMu.Unlock()

			err := runTenantInviteOwner(flags(format), &inviteOwnerOptions{Tenant: "acme", Email: "owner@example.com"})
			var opErr ErrOperationFailed
			require.True(t, errors.As(err, &opErr), "%s/%s: got %v", name, format, err)
			assert.ErrorIs(t, err, errNoOwnerInvitation, "%s/%s", name, format)
			assert.Len(t, srv.requests(), 1, "%s/%s: one mint, no retry", name, format)
		}
	}
}

// TestInviteOwner_ExportsOnlyTheCommand: the invite-owner verb exports its
// constructor and nothing else; the invitation's output shape, its
// formatting and its errors stay inside the package.
func TestInviteOwner_ExportsOnlyTheCommand(t *testing.T) {
	fset := token.NewFileSet()
	for file, allowed := range map[string]map[string]bool{
		"invite_owner.go": {"NewInviteOwnerCommand": true},
		"helpers.go":      nil,
	} {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range f.Decls {
			var names []string
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					names = append(names, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch sp := spec.(type) {
					case *ast.TypeSpec:
						names = append(names, sp.Name.Name)
					case *ast.ValueSpec:
						for _, n := range sp.Names {
							names = append(names, n.Name)
						}
					}
				}
			}
			for _, n := range names {
				if !ast.IsExported(n) || allowed[n] {
					continue
				}
				if file == "helpers.go" && !strings.Contains(n, "Invitation") {
					continue // the tenant helpers predate the verb
				}
				t.Errorf("%s exports %s", file, n)
			}
		}
	}
}
