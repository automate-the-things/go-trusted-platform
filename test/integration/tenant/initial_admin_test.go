//go:build integration

// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenant

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// initialAdminTimeout bounds each owner-invitation test.
const initialAdminTimeout = 3 * time.Minute

// noInviterRefusals are the messages resolveCallerUserID
// (pkg/api/daemon/tenant_grpc_server.go) refuses with when the caller has no
// IAM user to record as the inviter (ErrCallerNotSignedIn, docs/plans/301.md
// question 5). The local operator on the Unix socket is admitted with no
// identity, so it has no user to record and is refused (fail closed).
var noInviterRefusals = []string{
	"no user id to record as the inviter",
	"not a stored IAM user to record as the inviter",
}

// requireNoInviterRefusal asserts an identity-less caller is refused with the
// no-inviter FailedPrecondition: the gRPC code first (ErrUnixRPCFailed unwraps
// to the status), then the reason.
func requireNoInviterRefusal(t *testing.T, leg string, err error) {
	t.Helper()
	require.Error(t, err, "%s: an identity-less caller must be refused", leg)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "%s: the no-inviter refusal is FailedPrecondition, got %v", leg, err)
	for _, msg := range noInviterRefusals {
		if strings.Contains(err.Error(), msg) {
			return
		}
	}
	t.Fatalf("%s: want the no-inviter refusal, got %v", leg, err)
}

// ownerEmail returns a unique invitee address for one test.
func ownerEmail(prefix string) string {
	return prefix + "-" + uuid.New().String()[:8] + "@example.com"
}

// createInviteTarget creates a tenant through cmd for the invitation and
// deletes it when the test ends.
func createInviteTarget(t *testing.T, ctx context.Context, cmd TenantCommands, prefix string) *TenantData {
	t.Helper()

	result, err := cmd.CreateTenant(ctx, CreateTenantOptions{
		Name:        GenerateTestTenantName(prefix),
		DisplayName: GenerateTestDisplayName(prefix),
	})
	require.NoError(t, err, "%s: CreateTenant", cmd.Name())
	require.NotNil(t, result)
	require.NotNil(t, result.Tenant)
	require.NotEmpty(t, result.Tenant.ID)

	tenant := result.Tenant
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := cmd.DeleteTenant(cleanupCtx, DeleteTenantOptions{TenantID: tenant.ID}); err != nil {
			t.Logf("Warning: %s: delete tenant %s: %v", cmd.Name(), tenant.ID, err)
		}
	})
	return tenant
}

// TestTenantCLI_InviteOwner_UnknownTenant asserts a tenant name that does not
// exist ends the verb with a non-zero exit.
func TestTenantCLI_InviteOwner_UnknownTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), initialAdminTimeout)
	defer cancel()

	cli := NewCLIAdapter()
	require.NoError(t, cli.Setup(ctx), "CLI setup")
	t.Cleanup(func() { _ = cli.Teardown(context.Background()) })

	name := GenerateTestTenantName("no-such")
	_, err := cli.runCommand(ctx, inviteOwnerArgs(name, InitialAdminInvitationOptions{Email: ownerEmail("owner")})...)

	var failed ErrCLICommandFailed
	require.ErrorAs(t, err, &failed, "invite-owner for an unknown tenant exits non-zero")
	assert.Contains(t, failed.Output, name, "the refusal names the tenant")
}

// TestTenantCLI_InviteOwner_MissingEmail asserts the verb refuses a call with
// no --email before it opens a connection.
func TestTenantCLI_InviteOwner_MissingEmail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), initialAdminTimeout)
	defer cancel()

	cli := NewCLIAdapter()
	require.NoError(t, cli.Setup(ctx), "CLI setup")
	t.Cleanup(func() { _ = cli.Teardown(context.Background()) })

	_, err := cli.runCommand(ctx, "tenant", "invite-owner", GenerateTestTenantName("no-email"))

	var failed ErrCLICommandFailed
	require.ErrorAs(t, err, &failed, "invite-owner without --email exits non-zero")
	assert.Contains(t, failed.Output, "email", "the refusal names the missing flag")
}

// TestTenantInviteOwner_UnixCallerNotSignedIn asserts the local operator on
// the Unix socket, admitted with no identity, is refused an owner invitation
// with the typed sign-in refusal (owner ruling 2040) and no invitation is
// issued.
func TestTenantInviteOwner_UnixCallerNotSignedIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), initialAdminTimeout)
	defer cancel()

	unix := NewUnixAdapter()
	require.NoError(t, unix.Setup(ctx), "Unix setup")
	t.Cleanup(func() { _ = unix.Teardown(context.Background()) })

	tenant := createInviteTarget(t, ctx, unix, "invite-unix")
	_, err := unix.CreateInitialAdminInvitation(ctx, tenant.ID, InitialAdminInvitationOptions{
		Email:     ownerEmail("owner-unix"),
		ExpiresIn: 24 * time.Hour,
	})
	requireNoInviterRefusal(t, unix.Name(), err)
}

// TestTenantInviteOwner_MissingEmail_MultiProtocol asserts every transport
// refuses an owner invitation with no email before it resolves the caller.
// The CLI's own refusal is TestTenantCLI_InviteOwner_MissingEmail.
func TestTenantInviteOwner_MissingEmail_MultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*initialAdminTimeout)
	defer cancel()

	adapters := []TenantCommands{
		NewGRPCAdapter(),
		NewRESTAdapter(),
		NewQUICAdapter(),
		NewMCPAdapter(),
		NewUnixAdapter(),
	}
	for _, adapter := range adapters {
		adapter := adapter
		t.Run(adapter.Name(), func(t *testing.T) {
			require.NoError(t, adapter.Setup(ctx), "%s setup", adapter.Name())
			t.Cleanup(func() {
				if err := adapter.Teardown(context.Background()); err != nil {
					t.Logf("Warning: teardown error for %s: %v", adapter.Name(), err)
				}
			})

			// A fresh tenant with no owner and no pending invitation, so the
			// only thing wrong with the request is the missing email.
			bare := createInviteTarget(t, ctx, adapter, "noemail-"+strings.ToLower(adapter.Name()))
			_, err := adapter.CreateInitialAdminInvitation(ctx, bare.ID, InitialAdminInvitationOptions{})
			requireMissingEmailRefusal(t, adapter.Name(), err)
		})
	}
}

// requireMissingEmailRefusal asserts err is the server's invalid-argument
// refusal of a request with no email: on legs that carry a gRPC status the
// code is InvalidArgument, and on every leg the message names the email.
// gRPC and Unix wrap errNoInvitation; QUIC and MCP carry only its message,
// so an empty answer is ruled out in both forms.
func requireMissingEmailRefusal(t *testing.T, leg string, err error) {
	t.Helper()
	require.Error(t, err, "%s: an invitation with no email is refused", leg)
	require.False(t, errors.Is(err, errNoInvitation), "%s: the refusal comes from the server, not an empty answer", leg)
	require.NotContains(t, err.Error(), errNoInvitation.Error(), "%s: the refusal comes from the server, not an empty answer", leg)
	if code := status.Code(err); code != codes.Unknown {
		require.Equal(t, codes.InvalidArgument, code, "%s: %v", leg, err)
	}
	require.Contains(t, strings.ToLower(err.Error()), "email is required", "%s: the refusal names the missing email: %v", leg, err)
}
