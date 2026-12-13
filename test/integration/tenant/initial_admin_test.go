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
// IAM user to record as the inviter. The system admin is the system tenant's
// IAM user (docs/plans/301.md question 5): its certificate subject resolves
// by username. The local operator on the Unix socket is admitted with no
// identity, so it has no user to record and is refused (fail closed).
var noInviterRefusals = []string{
	"no user id to record as the inviter",
	"not a stored IAM user to record as the inviter",
}

// unixLeg is the Unix-socket adapter's Name, the only leg refused as
// identity-less.
const unixLeg = "Unix"

// requireNoInviterRefusal asserts the Unix-socket leg, whose caller has no
// identity, is refused with the no-inviter FailedPrecondition: the gRPC code
// first (ErrUnixRPCFailed unwraps to the status), then the reason. Every other
// leg, and TestTenantCLI_InviteOwner, resolves the admin's IAM user and must
// succeed.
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

// requireOwnerInvitation asserts inv is a pending owner invitation for
// tenantID and email that expires about expiresIn from now.
func requireOwnerInvitation(t *testing.T, inv *InvitationData, tenantID, email string, expiresIn time.Duration) {
	t.Helper()

	require.NotNil(t, inv)
	assert.NotZero(t, inv.ID, "invitation id")
	assert.NotEmpty(t, inv.Token, "the invitation carries its token once")
	assert.Equal(t, tenantID, inv.TenantID)
	assert.Equal(t, email, inv.Email)
	assert.NotEmpty(t, inv.Role)
	assert.Contains(t, strings.ToLower(inv.Status), "pending")
	assert.NotZero(t, inv.InvitedByID, "the inviter is recorded")
	if expiresIn > 0 {
		assert.WithinDuration(t, time.Now().Add(expiresIn), inv.ExpiresAt, 5*time.Minute, "expires_at follows --expires-in")
	}
}

// TestTenantCLI_InviteOwner drives `platformctl tenant invite-owner` as the
// suite's system admin against the real daemon.
func TestTenantCLI_InviteOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), initialAdminTimeout)
	defer cancel()

	// Over gRPC with the admin credential, whose subject resolves to the
	// system tenant's admin IAM user: the local context's Unix-socket caller
	// has no identity and is refused (question 5).
	cli := NewCLIAdapterOverGRPC()
	require.NoError(t, cli.Setup(ctx), "CLI setup")
	t.Cleanup(func() { _ = cli.Teardown(context.Background()) })

	tenant := createInviteTarget(t, ctx, cli, "invite-owner")
	email := ownerEmail("owner")

	inv, err := cli.CreateInitialAdminInvitation(ctx, tenant.ID, InitialAdminInvitationOptions{
		Email:     email,
		ExpiresIn: 48 * time.Hour,
	})
	require.NoError(t, err, "tenant invite-owner")
	requireOwnerInvitation(t, inv, tenant.ID, email, 48*time.Hour)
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

// TestTenantInviteOwner_MultiProtocol creates an owner invitation through
// every transport and asserts each returns the same invitation shape.
func TestTenantInviteOwner_MultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*initialAdminTimeout)
	defer cancel()

	adapters := []TenantCommands{
		NewCLIAdapterOverGRPC(),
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

			tenant := createInviteTarget(t, ctx, adapter, "invite-"+strings.ToLower(adapter.Name()))
			email := ownerEmail("owner-" + strings.ToLower(adapter.Name()))

			inv, err := adapter.CreateInitialAdminInvitation(ctx, tenant.ID, InitialAdminInvitationOptions{
				Email:     email,
				ExpiresIn: 24 * time.Hour,
			})
			if adapter.Name() == unixLeg {
				requireNoInviterRefusal(t, adapter.Name(), err)
			} else {
				require.NoError(t, err, "%s: CreateInitialAdminInvitation", adapter.Name())
				requireOwnerInvitation(t, inv, tenant.ID, email, 24*time.Hour)
			}

			// A fresh tenant with no owner and no pending invitation, so the
			// only thing wrong with the request is the missing email.
			bare := createInviteTarget(t, ctx, adapter, "noemail-"+strings.ToLower(adapter.Name()))
			_, err = adapter.CreateInitialAdminInvitation(ctx, bare.ID, InitialAdminInvitationOptions{})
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
