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
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdktenant "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tenant"
)

// inviteOwnerOptions holds the flags of `platformctl tenant invite-owner`.
// ErrNoOwnerInvitation is the cause of an invite-owner failure whose
// successful answer carried no invitation or no token.
var ErrNoOwnerInvitation = errors.New("the server answered with no owner invitation token")

type inviteOwnerOptions struct {
	Tenant    string
	Email     string
	ExpiresIn time.Duration
}

// NewInviteOwnerCommand creates the tenant invite-owner subcommand, the CLI
// caller of the owner-invitation path (TenantService.CreateInitialAdminInvitation).
//
// The CLI adds no authorization check of its own and removes none: the
// server admits the call only from the system tenant with tenant:write.
func NewInviteOwnerCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := &inviteOwnerOptions{}

	cmd := &cobra.Command{
		Use:   "invite-owner <tenant-name>",
		Short: "Invite the first owner of a tenant",
		Long: `Create an owner invitation for a tenant (system tenant administrators only).

The invited user, on accepting, becomes the tenant's owner. The server refuses
the call unless the caller belongs to the system tenant and holds tenant:write.
The invitation's token is printed once: hand it to the invited user.

Examples:
  # Invite the owner of a tenant
  platformctl tenant invite-owner my-tenant --email owner@example.com

  # Invite with a 48-hour expiry, output as JSON
  platformctl tenant invite-owner my-tenant --email owner@example.com --expires-in 48h -o json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Tenant = args[0]
			return runTenantInviteOwner(getFlags(), opts)
		},
	}

	cmd.Flags().StringVar(&opts.Email, "email", "", "Email address of the invited owner (required)")
	cmd.Flags().DurationVar(&opts.ExpiresIn, "expires-in", 0, "Invitation lifetime, e.g. 72h (0 keeps the service default)")
	_ = cmd.MarkFlagRequired("email")

	return cmd
}

// runTenantInviteOwner resolves the tenant by name and asks the server for an
// owner invitation. Option errors are returned before a connection opens.
func runTenantInviteOwner(flags *cli.CommonFlags, opts *inviteOwnerOptions) error {
	if opts.Tenant == "" {
		return errors.New("a tenant name is required")
	}
	if opts.Email == "" {
		return errors.New("--email is required")
	}
	if opts.ExpiresIn < 0 {
		return fmt.Errorf("--expires-in must not be negative, got %s", opts.ExpiresIn)
	}
	if opts.ExpiresIn > 0 && opts.ExpiresIn < time.Second {
		// The request carries whole seconds; a sub-second value would
		// truncate to 0, which means the service default.
		return fmt.Errorf("--expires-in must be 0 (service default) or at least 1s, got %s", opts.ExpiresIn)
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	grpcClient := base.Client().Tenant()
	tenantClient := sdktenant.NewClientFromGRPC(grpcClient)

	ctx := context.Background()

	t, err := tenantClient.GetByNameDomain(ctx, opts.Tenant)
	if err != nil {
		return lookupError("invite-owner", opts.Tenant, err)
	}

	resp, err := grpcClient.CreateInitialAdminInvitation(ctx, &platformv1.CreateInitialAdminInvitationRequest{
		TenantId:         t.ID,
		Email:            opts.Email,
		ExpiresInSeconds: int64(opts.ExpiresIn / time.Second),
	})
	if err != nil {
		return ErrOperationFailed{
			Operation: "invite-owner",
			TenantID:  t.ID,
			Err:       err,
		}
	}
	// A success with no invitation or no token leaves nothing to deliver:
	// fail rather than print an empty credential, and never mint again.
	inv := resp.GetInvitation()
	if inv == nil || inv.GetToken() == "" {
		return ErrOperationFailed{
			Operation: "invite-owner",
			TenantID:  t.ID,
			Err:       ErrNoOwnerInvitation,
		}
	}

	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(toInvitationDetail(inv))

	case cli.OutputFormatTable:
		printer.PrintSuccess(fmt.Sprintf("Owner invitation created for tenant %s", opts.Tenant))
		printInvitationDetails(printer, inv)
		return nil

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}
