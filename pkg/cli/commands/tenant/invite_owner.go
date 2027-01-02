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
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdktenant "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tenant"
)

// errNoOwnerInvitation is the cause of an invite-owner failure whose
// successful answer carried no invitation or no token.
var errNoOwnerInvitation = errors.New("the server answered with no owner invitation token")

// errEmptyTenantLookup is the cause of an invite-owner failure whose tenant
// lookup succeeded with no tenant or a tenant without an id.
var errEmptyTenantLookup = errors.New("the server answered the tenant lookup with no tenant id")

// inviteOwnerOut is where invite-owner writes the invitation; tests swap it.
var inviteOwnerOut io.Writer = os.Stdout

// tenantListPage is the page size of the by-list tenant lookup.
const tenantListPage int32 = 100

// inviteOwnerOptions holds the flags of `platformctl tenant invite-owner`.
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
	// The address is checked with the validator registration uses, so an
	// address registration would reject is refused here, before a
	// connection opens; the server applies the same check.
	if err := platformservice.ValidateEmail(opts.Email); err != nil {
		return err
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

	tenantID, err := resolveTenantID(ctx, tenantClient, opts.Tenant)
	if err != nil {
		return err
	}

	resp, err := grpcClient.CreateInitialAdminInvitation(ctx, &platformv1.CreateInitialAdminInvitationRequest{
		TenantId:         tenantID,
		Email:            opts.Email,
		ExpiresInSeconds: int64(opts.ExpiresIn / time.Second),
	})
	if err != nil {
		return ErrOperationFailed{
			Operation: "invite-owner",
			TenantID:  tenantID,
			Err:       err,
		}
	}
	// A success with no invitation or no token leaves nothing to deliver:
	// fail rather than print an empty credential, and never mint again.
	inv := resp.GetInvitation()
	if inv == nil || inv.GetToken() == "" {
		return ErrOperationFailed{
			Operation: "invite-owner",
			TenantID:  tenantID,
			Err:       errNoOwnerInvitation,
		}
	}

	// The token is shown once: a failed write is the command failing, never
	// a success line over a token the user did not get.
	var printErr error
	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		printErr = cli.NewPrinterWithWriter(flags.OutputFormat, flags.NoColor, inviteOwnerOut).Print(toInvitationDetail(inv))

	case cli.OutputFormatTable:
		printErr = printInvitationDetails(inviteOwnerOut, inv)
		if printErr == nil {
			_, printErr = fmt.Fprintf(inviteOwnerOut, "[SUCCESS] Owner invitation created for tenant %s\n", opts.Tenant)
		}

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
	if printErr != nil {
		return ErrOperationFailed{
			Operation: "invite-owner",
			TenantID:  tenantID,
			Err:       fmt.Errorf("the invitation was created but its token could not be written: %w", printErr),
		}
	}
	return nil
}

// resolveTenantID returns the id of the tenant named name, or of the tenant
// whose id is name when no tenant has that name. It asks the
// by-name lookup first; on NotFound it pages the tenant list for an exact
// name, because the daemon's REST listener does not serve the by-name route
// the SDK's REST transport calls and answers it NotFound for every tenant.
// A lookup that succeeds with no tenant or no id is a failure, never a call
// with an empty id.
func resolveTenantID(ctx context.Context, client *sdktenant.Client, name string) (string, error) {
	t, err := client.GetByNameDomain(ctx, name)
	if err == nil {
		if t == nil || t.ID == "" {
			return "", ErrOperationFailed{Operation: "invite-owner", TenantID: name, Err: errEmptyTenantLookup}
		}
		return t.ID, nil
	}
	if status.Code(err) != codes.NotFound {
		return "", lookupError("invite-owner", name, err)
	}
	// Name first: a tenant whose name matches wins over one whose id does,
	// so the id match is returned only once the whole list has no name match.
	byID := ""
	for offset := int32(0); ; {
		page, total, listErr := client.ListDomain(ctx, tenantListPage, offset)
		if listErr != nil {
			// The by-name 404 proved nothing when the list could not be
			// read: the tenant may exist on a page never seen.
			return "", ErrOperationFailed{Operation: "invite-owner", TenantID: name, Err: listErr}
		}
		for _, cand := range page {
			if cand == nil || cand.ID == "" {
				continue
			}
			if cand.Name == name {
				return cand.ID, nil
			}
			if cand.ID == name && byID == "" {
				byID = cand.ID
			}
		}
		offset += int32(len(page))
		if len(page) < int(tenantListPage) || (total > 0 && offset >= total) {
			if byID != "" {
				return byID, nil
			}
			return "", ErrTenantNotFound{Name: name}
		}
	}
}
