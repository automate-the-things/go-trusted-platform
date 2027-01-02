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

package daemon

import (
	"context"
	"fmt"
	"strconv"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// ErrInviterIDNotUsable reports an IAM user whose canonical id is not a
// positive decimal, so it cannot be recorded as an invitation's inviter.
type ErrInviterIDNotUsable struct {
	ID string
}

func (e ErrInviterIDNotUsable) Error() string {
	return fmt.Sprintf("the inviter's IAM user id %q is not a positive decimal and cannot be recorded as the inviter", e.ID)
}

// ErrCallerNotSignedIn reports a caller with no IAM identity to record as an
// invitation's inviter (owner question 5, ruling 2040): no identity at all,
// such as the Unix-socket operator, or a name that is no stored IAM user. The
// refusal tells the caller to sign in.
type ErrCallerNotSignedIn struct {
	// Name is the caller name that resolved to no IAM user; empty for a
	// caller with no identity.
	Name string
}

func (e ErrCallerNotSignedIn) Error() string {
	if e.Name == "" {
		return "the caller has no IAM identity and no user id to record as the inviter: sign in as an IAM user and retry"
	}
	return fmt.Sprintf("the caller %q is not a stored IAM user to record as the inviter: sign in as an IAM user and retry", e.Name)
}

// GRPCStatus answers FailedPrecondition: the call can succeed once the caller
// signs in.
func (e ErrCallerNotSignedIn) GRPCStatus() *status.Status {
	return status.New(codes.FailedPrecondition, e.Error())
}

// ErrCertificateEmailsAmbiguous refuses a client certificate with several
// SAN e-mail addresses: a certificate names an IAM user only through exactly
// one, on every transport (#3359).
type ErrCertificateEmailsAmbiguous struct {
	// Count is the number of SAN e-mail addresses the certificate carries.
	Count int
}

func (e ErrCertificateEmailsAmbiguous) Error() string {
	return fmt.Sprintf("the client certificate carries %d SAN e-mail addresses; it names an IAM user only with exactly one", e.Count)
}

// GRPCStatus answers PermissionDenied: the certificate never names a user.
func (e ErrCertificateEmailsAmbiguous) GRPCStatus() *status.Status {
	return status.New(codes.PermissionDenied, e.Error())
}

// inviterIAMLookup is the IAM surface the inviter resolver reads: a login
// email to its IAM user. It is declared here, at
// its one consumer, so the REST handlers' IAMClient contract stays as it is;
// restiam.QuicBaaSIAMAdapter satisfies it.
type inviterIAMLookup interface {
	GetUserByEmail(ctx context.Context, tenantID, email string) (*iamsdk.User, error)
}

// iamInviterResolver reads IAM, not the platform-local user store, so the unclaimed /init admin and IAM-only system administrators resolve (#2362).
type iamInviterResolver struct {
	client   inviterIAMLookup
	tenantID string
	// callerTenant looks the inviter up in the caller's bound tenant when
	// there is one, with tenantID as the fallback.
	callerTenant bool
}

func newIAMInviterResolver(client inviterIAMLookup, tenantID string) *iamInviterResolver {
	return &iamInviterResolver{client: client, tenantID: tenantID}
}

// newCallerTenantInviterResolver resolves the inviter in the caller's own
// tenant, so a workspace administrator who exists only in that tenant
// resolves; an unbound caller (the Unix operator) is looked up in
// fallbackTenantID.
func newCallerTenantInviterResolver(client inviterIAMLookup, fallbackTenantID string) *iamInviterResolver {
	return &iamInviterResolver{client: client, tenantID: fallbackTenantID, callerTenant: true}
}

// GetByEmail looks the login email up in the resolver's IAM tenant (the
// caller's bound tenant for a caller-tenant resolver). An IAM
// not-found answers platformservice.ErrUserNotFound so the caller tries the
// next name; an id that is not a positive decimal answers
// ErrInviterIDNotUsable.
func (r *iamInviterResolver) GetByEmail(ctx context.Context, email string) (*entities.User, error) {
	tenantID := r.tenantID
	if r.callerTenant {
		if bound, ok := callerTenant(ctx); ok && bound != "" {
			tenantID = bound
		}
	}
	user, err := r.client.GetUserByEmail(ctx, tenantID, email)
	if err != nil {
		if sdkerrors.IsNotFound(err) {
			return nil, platformservice.ErrUserNotFound{Email: email}
		}
		return nil, fmt.Errorf("resolve the inviter in IAM: %w", err)
	}
	if user == nil {
		return nil, platformservice.ErrUserNotFound{Email: email}
	}
	id, parseErr := strconv.ParseUint(user.ID, 10, 64)
	if parseErr != nil || id == 0 {
		return nil, ErrInviterIDNotUsable{ID: user.ID}
	}
	return &entities.User{ID: id, Email: user.Email}, nil
}
