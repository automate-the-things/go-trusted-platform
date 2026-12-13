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

//go:build integration

// harness_admin_bundle_integration.go is compiled only into the platformd
// binary the devcontainer integration harness builds. That harness starts
// platformd without a barrier, so the pre-unseal /init gate never binds and
// the harness cannot take its admin credential from the one-shot /init
// bundle. This file gives it one instead. No production build contains it:
// a production daemon mints no admin key.

package commands

import (
	"context"
	"os"
	"path/filepath"
	"strconv"

	certclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/certificate"
	iamclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	appbackends "github.com/jeremyhahn/go-trusted-platform/pkg/app/backends"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

const (
	// harnessAdminBundleName is the file the harness reads as both
	// PLATFORM_CLIENT_CERT and PLATFORM_CLIENT_KEY.
	harnessAdminBundleName = "client-bundle.pem"

	// harnessAdminEmail is the email of the system admin IAM user the
	// harness creates; the user resolves by its username.
	harnessAdminEmail = "admin@harness.invalid"

	// harnessTenantBundleName is the file the harness reads as both
	// PLATFORM_TENANT_CLIENT_CERT and PLATFORM_TENANT_CLIENT_KEY: a client
	// certificate bound to harnessTenantID, for the suites that assert what
	// a non-system tenant is refused.
	harnessTenantBundleName = "tenant-client-bundle.pem"

	// harnessTenantID is the fixed non-system tenant the tenant bundle's
	// subject OU (and O) names.
	harnessTenantID = "harness-tenant"
)

func init() {
	harnessAdminBundle = writeHarnessAdminBundle
}

// writeHarnessAdminBundle issues two CN=admin client certificates and writes
// each, key included, mode 0600: one in harnessTenantID to
// <dir>/tenant-client-bundle.pem, then the system tenant's to
// <dir>/client-bundle.pem. It issues fresh certificates on every start; the
// harness wipes the directory before each run anyway.
func writeHarnessAdminBundle(ctx context.Context, logger *logging.Logger, issuer appbackends.CertIssuer, users iamclient.UserClient, dir string) error {
	if issuer == nil {
		return ErrProvisionMissingSDK{}
	}
	// The system admin is the system tenant's IAM user named by the
	// certificate subject: the owner-invitation path records it as the
	// inviter. It exists before client-bundle.pem does. A daemon with no IAM
	// user client (a CA-only identity, as the TLS identity tests run) still
	// gets its bundles: only the owner-invitation suites need the user, and
	// the harness daemon always has the client.
	if users == nil {
		if logger != nil {
			logger.Warn("integration build: no IAM user client; the system admin IAM user is not ensured")
		}
	} else if err := ensureHarnessAdminUser(ctx, users); err != nil {
		return err
	}
	// The tenant bundle is written first: the harness waits for
	// client-bundle.pem, so once that file exists both bundles do.
	tenantReq := appbackends.AdminCertificateRequest()
	tenantReq.Organization = harnessTenantID
	tenantReq.OrganizationalUnit = harnessTenantID
	if err := writeHarnessBundle(ctx, logger, issuer, tenantReq, "tenant admin", filepath.Join(dir, harnessTenantBundleName)); err != nil {
		return err
	}
	return writeHarnessBundle(ctx, logger, issuer, appbackends.AdminCertificateRequest(), "admin", filepath.Join(dir, harnessAdminBundleName))
}

// ensureHarnessAdminUser makes sure the system tenant has the IAM user
// common.AdminUsername with an id that can be recorded as an invitation's
// inviter (a positive decimal). QuicBaaS seeds that user when it bootstraps
// the system tenant, so the harness first looks it up
// (restiam.FindUserByUsername) and creates it only when the lookup answers
// not-found; a transport that routes no lookup leaves the seed as it is. A create that loses a race to another writer (already exists or
// conflict) looks the user up again and takes the winner's user. The embedded
// transport reports an existing user as a storage error the SDK's
// IsAlreadyExists does not classify, which is why the lookup comes first.
func ensureHarnessAdminUser(ctx context.Context, users iamclient.UserClient) error {
	user, err := restiam.FindUserByUsername(ctx, users, app.SystemTenantID, common.AdminUsername)
	if restiam.IsUnknownMethod(err) {
		// The SDK transport routes no FindByUsername (the go-quicbaas gap
		// #906/#937): nothing can tell whether the seeded admin is there, so
		// the harness creates nothing and relies on QuicBaaS's seed. A
		// create here would collide with that seed as an error the SDK does
		// not classify.
		return nil
	}
	if err != nil {
		// Not-found: create it. A create that finds the user there already
		// is refused below and looked up again.
		if !sdkerrors.IsNotFound(err) {
			return ErrHarnessAdminUser{Username: common.AdminUsername, Cause: err}
		}
		user, err = users.Create(ctx, app.SystemTenantID, &iamclient.CreateUserRequest{
			Username:    common.AdminUsername,
			Email:       harnessAdminEmail,
			DisplayName: "Harness system admin",
			Lifecycle:   "active",
		})
		if err != nil {
			if !sdkerrors.IsAlreadyExists(err) && !sdkerrors.IsConflict(err) {
				return ErrHarnessAdminUser{Username: common.AdminUsername, Cause: err}
			}
			user, err = restiam.FindUserByUsername(ctx, users, app.SystemTenantID, common.AdminUsername)
			if err != nil {
				return ErrHarnessAdminUser{Username: common.AdminUsername, Cause: err}
			}
		}
	}
	if user == nil {
		return ErrHarnessAdminUser{Username: common.AdminUsername, Cause: ErrHarnessAdminIDNotUsable{}}
	}
	if id, parseErr := strconv.ParseUint(user.ID, 10, 64); parseErr != nil || id == 0 {
		return ErrHarnessAdminUser{Username: common.AdminUsername, Cause: ErrHarnessAdminIDNotUsable{ID: user.ID}}
	}
	return nil
}

// ErrHarnessAdminIDNotUsable reports a system admin IAM user that is missing
// or whose id is not a positive decimal, so invitations it issues could not
// record it as the inviter.
type ErrHarnessAdminIDNotUsable struct {
	ID string
}

// Error returns a human-readable description of the error.
func (e ErrHarnessAdminIDNotUsable) Error() string {
	return "the admin user id " + strconv.Quote(e.ID) + " is not a positive decimal and cannot be recorded as an inviter"
}

// ErrHarnessAdminUser is returned when the harness cannot create the system
// tenant's admin IAM user.
type ErrHarnessAdminUser struct {
	Username string
	Cause    error
}

// Error returns a human-readable description of the error.
func (e ErrHarnessAdminUser) Error() string {
	return "integration build: ensure the system admin IAM user " + e.Username + ": " + e.Cause.Error()
}

// Unwrap returns the SDK error.
func (e ErrHarnessAdminUser) Unwrap() error { return e.Cause }

// writeHarnessBundle issues the certificate req asks for and writes it, key
// included, to path (mode 0600). role names the bundle in a failure.
func writeHarnessBundle(ctx context.Context, logger *logging.Logger, issuer appbackends.CertIssuer, req *certclient.IssueCertificateRequest, role, path string) error {
	resp, err := issuer.IssueCertificate(ctx, req)
	if err != nil {
		return ErrProvisionIssue{Role: role, Cause: err}
	}
	if err := writeBundle(path, resp.CertificatePEM, resp.PrivateKeyPEM, 0600); err != nil {
		return ErrProvisionPersist{Path: path, Cause: err}
	}
	logger.Warn("integration build: wrote a test-only client bundle",
		"path", path,
		"tenant", req.Organization,
		"serial", resp.SerialNumber,
	)
	return nil
}

// writeBundle persists a single PEM cert+key bundle file with the given
// mode. The format (CERTIFICATE block(s) followed by an EC PRIVATE KEY
// block) is compatible with tls.LoadX509KeyPair(bundle, bundle).
func writeBundle(path, certPEM, keyPEM string, mode os.FileMode) error {
	bundle := bytesJoin(certPEM, keyPEM)
	return os.WriteFile(path, bundle, mode)
}

// bytesJoin concatenates two PEM strings, ensuring exactly one newline
// separator between them.
func bytesJoin(a, b string) []byte {
	out := []byte(a)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, []byte(b)...)
}
