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

package commands

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	certclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/certificate"
	iamclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
)

// fakeUsers records the IAM user the harness creates and answers err.
type fakeUsers struct {
	iamclient.UserClient
	err      error
	findErr  error
	existing []iamclient.User
	// raceWinner, when set, is the user another writer created: a failing
	// Create (err) adds it to existing, as a lost create race would.
	raceWinner *iamclient.User
	tenantID   string
	req        *iamclient.CreateUserRequest
}

func (f *fakeUsers) Create(_ context.Context, tenantID string, req *iamclient.CreateUserRequest) (*iamclient.User, error) {
	f.tenantID = tenantID
	f.req = req
	if f.err != nil {
		if f.raceWinner != nil {
			f.existing = append(f.existing, *f.raceWinner)
		}
		return nil, f.err
	}
	return &iamclient.User{ID: "1", TenantID: tenantID, Username: req.Username}, nil
}

// FindByUsername answers findErr when set (the embedded transport's
// unimplemented lookup), else looks through existing.
func (f *fakeUsers) FindByUsername(_ context.Context, _, username string) (*iamclient.User, error) {
	if f.findErr != nil {
		return nil, f.findErr
	}
	for i := range f.existing {
		if f.existing[i].Username == username {
			return &f.existing[i], nil
		}
	}
	return nil, sdkerrors.NewNotFound("iam.User.FindByUsername", "no user")
}

func (f *fakeUsers) List(_ context.Context, _ string, _ *iamclient.ListUsersRequest) (*iamclient.ListUsersResponse, error) {
	return &iamclient.ListUsersResponse{Users: f.existing}, nil
}

// The harness creates the system tenant's admin IAM user, named by the
// certificate subject, before it writes client-bundle.pem.
func TestWriteHarnessAdminBundle_CreatesSystemAdminUser(t *testing.T) {
	users := &fakeUsers{}
	if err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), users, t.TempDir()); err != nil {
		t.Fatalf("writeHarnessAdminBundle: %v", err)
	}
	if users.req == nil || users.tenantID != app.SystemTenantID || users.req.Username != common.AdminUsername {
		t.Fatalf("created tenant %q req %+v; want the %s user in %s", users.tenantID, users.req, common.AdminUsername, app.SystemTenantID)
	}
}

// A create that loses a race to another writer looks the admin up again and
// takes the winner's user: that is success.
func TestWriteHarnessAdminBundle_ExistingAdminUserIsSuccess(t *testing.T) {
	users := &fakeUsers{
		err:        sdkerrors.NewAlreadyExists("iam.User.Create", "exists"),
		raceWinner: &iamclient.User{ID: "5", TenantID: app.SystemTenantID, Username: common.AdminUsername},
	}
	dir := t.TempDir()
	if err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), users, dir); err != nil {
		t.Fatalf("writeHarnessAdminBundle: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, harnessAdminBundleName)); err != nil {
		t.Fatalf("admin bundle: %v", err)
	}
}

// TestWriteHarnessAdminBundle_SeededAdminIsNotRecreated pins the embedded
// QuicBaaS case: the stack seeds the system admin, FindByUsername is
// unimplemented (the go-quicbaas gap), and a second Create fails with an
// error the SDK does not classify as already-exists. The harness relies on
// the seed: Create is never called, nothing lists users, the daemon starts.
func TestWriteHarnessAdminBundle_SeededAdminIsNotRecreated(t *testing.T) {
	users := &fakeUsers{
		findErr:  sdkerrors.NewUnimplemented("iam.User.FindByUsername", "unknown method"),
		existing: []iamclient.User{{ID: "7", TenantID: app.SystemTenantID, Username: common.AdminUsername}},
		err:      errors.New("api.create user: already_exists: resource already exists"),
	}
	dir := t.TempDir()
	if err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), users, dir); err != nil {
		t.Fatalf("writeHarnessAdminBundle: %v", err)
	}
	if users.req != nil {
		t.Fatalf("Create called with %+v for a seeded admin", users.req)
	}
	if _, err := os.Stat(filepath.Join(dir, harnessAdminBundleName)); err != nil {
		t.Fatalf("admin bundle: %v", err)
	}
}

// TestWriteHarnessAdminBundle_LookupFailureIsRefused: a lookup error other
// than not-found is not taken as "absent".
func TestWriteHarnessAdminBundle_LookupFailureIsRefused(t *testing.T) {
	users := &fakeUsers{findErr: sdkerrors.NewUnavailable("iam.User.FindByUsername", "down")}
	err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), users, t.TempDir())
	var typed ErrHarnessAdminUser
	if !errors.As(err, &typed) {
		t.Fatalf("expected ErrHarnessAdminUser, got %T (%v)", err, err)
	}
	if users.req != nil {
		t.Fatalf("Create called after a failed lookup")
	}
}

// TestWriteHarnessAdminBundle_ConflictWithoutUsableAdminIsRefused: after a
// create conflict the admin is looked up again, and the bundle is written
// only for an admin whose id can be recorded as an inviter.
func TestWriteHarnessAdminBundle_ConflictWithoutUsableAdminIsRefused(t *testing.T) {
	cases := map[string]*fakeUsers{
		"conflict, admin still absent": {
			err: sdkerrors.NewConflict("iam.User.Create", "conflict"),
		},
		"already exists, admin id not decimal": {
			err:        sdkerrors.NewAlreadyExists("iam.User.Create", "exists"),
			raceWinner: &iamclient.User{ID: "usr-abc", TenantID: app.SystemTenantID, Username: common.AdminUsername},
		},
		"conflict, admin id zero": {
			err:        sdkerrors.NewConflict("iam.User.Create", "conflict"),
			raceWinner: &iamclient.User{ID: "0", TenantID: app.SystemTenantID, Username: common.AdminUsername},
		},
	}
	for name, users := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), users, dir)
			var typed ErrHarnessAdminUser
			if !errors.As(err, &typed) {
				t.Fatalf("expected ErrHarnessAdminUser, got %T (%v)", err, err)
			}
			if _, statErr := os.Stat(filepath.Join(dir, harnessAdminBundleName)); !os.IsNotExist(statErr) {
				t.Errorf("an unusable admin must leave no admin bundle, stat err = %v", statErr)
			}
		})
	}
}

// TestWriteHarnessAdminBundle_FoundAdminNeedsUsableID: an admin found on the
// first lookup must also carry a positive decimal id.
func TestWriteHarnessAdminBundle_FoundAdminNeedsUsableID(t *testing.T) {
	users := &fakeUsers{existing: []iamclient.User{{ID: "usr-abc", TenantID: app.SystemTenantID, Username: common.AdminUsername}}}
	dir := t.TempDir()
	err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), users, dir)
	var notUsable ErrHarnessAdminIDNotUsable
	if !errors.As(err, &notUsable) || notUsable.ID != "usr-abc" {
		t.Fatalf("expected ErrHarnessAdminIDNotUsable for usr-abc, got %T (%v)", err, err)
	}
	if users.req != nil {
		t.Fatalf("Create called for a found admin")
	}
	if _, statErr := os.Stat(filepath.Join(dir, harnessAdminBundleName)); !os.IsNotExist(statErr) {
		t.Errorf("an unusable admin must leave no admin bundle, stat err = %v", statErr)
	}
}

// A failed user creation writes no bundle: the harness would otherwise run
// with an admin that cannot be recorded as an inviter.
func TestWriteHarnessAdminBundle_AdminUserFailure(t *testing.T) {
	users := &fakeUsers{err: sdkerrors.NewUnavailable("iam.User.Create", "down")}
	dir := t.TempDir()
	err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), users, dir)
	var typed ErrHarnessAdminUser
	if !errors.As(err, &typed) || typed.Username != common.AdminUsername {
		t.Fatalf("expected ErrHarnessAdminUser, got %T (%v)", err, err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, harnessAdminBundleName)); !os.IsNotExist(statErr) {
		t.Errorf("a failed user creation must leave no admin bundle, stat err = %v", statErr)
	}
}

func TestWriteHarnessAdminBundle_NilUsers(t *testing.T) {
	// No IAM user client (a CA-only daemon, as the TLS identity tests run):
	// both bundles are still written, and no user is ensured.
	dir := t.TempDir()
	if err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), nil, dir); err != nil {
		t.Fatalf("writeHarnessAdminBundle without an IAM user client: %v", err)
	}
	for _, name := range []string{harnessAdminBundleName, harnessTenantBundleName} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("bundle %s: %v", name, err)
		}
	}
	// No issuer is still refused.
	err := writeHarnessAdminBundle(context.Background(), newTestLogger(), nil, nil, t.TempDir())
	var typed ErrProvisionMissingSDK
	if !errors.As(err, &typed) {
		t.Fatalf("expected ErrProvisionMissingSDK, got %T (%v)", err, err)
	}
}

// fakeIssuer is an appbackends.CertIssuer that mints client certificates
// signed by a test root, with the requested tenant as the subject O, failing
// for the tenant named in failOnTenant.
type fakeIssuer struct {
	root         *testRoot
	calls        int
	failOnTenant string
}

// newFakeIssuer returns an issuer over root.
func newFakeIssuer(root *testRoot) *fakeIssuer {
	return &fakeIssuer{root: root}
}

// IssueCertificate mints a client cert + PEM key signed by the root.
func (f *fakeIssuer) IssueCertificate(_ context.Context, req *certclient.IssueCertificateRequest) (*certclient.IssueCertificateResponse, error) {
	f.calls++
	if f.failOnTenant != "" && req.Organization == f.failOnTenant {
		return nil, errFake{op: "issue for " + req.Organization}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	subject := pkix.Name{CommonName: req.CommonName, Organization: []string{req.Organization}}
	if req.OrganizationalUnit != "" {
		subject.OrganizationalUnit = []string{req.OrganizationalUnit}
	}
	cert, err := f.root.sign(&x509.Certificate{
		SerialNumber: big.NewInt(int64(f.calls + 1000)),
		Subject:      subject,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &key.PublicKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &certclient.IssueCertificateResponse{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		SerialNumber:   cert.SerialNumber.String(),
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
	}, nil
}

// GetCABundle returns the test root as the CA bundle.
func (f *fakeIssuer) GetCABundle(_ context.Context, _ *certclient.GetCABundleRequest) (*certclient.GetCABundleResponse, error) {
	return &certclient.GetCABundleResponse{
		BundlePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.cert.Raw})),
	}, nil
}

// TestHarnessAdminBundle_SetInIntegrationBuild asserts the integration
// build wires the hook applyDaemonTLSIdentity calls for the harness.
func TestHarnessAdminBundle_SetInIntegrationBuild(t *testing.T) {
	if harnessAdminBundle == nil {
		t.Fatal("the integration build must set the harness admin bundle hook")
	}
}

// TestWriteHarnessAdminBundle_WritesVerifiableAdminCredential asserts the
// harness receives a CN=admin client certificate, with its key, that
// chains to the platform CA, in a file only its owner can read.
func TestWriteHarnessAdminBundle_WritesVerifiableAdminCredential(t *testing.T) {
	dir := t.TempDir()
	issuer := newFakeIssuer(newTestRoot(t))

	if err := writeHarnessAdminBundle(context.Background(), newTestLogger(), issuer, &fakeUsers{}, dir); err != nil {
		t.Fatalf("writeHarnessAdminBundle: %v", err)
	}

	bundles := map[string]string{
		harnessAdminBundleName:  app.SystemTenantID,
		harnessTenantBundleName: harnessTenantID,
	}
	for name, wantTenant := range bundles {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat bundle: %v", err)
			}
			if mode := info.Mode().Perm(); mode != 0600 {
				t.Errorf("bundle mode = %o, want 0600", mode)
			}
			cert, err := tls.LoadX509KeyPair(path, path)
			if err != nil {
				t.Fatalf("bundle is not a cert + key pair: %v", err)
			}
			if cn := cert.Leaf.Subject.CommonName; cn != "admin" {
				t.Errorf("bundle CN = %q, want admin", cn)
			}
			if org := cert.Leaf.Subject.Organization; len(org) != 1 || org[0] != wantTenant {
				t.Errorf("bundle O = %v, want [%s]", org, wantTenant)
			}
			// mTLS reads the tenant from the subject OU only (SPEC row 122).
			if ou := cert.Leaf.Subject.OrganizationalUnit; len(ou) != 1 || ou[0] != wantTenant {
				t.Errorf("bundle OU = %v, want [%s]", ou, wantTenant)
			}
			pool := x509.NewCertPool()
			pool.AddCert(issuer.root.cert)
			if err := verifyChain(cert.Leaf, pool); err != nil {
				t.Errorf("bundle does not chain to the platform CA: %v", err)
			}
		})
	}
}

func TestWriteHarnessAdminBundle_NilIssuer(t *testing.T) {
	err := writeHarnessAdminBundle(context.Background(), newTestLogger(), nil, &fakeUsers{}, t.TempDir())
	var typed ErrProvisionMissingSDK
	if !errors.As(err, &typed) {
		t.Fatalf("expected ErrProvisionMissingSDK, got %T (%v)", err, err)
	}
}

func TestWriteHarnessAdminBundle_IssuerFailure(t *testing.T) {
	cases := []struct {
		name         string
		failOnTenant string
		wantRole     string
	}{
		{name: "tenant bundle", failOnTenant: harnessTenantID, wantRole: "tenant admin"},
		{name: "admin bundle", failOnTenant: app.SystemTenantID, wantRole: "admin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			issuer := newFakeIssuer(newTestRoot(t))
			issuer.failOnTenant = tc.failOnTenant

			err := writeHarnessAdminBundle(context.Background(), newTestLogger(), issuer, &fakeUsers{}, dir)
			var typed ErrProvisionIssue
			if !errors.As(err, &typed) || typed.Role != tc.wantRole {
				t.Fatalf("expected ErrProvisionIssue{Role: %s}, got %T (%v)", tc.wantRole, err, err)
			}
			// The harness waits on client-bundle.pem: it must not appear
			// when either issuance fails.
			if _, statErr := os.Stat(filepath.Join(dir, harnessAdminBundleName)); !os.IsNotExist(statErr) {
				t.Errorf("a failed issuance must leave no admin bundle, stat err = %v", statErr)
			}
		})
	}
}

func TestWriteHarnessAdminBundle_PersistFailure(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0600); err != nil {
		t.Fatalf("seed not-a-dir: %v", err)
	}

	err := writeHarnessAdminBundle(context.Background(), newTestLogger(), newFakeIssuer(newTestRoot(t)), &fakeUsers{}, notADir)
	var typed ErrProvisionPersist
	if !errors.As(err, &typed) {
		t.Fatalf("expected ErrProvisionPersist, got %T (%v)", err, err)
	}
}
