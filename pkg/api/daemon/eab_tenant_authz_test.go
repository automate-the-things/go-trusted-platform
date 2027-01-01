package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newEABTwoTenantFixture seeds one credential for tenant-a and one for
// tenant-b, with "system" as the platform tenant.
func newEABTwoTenantFixture(t *testing.T) (*EABGRPCService, *fakeEABService, *eab.Credential, *eab.Credential) {
	t.Helper()
	service, svc, _ := newEABGRPCFixture()
	service.SetSystemTenant("system")
	credA, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-a"})
	if err != nil {
		t.Fatalf("seed tenant-a: %v", err)
	}
	credB, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-b"})
	if err != nil {
		t.Fatalf("seed tenant-b: %v", err)
	}
	return service, svc, credA, credB
}

func requireEABCode(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Fatalf("%s: code = %v (err %v), want %v", what, got, err, want)
	}
}

func listedEABTenants(t *testing.T, service *EABGRPCService, ctx context.Context) map[string]int {
	t.Helper()
	resp, err := service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{})
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	tenants := map[string]int{}
	for _, cred := range resp.GetCredentials() {
		tenants[cred.GetTenantId()]++
	}
	return tenants
}

func requireEABUntouched(t *testing.T, svc *fakeEABService, id uint64) {
	t.Helper()
	cred, ok := svc.byID[id]
	if !ok {
		t.Fatalf("credential %d was deleted", id)
	}
	if cred.Status != eab.StatusActive {
		t.Fatalf("credential %d status = %v, want active", id, cred.Status)
	}
}

func TestEABGRPCService_TenantBoundCallerSeesOnlyItsTenant(t *testing.T) {
	service, svc, credA, credB := newEABTwoTenantFixture(t)
	ctx := tokenCallerContext("tenant-a")

	tenants := listedEABTenants(t, service, ctx)
	if tenants["tenant-a"] != 1 || len(tenants) != 1 {
		t.Fatalf("unfiltered list = %v, want only tenant-a", tenants)
	}
	_, err := service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{TenantId: "tenant-b"})
	requireEABCode(t, "list tenant-b", err, codes.PermissionDenied)

	// Another tenant's credential: every read, secret delivery and mutation is refused.
	_, err = service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "get tenant-b", err, codes.PermissionDenied)
	_, err = service.GetCredentialByKeyID(ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: credB.KeyID})
	requireEABCode(t, "get by key tenant-b", err, codes.PermissionDenied)
	_, err = service.GetCredentialQRCode(ctx, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: credB.ID})
	requireEABCode(t, "qr tenant-b", err, codes.PermissionDenied)
	_, err = service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: credB.ID})
	requireEABCode(t, "url tenant-b", err, codes.PermissionDenied)
	_, err = service.RevokeCredential(ctx, &platformv1.RevokeEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "revoke tenant-b", err, codes.PermissionDenied)
	_, err = service.DeleteCredential(ctx, &platformv1.DeleteEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "delete tenant-b", err, codes.PermissionDenied)
	_, err = service.MarkCredentialUsed(ctx, &platformv1.MarkEABCredentialUsedRequest{CredentialId: credB.ID})
	requireEABCode(t, "mark used tenant-b", err, codes.PermissionDenied)
	requireEABUntouched(t, svc, credB.ID)

	// The caller's own credential: the same calls succeed.
	if _, err := service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("get tenant-a: %v", err)
	}
	if _, err := service.GetCredentialByKeyID(ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: credA.KeyID}); err != nil {
		t.Fatalf("get by key tenant-a: %v", err)
	}
	if _, err := service.GetCredentialQRCode(ctx, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("qr tenant-a: %v", err)
	}
	if _, err := service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("url tenant-a: %v", err)
	}
	if _, err := service.MarkCredentialUsed(ctx, &platformv1.MarkEABCredentialUsedRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("mark used tenant-a: %v", err)
	}
	if _, err := service.RevokeCredential(ctx, &platformv1.RevokeEABCredentialRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("revoke tenant-a: %v", err)
	}
	if _, err := service.DeleteCredential(ctx, &platformv1.DeleteEABCredentialRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("delete tenant-a: %v", err)
	}

	// Create: another tenant is refused; no tenant means the caller's own.
	_, err = service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-b"})
	requireEABCode(t, "create tenant-b", err, codes.PermissionDenied)
	if _, err := service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1}); err != nil {
		t.Fatalf("create own tenant: %v", err)
	}
	if svc.lastGenerate.TenantID != "tenant-a" {
		t.Fatalf("created for tenant %q, want tenant-a", svc.lastGenerate.TenantID)
	}

	// Cleanup: another tenant is refused; no tenant never runs the store-wide cleanup.
	_, err = service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{TenantId: "tenant-b"})
	requireEABCode(t, "cleanup tenant-b", err, codes.PermissionDenied)
	svc.cleanupCount = 99
	resp, err := service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{})
	if err != nil {
		t.Fatalf("cleanup own tenant: %v", err)
	}
	if resp.GetDeletedCount() == 99 {
		t.Fatal("a tenant-bound cleanup ran the store-wide cleanup")
	}
	requireEABUntouched(t, svc, credB.ID)
}

func TestEABGRPCService_RESTSessionTenantIsEnforced(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := iammw.SetSessionInContext(context.Background(),
		iammw.NewIAMSession(&sdkiam.User{TenantID: "tenant-a"}))

	tenants := listedEABTenants(t, service, ctx)
	if tenants["tenant-a"] != 1 || len(tenants) != 1 {
		t.Fatalf("unfiltered list = %v, want only tenant-a", tenants)
	}
	_, err := service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: credB.ID})
	requireEABCode(t, "url tenant-b", err, codes.PermissionDenied)
	_, err = service.DeleteCredential(ctx, &platformv1.DeleteEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "delete tenant-b", err, codes.PermissionDenied)
	requireEABUntouched(t, svc, credB.ID)
}

// restSessionContext is the context the REST handlers hand the gRPC
// service: an IAM session bound to the given tenant.
func restSessionContext(tenantID string) context.Context {
	return iammw.SetSessionInContext(context.Background(),
		iammw.NewIAMSession(&sdkiam.User{TenantID: tenantID}))
}

func TestEABGRPCService_RESTSession_CreateOtherTenantPermissionDenied(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	before := len(svc.byID)

	_, err := service.CreateCredential(restSessionContext("tenant-a"),
		&platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-b"})
	requireEABCode(t, "create tenant-b", err, codes.PermissionDenied)
	if got := len(svc.byID); got != before {
		t.Fatalf("credentials = %d after a refused create, want %d", got, before)
	}
	requireEABUntouched(t, svc, credB.ID)
}

// A REST session bound to tenant-a that names tenant-b explicitly on a
// list is refused by the real service, not only by the REST handler's
// fake server (docs/eab/api.md, slice 3 of #2008).
func TestEABGRPCService_RESTSession_ListOtherTenantPermissionDenied(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)

	resp, err := service.ListCredentials(restSessionContext("tenant-a"),
		&platformv1.ListEABCredentialsRequest{TenantId: "tenant-b"})
	requireEABCode(t, "list tenant-b", err, codes.PermissionDenied)
	if resp != nil {
		t.Fatalf("refused list returned %v, want nil", resp)
	}
	requireEABUntouched(t, svc, credB.ID)
}

// eabCleanupSpy wraps the shared fake for the slice 3 tenant tests. It
// counts store-wide CleanupExpired calls, and each call sweeps every
// expired record whatever its tenant, as the real store does, so a test
// can see another tenant's expired credential go.
type eabCleanupSpy struct {
	*fakeEABService
	storeWideCalls int
}

func (s *eabCleanupSpy) CleanupExpired(ctx context.Context) (int, error) {
	s.storeWideCalls++
	deleted := 0
	for id, cred := range s.byID {
		if cred.Status != eab.StatusExpired && !cred.IsExpired() {
			continue
		}
		delete(s.byID, id)
		delete(s.byKeyID, cred.KeyID)
		deleted++
	}
	return deleted, nil
}

// newEABCleanupSpyFixture is newEABTwoTenantFixture over a cleanup spy,
// with tenant-b's credential expired so a store-wide sweep would delete it.
func newEABCleanupSpyFixture(t *testing.T) (*EABGRPCService, *eabCleanupSpy, *eab.Credential) {
	t.Helper()
	_, fake, _, credB := newEABTwoTenantFixture(t)
	spy := &eabCleanupSpy{fakeEABService: fake}
	service := NewEABGRPCService(logging.DefaultLogger(), spy, &fakeEABDelivery{})
	service.SetSystemTenant("system")
	expireEABCredential(t, credB)
	return service, spy, credB
}

// expireEABCredential gives cred a past expiry and the expired status.
func expireEABCredential(t *testing.T, cred *eab.Credential) {
	t.Helper()
	cred.Status, cred.ExpiresAt = eab.StatusExpired, time.Now().Add(-time.Hour)
	if !cred.IsExpired() {
		t.Fatalf("fixture: credential %d is not expired", cred.ID)
	}
}

// requireEABStoredNoSweep fails when the expired credential id is gone or
// a store-wide cleanup ran.
func requireEABStoredNoSweep(t *testing.T, spy *eabCleanupSpy, id uint64) {
	t.Helper()
	if spy.storeWideCalls != 0 {
		t.Fatalf("a tenant-bound caller ran the store-wide cleanup %d time(s)", spy.storeWideCalls)
	}
	if _, ok := spy.byID[id]; !ok {
		t.Fatalf("tenant-b's expired credential %d was deleted", id)
	}
}

// expireEABTenantCredential expires the seeded credential of tenant and
// returns it, so a refusal test can prove the refused request deleted
// nothing, not even the caller's own expired credential.
func expireEABTenantCredential(t *testing.T, spy *eabCleanupSpy, tenant string) *eab.Credential {
	t.Helper()
	for _, cred := range spy.byID {
		if cred.TenantID == tenant {
			expireEABCredential(t, cred)
			return cred
		}
	}
	t.Fatalf("fixture: no %s credential", tenant)
	return nil
}

// requireEABRefusedCleanupUntouched asserts a refused cross-tenant cleanup
// left the store untouched: no store-wide sweep, and both tenants' expired
// credentials survive (a tenant-scoped cleanup for the caller before the
// refusal would delete credA).
func requireEABRefusedCleanupUntouched(t *testing.T, spy *eabCleanupSpy, credA, credB *eab.Credential) {
	t.Helper()
	requireEABStoredNoSweep(t, spy, credB.ID)
	if _, ok := spy.byID[credA.ID]; !ok {
		t.Fatalf("the refused request deleted tenant-a's expired credential %d", credA.ID)
	}
}

func TestEABGRPCService_RESTSession_CleanupOtherTenantPermissionDenied(t *testing.T) {
	service, spy, credB := newEABCleanupSpyFixture(t)
	credA := expireEABTenantCredential(t, spy, "tenant-a")

	_, err := service.CleanupExpiredCredentials(restSessionContext("tenant-a"),
		&platformv1.CleanupExpiredEABCredentialsRequest{TenantId: "tenant-b"})
	requireEABCode(t, "cleanup tenant-b", err, codes.PermissionDenied)
	requireEABRefusedCleanupUntouched(t, spy, credA, credB)
}

// TestEABGRPCService_RESTSession_CreateOwnTenantSucceeds is the success
// control for the REST create refusal: the same tenant-a REST session that
// is refused tenant-b creates a tenant-a credential, so a service that lost
// the session's tenant (refusing every request) fails here.
func TestEABGRPCService_RESTSession_CreateOwnTenantSucceeds(t *testing.T) {
	service, svc, _, _ := newEABTwoTenantFixture(t)
	before := len(svc.byID)

	// Only the explicit tenant-a request: whether an omitted tenant ID
	// selects the caller's tenant or is refused is the owner's open Q2
	// (docs/plans/2008.md), so it is not asserted here.
	resp, err := service.CreateCredential(restSessionContext("tenant-a"),
		&platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-a"})
	if err != nil {
		t.Fatalf("create tenant-a with a tenant-a REST session: %v", err)
	}
	if got := resp.GetCredential().GetTenantId(); got != "tenant-a" {
		t.Fatalf("create tenant-a: credential tenant = %q, want tenant-a", got)
	}
	if got := len(svc.byID); got != before+1 {
		t.Fatalf("credentials = %d after one create, want %d", got, before+1)
	}
}

// TestEABGRPCService_RESTSession_CleanupOwnTenantSucceeds is the success
// control for the REST cleanup refusal: the same tenant-a REST session
// deletes tenant-a's expired credential, leaves tenant-b's expired one and
// never runs the store-wide sweep.
func TestEABGRPCService_RESTSession_CleanupOwnTenantSucceeds(t *testing.T) {
	// Only the explicit tenant-a request: an omitted tenant ID may be
	// refused pending the owner's Q2 (docs/plans/2008.md); its guarantee
	// (never a store-wide sweep) is
	// TestEABGRPCService_RESTSession_CleanupNoTenantNeverStoreWide.
	service, spy, credB := newEABCleanupSpyFixture(t)
	credA := expireEABTenantCredential(t, spy, "tenant-a")

	resp, err := service.CleanupExpiredCredentials(restSessionContext("tenant-a"),
		&platformv1.CleanupExpiredEABCredentialsRequest{TenantId: "tenant-a"})
	if err != nil {
		t.Fatalf("cleanup with a tenant-a REST session: %v", err)
	}
	if got := resp.GetDeletedCount(); got != 1 {
		t.Fatalf("deleted = %d, want 1", got)
	}
	if _, ok := spy.byID[credA.ID]; ok {
		t.Fatalf("tenant-a's expired credential %d survived the cleanup", credA.ID)
	}
	requireEABStoredNoSweep(t, spy, credB.ID)
}

// A tenant-bound REST cleanup naming no tenant never runs the store-wide
// cleanup, whatever it answers (the answer is the owner's open question).
func TestEABGRPCService_RESTSession_CleanupNoTenantNeverStoreWide(t *testing.T) {
	service, spy, credB := newEABCleanupSpyFixture(t)

	_, _ = service.CleanupExpiredCredentials(restSessionContext("tenant-a"),
		&platformv1.CleanupExpiredEABCredentialsRequest{})
	requireEABStoredNoSweep(t, spy, credB.ID)
}

// TestEABGRPCService_SystemTenantAndOperatorSeeOnlyTheirTenant: the system
// tenant and the local operator list the system tenant's credentials and are
// refused tenant-b's.
func TestEABGRPCService_SystemTenantAndOperatorSeeOnlyTheirTenant(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"system tenant": tokenCallerContext("system"),
		"operator":      operatorContext(),
	} {
		t.Run(name, func(t *testing.T) {
			service, svc, _, credB := newEABTwoTenantFixture(t)
			own := seedEABCredential(t, svc, "system", eab.StatusActive)
			tenants := listedEABTenants(t, service, ctx)
			if tenants["system"] != 1 || len(tenants) != 1 {
				t.Fatalf("unfiltered list = %v, want only the system tenant", tenants)
			}
			if _, err := service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: own.ID}); err != nil {
				t.Fatalf("get own credential: %v", err)
			}
			_, err := service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credB.ID})
			requireEABCode(t, "get tenant-b", err, codes.PermissionDenied)
		})
	}
}

// eabSystemSide is one EAB store, reached through the gRPC service and the
// MCP provider, that holds an active and an expired credential of the system
// tenant and of tenant-b.
type eabSystemSide struct {
	spy          *eabCleanupSpy
	grpc         *EABGRPCService
	mcp          *MCPServiceProvider
	own          *eab.Credential
	ownExpired   *eab.Credential
	other        *eab.Credential
	otherExpired *eab.Credential
}

// newEABSystemSide builds the store for a daemon whose configured system
// tenant is systemTenant.
func newEABSystemSide(t *testing.T, systemTenant string) eabSystemSide {
	t.Helper()
	spy := &eabCleanupSpy{fakeEABService: newFakeEABService()}
	del := &fakeEABDelivery{qrPayload: []byte("png"), url: "https://acme.example/enroll?kid=x", urlWithPath: "https://acme.example/p?kid=x"}
	f := eabSystemSide{
		spy:  spy,
		grpc: NewEABGRPCService(logging.DefaultLogger(), spy, del),
		mcp: NewMCPServiceProvider(&MCPServiceProviderConfig{
			EABService: spy, EABDelivery: del, PlatformTenantID: systemTenant,
		}),
		own:          seedEABCredential(t, spy.fakeEABService, "system", eab.StatusActive),
		ownExpired:   seedEABCredential(t, spy.fakeEABService, "system", eab.StatusActive),
		other:        seedEABCredential(t, spy.fakeEABService, "tenant-b", eab.StatusActive),
		otherExpired: seedEABCredential(t, spy.fakeEABService, "tenant-b", eab.StatusActive),
	}
	f.grpc.SetSystemTenant(systemTenant)
	expireEABCredential(t, f.ownExpired)
	expireEABCredential(t, f.otherExpired)
	spy.lastGenerate = eab.GenerateParams{}
	return f
}

// eabVerbCall is one EAB verb on one transport.
type eabVerbCall struct {
	name string
	call func(ctx context.Context) error
}

// eabVerbCalls builds every EAB verb of one transport. The verbs that take a
// credential take cred; create, list and cleanup name tenant.
type eabVerbCalls func(t *testing.T, f eabSystemSide, cred *eab.Credential, tenant string) []eabVerbCall

// errEABListedTenant reports a listed credential of another tenant.
func errEABListedTenant(got, want string) error {
	if got == want {
		return nil
	}
	return fmt.Errorf("listed a credential of tenant %q, want only %q", got, want)
}

// eabGRPCVerbs is every EABService RPC.
func eabGRPCVerbs(_ *testing.T, f eabSystemSide, cred *eab.Credential, tenant string) []eabVerbCall {
	hmacKey := base64.RawURLEncoding.EncodeToString(cred.HMACKey)
	list := func(profile uint64) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			resp, err := f.grpc.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{TenantId: tenant, ProfileId: profile})
			for _, c := range resp.GetCredentials() {
				err = errors.Join(err, errEABListedTenant(c.GetTenantId(), cred.TenantID))
			}
			return err
		}
	}
	return []eabVerbCall{
		{"create", func(ctx context.Context) error {
			_, err := f.grpc.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: tenant})
			return err
		}},
		{"list", list(0)},
		{"list by profile", list(1)},
		{"cleanup", func(ctx context.Context) error {
			_, err := f.grpc.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{TenantId: tenant})
			return err
		}},
		{"get", func(ctx context.Context) error {
			_, err := f.grpc.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: cred.ID})
			return err
		}},
		{"get by key id", func(ctx context.Context) error {
			_, err := f.grpc.GetCredentialByKeyID(ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: cred.KeyID})
			return err
		}},
		{"qr code", func(ctx context.Context) error {
			_, err := f.grpc.GetCredentialQRCode(ctx, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: cred.ID})
			return err
		}},
		{"enrollment url", func(ctx context.Context) error {
			_, err := f.grpc.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: cred.ID})
			return err
		}},
		{"validate", func(ctx context.Context) error {
			resp, err := f.grpc.ValidateCredential(ctx, &platformv1.ValidateEABCredentialRequest{KeyId: cred.KeyID, HmacKey: hmacKey})
			if err == nil && !resp.GetValid() {
				return errors.New("valid = false, want true")
			}
			return err
		}},
		{"revoke", func(ctx context.Context) error {
			_, err := f.grpc.RevokeCredential(ctx, &platformv1.RevokeEABCredentialRequest{CredentialId: cred.ID})
			return err
		}},
		{"mark used", func(ctx context.Context) error {
			_, err := f.grpc.MarkCredentialUsed(ctx, &platformv1.MarkEABCredentialUsedRequest{CredentialId: cred.ID})
			return err
		}},
		{"delete", func(ctx context.Context) error {
			_, err := f.grpc.DeleteCredential(ctx, &platformv1.DeleteEABCredentialRequest{CredentialId: cred.ID})
			return err
		}},
	}
}

// requireEABVerbsRefused requires codes.PermissionDenied from every verb of a
// daemon whose system tenant is systemTenant, for the credential pick returns
// and for a request naming tenant. A refused verb reaches neither Generate nor
// Validate, runs no store-wide cleanup and changes no stored credential.
func requireEABVerbsRefused(
	t *testing.T, ctx context.Context, verbs eabVerbCalls, systemTenant, tenant string,
	pick func(eabSystemSide) *eab.Credential,
) {
	t.Helper()
	count := len(verbs(t, newEABSystemSide(t, systemTenant), &eab.Credential{}, tenant))
	for i := range count {
		f := newEABSystemSide(t, systemTenant)
		before := snapshotEABStore(f.spy.fakeEABService)
		verb := verbs(t, f, pick(f), tenant)[i]

		requireEABCode(t, verb.name+" naming "+strconv.Quote(tenant), verb.call(ctx), codes.PermissionDenied)
		requireEABStoreUnchanged(t, verb.name, before, snapshotEABStore(f.spy.fakeEABService))
		if f.spy.storeWideCalls != 0 {
			t.Fatalf("%s ran the store-wide cleanup", verb.name)
		}
		if f.spy.lastValidateHMAC != nil {
			t.Fatalf("%s reached the store's Validate", verb.name)
		}
		if f.spy.lastGenerate.ProfileID != 0 || f.spy.lastGenerate.TenantID != "" {
			t.Fatalf("%s reached Generate: %+v", verb.name, f.spy.lastGenerate)
		}
	}
}

// requireEABAnotherTenantRefused requires every verb to refuse ctx's caller
// tenant-b, on a daemon whose system tenant is "system".
func requireEABAnotherTenantRefused(t *testing.T, ctx context.Context, verbs eabVerbCalls) {
	t.Helper()
	requireEABVerbsRefused(t, ctx, verbs, "system", "tenant-b",
		func(f eabSystemSide) *eab.Credential { return f.other })
}

// requireEABSystemTenantServed requires every verb to serve ctx's caller in
// the system tenant, whether the request names it or no tenant, and to leave
// tenant-b's credentials as they are.
func requireEABSystemTenantServed(t *testing.T, ctx context.Context, verbs eabVerbCalls) {
	t.Helper()
	count := len(verbs(t, newEABSystemSide(t, "system"), &eab.Credential{}, ""))
	for _, tenant := range []string{"", "system"} {
		for i := range count {
			f := newEABSystemSide(t, "system")
			before := snapshotEABStore(f.spy.fakeEABService)
			verb := verbs(t, f, f.own, tenant)[i]
			if err := verb.call(ctx); err != nil {
				t.Fatalf("%s naming %q: %v", verb.name, tenant, err)
			}
			requireEABVerbEffect(t, verb.name, f)

			after := snapshotEABStore(f.spy.fakeEABService)
			for _, id := range []uint64{f.other.ID, f.otherExpired.ID} {
				if !reflect.DeepEqual(after[id], before[id]) {
					t.Fatalf("%s naming %q changed tenant-b's credential %d", verb.name, tenant, id)
				}
			}
			if f.spy.storeWideCalls != 0 {
				t.Fatalf("%s naming %q ran the store-wide cleanup", verb.name, tenant)
			}
		}
	}
}

// requireEABVerbEffect checks what a served verb did to the system tenant's
// credentials.
func requireEABVerbEffect(t *testing.T, verb string, f eabSystemSide) {
	t.Helper()
	_, ownStored := f.spy.byID[f.own.ID]
	_, expiredStored := f.spy.byID[f.ownExpired.ID]
	switch verb {
	case "create":
		if got := f.spy.lastGenerate.TenantID; got != "system" {
			t.Fatalf("created for tenant %q, want system", got)
		}
	case "cleanup":
		if expiredStored || !ownStored {
			t.Fatalf("cleanup: expired stored = %v, active stored = %v, want false and true", expiredStored, ownStored)
		}
	case "revoke":
		if f.own.Status != eab.StatusRevoked {
			t.Fatalf("revoke: status = %v", f.own.Status)
		}
	case "mark used":
		if f.own.Status != eab.StatusUsed {
			t.Fatalf("mark used: status = %v", f.own.Status)
		}
	case "delete":
		if ownStored {
			t.Fatal("delete: the credential is still stored")
		}
	}
}

// TestEABGRPCService_SystemTenantForAnotherRefused: a caller of the system
// tenant is refused another tenant by every verb.
func TestEABGRPCService_SystemTenantForAnotherRefused(t *testing.T) {
	ctx := tokenCallerContext("system")
	requireEABAnotherTenantRefused(t, ctx, eabGRPCVerbs)
	requireEABSystemTenantServed(t, ctx, eabGRPCVerbs)
}

// TestEABGRPCService_OperatorActsInTheSystemTenant: every verb serves the
// local operator in the system tenant and refuses it another tenant.
func TestEABGRPCService_OperatorActsInTheSystemTenant(t *testing.T) {
	requireEABSystemTenantServed(t, operatorContext(), eabGRPCVerbs)
	requireEABAnotherTenantRefused(t, operatorContext(), eabGRPCVerbs)
}

// TestEABGRPCService_OperatorWithoutASystemTenantRefused: a daemon with no
// configured system tenant refuses the local operator every verb, for any
// tenant, for none, and for a credential that names no tenant.
func TestEABGRPCService_OperatorWithoutASystemTenantRefused(t *testing.T) {
	for _, tenant := range []string{"", "system", "tenant-b"} {
		requireEABVerbsRefused(t, operatorContext(), eabGRPCVerbs, "", tenant,
			func(f eabSystemSide) *eab.Credential { return f.other })
	}
	requireEABVerbsRefused(t, operatorContext(), eabGRPCVerbs, "", "",
		func(eabSystemSide) *eab.Credential { return &eab.Credential{ID: 404, KeyID: "missing"} })

	f := newEABSystemSide(t, "")
	unowned := seedEABCredential(t, f.spy.fakeEABService, "", eab.StatusActive)
	_, err := f.grpc.GetCredential(operatorContext(), &platformv1.GetEABCredentialRequest{CredentialId: unowned.ID})
	requireEABCode(t, "get a credential of no tenant", err, codes.PermissionDenied)
}

// TestEAB_CredentialOfNoTenantRefused: a credential that names no tenant
// belongs to no caller.
func TestEAB_CredentialOfNoTenantRefused(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"tenant":        tokenCallerContext("tenant-b"),
		"system tenant": tokenCallerContext("system"),
		"operator":      operatorContext(),
	} {
		f := newEABSystemSide(t, "system")
		unowned := seedEABCredential(t, f.spy.fakeEABService, "", eab.StatusActive)
		_, err := f.grpc.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: unowned.ID})
		requireEABCode(t, name+" gRPC get", err, codes.PermissionDenied)
		_, err = f.mcp.EABDeleteCredential(ctx, unowned.ID)
		requireEABCode(t, name+" MCP delete", err, codes.PermissionDenied)
	}
}

// TestEABGRPCService_RESTSession_SystemTenantForAnotherPermissionDenied: a
// REST session of the system tenant is refused another tenant by every verb
// and served in its own.
func TestEABGRPCService_RESTSession_SystemTenantForAnotherPermissionDenied(t *testing.T) {
	ctx := restSessionContext("system")
	requireEABAnotherTenantRefused(t, ctx, eabGRPCVerbs)
	requireEABSystemTenantServed(t, ctx, eabGRPCVerbs)
}

// TestEAB_CleanupNoTenant_NeverStoreWide: a cleanup that names no tenant
// deletes the expired credentials of the caller's tenant only, for every
// caller on the gRPC and the MCP surface.
func TestEAB_CleanupNoTenant_NeverStoreWide(t *testing.T) {
	surfaces := map[string]func(f eabSystemSide, ctx context.Context) error{
		"gRPC": func(f eabSystemSide, ctx context.Context) error {
			_, err := f.grpc.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{})
			return err
		},
		"MCP": func(f eabSystemSide, ctx context.Context) error {
			_, err := f.mcp.EABCleanupExpiredCredentials(ctx, "")
			return err
		},
	}
	callers := map[string]struct {
		ctx    context.Context
		tenant string
	}{
		"tenant":        {tokenCallerContext("tenant-b"), "tenant-b"},
		"system tenant": {tokenCallerContext("system"), "system"},
		"REST session":  {restSessionContext("system"), "system"},
		"operator":      {operatorContext(), "system"},
	}
	for surface, cleanup := range surfaces {
		for name, caller := range callers {
			t.Run(surface+" "+name, func(t *testing.T) {
				f := newEABSystemSide(t, "system")
				if err := cleanup(f, caller.ctx); err != nil {
					t.Fatalf("cleanup: %v", err)
				}
				if f.spy.storeWideCalls != 0 {
					t.Fatalf("the store-wide cleanup ran %d time(s)", f.spy.storeWideCalls)
				}
				for _, cred := range []*eab.Credential{f.own, f.ownExpired, f.other, f.otherExpired} {
					_, stored := f.spy.byID[cred.ID]
					want := cred.TenantID != caller.tenant || cred.Status != eab.StatusExpired
					if stored != want {
						t.Fatalf("tenant %s's %v credential: stored = %v, want %v", cred.TenantID, cred.Status, stored, want)
					}
				}
			})
		}
	}
}

// TestEABGRPCService_UnboundCallerWithoutPeerCredentialsRefused checks that a
// caller with neither a tenant binding nor kernel peer credentials is refused
// by every EAB entry point and changes nothing.
func TestEABGRPCService_UnboundCallerWithoutPeerCredentialsRefused(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := context.Background()

	_, err := service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{})
	requireEABCode(t, "list", err, codes.PermissionDenied)
	_, err = service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "get tenant-b", err, codes.PermissionDenied)
	_, err = service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-b"})
	requireEABCode(t, "create tenant-b", err, codes.PermissionDenied)
	_, err = service.RevokeCredential(ctx, &platformv1.RevokeEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "revoke tenant-b", err, codes.PermissionDenied)
	_, err = service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{})
	requireEABCode(t, "cleanup", err, codes.PermissionDenied)

	// Validation and reads are refused before the store answers: an unknown
	// id and a wrong HMAC get the same refusal as an existing credential, and
	// the store's Validate (which can save StatusExpired) is never reached.
	badHMAC := base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
	_, err = service.ValidateCredential(ctx, &platformv1.ValidateEABCredentialRequest{KeyId: "missing", HmacKey: badHMAC})
	requireEABCode(t, "validate unknown key", err, codes.PermissionDenied)
	_, err = service.ValidateCredential(ctx, &platformv1.ValidateEABCredentialRequest{KeyId: credB.KeyID, HmacKey: badHMAC})
	requireEABCode(t, "validate wrong hmac", err, codes.PermissionDenied)
	if svc.lastValidateHMAC != nil {
		t.Fatal("unbound caller reached the store's Validate")
	}
	_, err = service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: 404})
	requireEABCode(t, "get unknown", err, codes.PermissionDenied)
	_, err = service.GetCredentialByKeyID(ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: "nope"})
	requireEABCode(t, "get by unknown key id", err, codes.PermissionDenied)
	_, err = service.GetCredentialQRCode(ctx, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: 404})
	requireEABCode(t, "qr unknown", err, codes.PermissionDenied)
	_, err = service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: 404})
	requireEABCode(t, "enrollment url unknown", err, codes.PermissionDenied)
	requireEABUntouched(t, svc, credB.ID)
}

func TestEABCallerTenantScope(t *testing.T) {
	cases := []struct {
		name      string
		system    string
		caller    string
		bound     bool
		requested string
		want      string
		refused   bool
	}{
		{name: "unbound asking for another refused", system: "system", requested: "tenant-b", refused: true},
		{name: "unbound asking for the system tenant", system: "system", requested: "system", want: "system"},
		{name: "unbound with no request gets the system tenant", system: "system", want: "system"},
		{name: "unbound without a system tenant refused", refused: true},
		{name: "unbound without a system tenant asking for one refused", requested: "tenant-b", refused: true},
		{name: "bound empty caller refused", system: "system", bound: true, requested: "tenant-a", refused: true},
		{name: "bound empty caller no request refused", system: "system", bound: true, refused: true},
		{name: "empty system tenant and empty caller refused", bound: true, refused: true},
		{name: "system tenant asking for another refused", system: "system", caller: "system", bound: true, requested: "tenant-b", refused: true},
		{name: "system tenant asking for its own", system: "system", caller: "system", bound: true, requested: "system", want: "system"},
		{name: "system tenant with no request gets its own", system: "system", caller: "system", bound: true, want: "system"},
		{name: "empty system tenant makes no caller system", caller: "tenant-a", bound: true, requested: "tenant-b", refused: true},
		{name: "tenant with no request gets its own", system: "system", caller: "tenant-a", bound: true, want: "tenant-a"},
		{name: "tenant asking for its own", system: "system", caller: "tenant-a", bound: true, requested: "tenant-a", want: "tenant-a"},
		{name: "tenant asking for another refused", system: "system", caller: "tenant-a", bound: true, requested: "tenant-b", refused: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := eabTenantScope(tc.system, tc.caller, tc.bound, tc.requested)
			if tc.refused {
				var forbidden ErrIAMTenantForbidden
				if !errorAsIAMTenantForbidden(err, &forbidden) {
					t.Fatalf("err = %v, want ErrIAMTenantForbidden", err)
				}
				if forbidden.Requested != tc.requested {
					t.Fatalf("Requested = %q, want %q", forbidden.Requested, tc.requested)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("scope = %q, want %q", got, tc.want)
			}
		})
	}
}

func errorAsIAMTenantForbidden(err error, target *ErrIAMTenantForbidden) bool {
	forbidden, ok := err.(ErrIAMTenantForbidden)
	if ok {
		*target = forbidden
	}
	return ok
}

// requireEABCreateListCleanupRefused calls create, list and cleanup on
// service with ctx, each naming tenant, and requires every call to answer
// codes.PermissionDenied with the store untouched.
func requireEABCreateListCleanupRefused(t *testing.T, service *EABGRPCService, svc *fakeEABService, ctx context.Context, tenant string, keep uint64) {
	t.Helper()
	svc.lastGenerate = eab.GenerateParams{}
	svc.cleanupCount = 99
	before := len(svc.byID)

	_, err := service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: tenant})
	requireEABCode(t, "create "+tenant, err, codes.PermissionDenied)
	_, err = service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{TenantId: tenant})
	requireEABCode(t, "list "+tenant, err, codes.PermissionDenied)
	_, err = service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{TenantId: tenant})
	requireEABCode(t, "cleanup "+tenant, err, codes.PermissionDenied)

	if svc.lastGenerate.TenantID != "" || svc.lastGenerate.ProfileID != 0 {
		t.Fatalf("refused create reached Generate: %+v", svc.lastGenerate)
	}
	if len(svc.byID) != before {
		t.Fatalf("store size = %d after refused calls, want %d", len(svc.byID), before)
	}
	requireEABUntouched(t, svc, keep)
}

func TestEABGRPCService_CreateListCleanup_OtherTenantPermissionDenied(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	requireEABCreateListCleanupRefused(t, service, svc, tokenCallerContext("tenant-a"), "tenant-b", credB.ID)
}

func TestEABGRPCService_CreateListCleanup_EmptyCallerTenantPermissionDenied(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := tokenCallerContext("")
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "tenant-b", credB.ID)
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "", credB.ID)
}

func TestEABGRPCService_CreateListCleanup_UnixPeerOtherUIDPermissionDenied(t *testing.T) {
	uid := uint32(4242424)
	if int(uid) == os.Getuid() {
		uid++
	}
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: uid})
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "tenant-b", credB.ID)
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "", credB.ID)
}

// TestScopeEABTenant_MatchesMethod compares the shared decision function with
// the gRPC service's method for the rows of TestEABCallerTenantScope; it states
// no expected standing of its own.
func TestScopeEABTenant_MatchesMethod(t *testing.T) {
	cases := []struct {
		system, caller, requested string
		bound                     bool
	}{
		{system: "system", requested: "tenant-b"},
		{system: "system"},
		{system: "system", bound: true, requested: "tenant-a"},
		{system: "system", bound: true},
		{bound: true},
		{system: "system", caller: "system", bound: true, requested: "tenant-b"},
		{system: "system", caller: "system", bound: true},
		{caller: "tenant-a", bound: true, requested: "tenant-b"},
		{system: "system", caller: "tenant-a", bound: true},
		{system: "system", caller: "tenant-a", bound: true, requested: "tenant-a"},
		{system: "system", caller: "tenant-a", bound: true, requested: "tenant-b"},
	}
	for _, tc := range cases {
		ctx := operatorContext()
		if tc.bound {
			ctx = tokenCallerContext(tc.caller)
		}
		service, _, _ := newEABGRPCFixture()
		service.SetSystemTenant(tc.system)
		fromFunc, funcErr := scopeEABTenant(ctx, tc.system, tc.requested)
		fromMethod, methodErr := service.scopeTenant(ctx, tc.requested)
		if fromFunc != fromMethod || status.Code(funcErr) != status.Code(methodErr) {
			t.Fatalf("%+v: scopeEABTenant = (%q, %v), scopeTenant = (%q, %v)",
				tc, fromFunc, funcErr, fromMethod, methodErr)
		}
	}
}
