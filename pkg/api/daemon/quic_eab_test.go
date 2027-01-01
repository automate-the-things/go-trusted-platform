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
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// =============================================================================
// Test Helpers
// =============================================================================

// newEABQUICHandler builds a QUIC handler backed by an EABGRPCService
// over the shared fakes. A nil servicer exercises the unavailable guard.
func newEABQUICHandler(t *testing.T, configured bool) (*QUICServiceHandler, *fakeEABService, *fakeEABDelivery) {
	t.Helper()
	handler := newTestQUICServiceHandler(nil)
	if !configured {
		return handler, nil, nil
	}
	grpcSvc, svc, del := newEABGRPCFixture()
	handler.SetEABService(grpcSvc)
	return handler, svc, del
}

// eabQUICRequest builds an OpProvisioningCategory request carrying an
// EAB sub-opcode and optional pb body, encoded exactly as the SDK QUIC
// transport does (the platformv1 proto struct directly).
func eabQUICRequest(t *testing.T, sub byte, body interface{}) *quicwire.Request {
	t.Helper()
	payload := []byte{sub}
	if body != nil {
		encoded, err := quicwire.EncodePayload(body)
		if err != nil {
			t.Fatalf("encode %T: %v", body, err)
		}
		payload = append(payload, encoded...)
	}
	return &quicwire.Request{Opcode: quicwire.OpProvisioningCategory, Payload: payload}
}

// decodeEABOK asserts StatusOK and decodes the response payload.
func decodeEABOK(t *testing.T, resp *quicwire.Response, out interface{}) {
	t.Helper()
	if resp.Status != quicwire.StatusOK {
		t.Fatalf("expected StatusOK, got 0x%02x (payload: %s)", resp.Status, resp.Payload)
	}
	if err := quicwire.DecodePayload(resp.Payload, out); err != nil {
		t.Fatalf("decode response into %T: %v", out, err)
	}
}

// =============================================================================
// Sub-opcode allocation
// =============================================================================

// TestEABSubOpcodesDoNotCollideWithProvisioning pins the shared-category
// contract: no EAB sub-opcode may collide with a config delivery
// sub-opcode, because both families multiplex under 0xCF.
func TestEABSubOpcodesDoNotCollideWithProvisioning(t *testing.T) {
	provisioningSubs := map[byte]string{
		quicwire.ProvisioningSubGetNonce:       "GetNonce",
		quicwire.ProvisioningSubFetchConfig:    "FetchConfig",
		quicwire.ProvisioningSubSignDigest:     "SignDigest",
		quicwire.ProvisioningSubPollSession:    "PollSession",
		quicwire.ProvisioningSubFulfillSession: "FulfillSession",
		quicwire.ProvisioningSubListSessions:   "ListSessions",
		quicwire.ProvisioningSubGetSession:     "GetSession",
	}
	for sub := range eabQUICDispatch {
		if name, clash := provisioningSubs[sub]; clash {
			t.Errorf("EAB sub-opcode 0x%02x collides with provisioning %s", sub, name)
		}
	}
	if len(eabQUICDispatch) != 11 {
		t.Errorf("expected 11 EAB sub-opcodes, got %d", len(eabQUICDispatch))
	}
}

// =============================================================================
// Guards
// =============================================================================

func TestEABQUIC_NilServiceUnavailable(t *testing.T) {
	handler, _, _ := newEABQUICHandler(t, false)
	resp := handler.HandleRequest(context.Background(),
		eabQUICRequest(t, quicwire.EABSubGetCredential, &platformv1.GetEABCredentialRequest{CredentialId: 1}))
	if resp.Status != quicwire.StatusUnavailable {
		t.Errorf("expected StatusUnavailable, got 0x%02x", resp.Status)
	}
}

func TestEABQUIC_NonEABSubFallsThroughToProvisioning(t *testing.T) {
	// A provisioning sub-opcode on a handler with only EAB wired must
	// reach the config delivery guard (unavailable), NOT the EAB path.
	handler, _, _ := newEABQUICHandler(t, true)
	resp := handler.HandleRequest(context.Background(),
		eabQUICRequest(t, quicwire.ProvisioningSubGetNonce, nil))
	if resp.Status != quicwire.StatusUnavailable {
		t.Errorf("expected config delivery unavailable, got 0x%02x", resp.Status)
	}
}

func TestEABQUIC_UnknownSubOpcode(t *testing.T) {
	// 0x7F is in neither dispatch family, so the authorization guard
	// refuses it before dispatch.
	handler, _, _ := newEABQUICHandler(t, true)
	resp := handler.HandleRequest(context.Background(), eabQUICRequest(t, 0x7F, nil))
	if resp.Status != quicwire.StatusPermissionDenied {
		t.Errorf("expected StatusPermissionDenied, got 0x%02x", resp.Status)
	}
	// Past the guard it falls through to the config delivery dispatcher,
	// whose nil-service guard fires first on this EAB-only handler.
	resp = handler.handleProvisioningCategory(context.Background(), eabQUICRequest(t, 0x7F, nil))
	if resp.Status != quicwire.StatusUnavailable {
		t.Errorf("handler: expected StatusUnavailable (config delivery guard), got 0x%02x", resp.Status)
	}
}

func TestEABQUIC_MalformedPayloadInvalidRequest(t *testing.T) {
	handler, _, _ := newEABQUICHandler(t, true)
	resp := handler.HandleRequest(context.Background(), &quicwire.Request{
		Opcode:  quicwire.OpProvisioningCategory,
		Payload: append([]byte{quicwire.EABSubGetCredential}, 0xc1, 0xc1, 0xc1),
	})
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected StatusInvalidRequest, got 0x%02x", resp.Status)
	}
}

// =============================================================================
// Round Trips (pb encode -> QUIC dispatch -> pb decode)
// =============================================================================

func TestEABQUIC_CreateGetRoundTrip(t *testing.T) {
	handler, _, _ := newEABQUICHandler(t, true)
	ctx := operatorContext()

	var createResp platformv1.CreateEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubCreateCredential,
		&platformv1.CreateEABCredentialRequest{
			ProfileId:        7,
			TenantId:         "system",
			ExpiresInSeconds: 3600,
		})), &createResp)
	if createResp.GetCredential().GetHmacKey() == "" {
		t.Error("expected hmac_key on create")
	}
	id := createResp.GetCredential().GetId()
	if id == 0 {
		t.Fatal("expected non-zero id")
	}

	var getResp platformv1.GetEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubGetCredential,
		&platformv1.GetEABCredentialRequest{CredentialId: id})), &getResp)
	if getResp.GetCredential().GetId() != id {
		t.Errorf("get id = %d, want %d", getResp.GetCredential().GetId(), id)
	}
	if getResp.GetCredential().GetHmacKey() != "" {
		t.Error("get leaked hmac_key")
	}

	var byKeyResp platformv1.GetEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubGetCredentialByKeyID,
		&platformv1.GetEABCredentialByKeyIDRequest{
			KeyId: createResp.GetCredential().GetKeyId(),
		})), &byKeyResp)
	if byKeyResp.GetCredential().GetId() != id {
		t.Errorf("get-by-key id = %d, want %d", byKeyResp.GetCredential().GetId(), id)
	}
}

func TestEABQUIC_ListRoundTrip(t *testing.T) {
	handler, svc, _ := newEABQUICHandler(t, true)
	ctx := operatorContext()
	_, _ = svc.Generate(ctx, eab.GenerateParams{ProfileID: 1, TenantID: "system"})
	_, _ = svc.Generate(ctx, eab.GenerateParams{ProfileID: 1, TenantID: "system"})
	_, _ = svc.Generate(ctx, eab.GenerateParams{ProfileID: 2, TenantID: "t2"})

	var listResp platformv1.ListEABCredentialsResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubListCredentials,
		&platformv1.ListEABCredentialsRequest{
			TenantId:   "system",
			Pagination: &platformv1.PaginationRequest{Page: 1, PageSize: 1},
		})), &listResp)
	if listResp.GetTotal() != 2 {
		t.Errorf("total = %d, want 2", listResp.GetTotal())
	}
	if len(listResp.GetCredentials()) != 1 {
		t.Errorf("page size = %d, want 1", len(listResp.GetCredentials()))
	}
	if listResp.GetPagination().GetTotalPages() != 2 {
		t.Errorf("total pages = %d, want 2", listResp.GetPagination().GetTotalPages())
	}
}

func TestEABQUIC_ValidateRoundTrip(t *testing.T) {
	handler, svc, _ := newEABQUICHandler(t, true)
	ctx := operatorContext()
	cred, _ := svc.Generate(ctx, eab.GenerateParams{ProfileID: 1, TenantID: "system"})

	var validResp platformv1.ValidateEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubValidateCredential,
		&platformv1.ValidateEABCredentialRequest{
			KeyId:   cred.KeyID,
			HmacKey: base64.RawURLEncoding.EncodeToString(cred.HMACKey),
		})), &validResp)
	if !validResp.GetValid() {
		t.Error("expected valid=true")
	}

	// Unknown key: in-band valid=false, still StatusOK.
	var invalidResp platformv1.ValidateEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubValidateCredential,
		&platformv1.ValidateEABCredentialRequest{
			KeyId:   "missing",
			HmacKey: base64.RawURLEncoding.EncodeToString([]byte{1}),
		})), &invalidResp)
	if invalidResp.GetValid() {
		t.Error("expected valid=false")
	}

	// Malformed base64 maps to StatusInvalidArgument via the shared
	// gRPC-code translation.
	resp := handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubValidateCredential,
		&platformv1.ValidateEABCredentialRequest{KeyId: "k", HmacKey: "!!!"}))
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("bad base64: expected StatusInvalidArgument, got 0x%02x", resp.Status)
	}
}

func TestEABQUIC_LifecycleRoundTrip(t *testing.T) {
	handler, svc, _ := newEABQUICHandler(t, true)
	ctx := operatorContext()
	cred, _ := svc.Generate(ctx, eab.GenerateParams{ProfileID: 1, TenantID: "system"})

	var usedResp platformv1.MarkEABCredentialUsedResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubMarkCredentialUsed,
		&platformv1.MarkEABCredentialUsedRequest{CredentialId: cred.ID})), &usedResp)
	if !usedResp.GetStatus().GetSuccess() {
		t.Error("mark-used: expected success")
	}

	var revokeResp platformv1.RevokeEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubRevokeCredential,
		&platformv1.RevokeEABCredentialRequest{CredentialId: cred.ID, RevokerId: 9})), &revokeResp)
	if !revokeResp.GetStatus().GetSuccess() {
		t.Error("revoke: expected success")
	}

	var deleteResp platformv1.DeleteEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubDeleteCredential,
		&platformv1.DeleteEABCredentialRequest{CredentialId: cred.ID})), &deleteResp)
	if !deleteResp.GetStatus().GetSuccess() {
		t.Error("delete: expected success")
	}

	// Second delete: NotFound via the shared error translation.
	resp := handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubDeleteCredential,
		&platformv1.DeleteEABCredentialRequest{CredentialId: cred.ID}))
	if resp.Status != quicwire.StatusNotFound {
		t.Errorf("second delete: expected StatusNotFound, got 0x%02x", resp.Status)
	}
}

func TestEABQUIC_DeliveryRoundTrip(t *testing.T) {
	handler, svc, del := newEABQUICHandler(t, true)
	ctx := operatorContext()
	cred, _ := svc.Generate(ctx, eab.GenerateParams{ProfileID: 1, TenantID: "system"})

	var qrResp platformv1.GetEABCredentialQRCodeResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubGetCredentialQRCode,
		&platformv1.GetEABCredentialQRCodeRequest{CredentialId: cred.ID, Size: 128})), &qrResp)
	if string(qrResp.GetQrCode()) != string(del.qrPayload) {
		t.Error("qr payload mismatch")
	}
	if qrResp.GetContentType() != "image/png" {
		t.Errorf("content_type = %q", qrResp.GetContentType())
	}
	if del.lastSize != 128 {
		t.Errorf("size not threaded: %d", del.lastSize)
	}

	var urlResp platformv1.GetEABEnrollmentURLResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubGetEnrollmentURL,
		&platformv1.GetEABEnrollmentURLRequest{CredentialId: cred.ID})), &urlResp)
	if urlResp.GetUrl() != del.url {
		t.Errorf("url = %q, want %q", urlResp.GetUrl(), del.url)
	}
}

func TestEABQUIC_CleanupRoundTrip(t *testing.T) {
	handler, svc, _ := newEABQUICHandler(t, true)
	svc.cleanupCount = 9
	for range 3 {
		expireEABCredential(t, seedEABCredential(t, svc, "system", eab.StatusActive))
	}
	other := seedEABCredential(t, svc, "t2", eab.StatusActive)
	expireEABCredential(t, other)

	var cleanupResp platformv1.CleanupExpiredEABCredentialsResponse
	decodeEABOK(t, handler.HandleRequest(operatorContext(),
		eabQUICRequest(t, quicwire.EABSubCleanupExpiredCredentials,
			&platformv1.CleanupExpiredEABCredentialsRequest{})), &cleanupResp)
	if cleanupResp.GetDeletedCount() != 3 {
		t.Errorf("deleted_count = %d, want 3", cleanupResp.GetDeletedCount())
	}
	if _, kept := svc.byID[other.ID]; !kept || len(svc.byID) != 1 {
		t.Errorf("store holds %d credentials, want only tenant t2's", len(svc.byID))
	}
}

// eabQUICVerbs is every EAB sub-opcode, in the order of eabGRPCVerbs. A
// refusal comes back as codes.PermissionDenied.
func eabQUICVerbs(t *testing.T, f eabSystemSide, cred *eab.Credential, tenant string) []eabVerbCall {
	t.Helper()
	handler := newTestQUICServiceHandler(nil)
	handler.SetEABService(f.grpc)
	send := func(ctx context.Context, sub byte, body interface{}) (*quicwire.Response, error) {
		resp := handler.HandleRequest(ctx, eabQUICRequest(t, sub, body))
		switch resp.Status {
		case quicwire.StatusOK:
			return resp, nil
		case quicwire.StatusPermissionDenied:
			return nil, status.Error(codes.PermissionDenied, string(resp.Payload))
		default:
			return nil, fmt.Errorf("status 0x%02x: %s", resp.Status, resp.Payload)
		}
	}
	verb := func(sub byte, body interface{}) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := send(ctx, sub, body)
			return err
		}
	}
	list := func(profile uint64) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			resp, err := send(ctx, quicwire.EABSubListCredentials,
				&platformv1.ListEABCredentialsRequest{TenantId: tenant, ProfileId: profile})
			if err != nil {
				return err
			}
			var out platformv1.ListEABCredentialsResponse
			decodeEABOK(t, resp, &out)
			for _, c := range out.GetCredentials() {
				err = errors.Join(err, errEABListedTenant(c.GetTenantId(), cred.TenantID))
			}
			return err
		}
	}
	return []eabVerbCall{
		{"create", verb(quicwire.EABSubCreateCredential, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: tenant})},
		{"list", list(0)},
		{"list by profile", list(1)},
		{"cleanup", verb(quicwire.EABSubCleanupExpiredCredentials, &platformv1.CleanupExpiredEABCredentialsRequest{TenantId: tenant})},
		{"get", verb(quicwire.EABSubGetCredential, &platformv1.GetEABCredentialRequest{CredentialId: cred.ID})},
		{"get by key id", verb(quicwire.EABSubGetCredentialByKeyID, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: cred.KeyID})},
		{"qr code", verb(quicwire.EABSubGetCredentialQRCode, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: cred.ID})},
		{"enrollment url", verb(quicwire.EABSubGetEnrollmentURL, &platformv1.GetEABEnrollmentURLRequest{CredentialId: cred.ID})},
		{"validate", verb(quicwire.EABSubValidateCredential, &platformv1.ValidateEABCredentialRequest{
			KeyId: cred.KeyID, HmacKey: base64.RawURLEncoding.EncodeToString(cred.HMACKey),
		})},
		{"revoke", verb(quicwire.EABSubRevokeCredential, &platformv1.RevokeEABCredentialRequest{CredentialId: cred.ID})},
		{"mark used", verb(quicwire.EABSubMarkCredentialUsed, &platformv1.MarkEABCredentialUsedRequest{CredentialId: cred.ID})},
		{"delete", verb(quicwire.EABSubDeleteCredential, &platformv1.DeleteEABCredentialRequest{CredentialId: cred.ID})},
	}
}

// TestEABQUIC_SystemTenantForAnother_PermissionDenied: a QUIC caller of the
// system tenant that holds every EAB scope is refused another tenant by every
// verb and served in its own.
func TestEABQUIC_SystemTenantForAnother_PermissionDenied(t *testing.T) {
	ctx := eabQUICCaller("system")
	requireEABAnotherTenantRefused(t, ctx, eabQUICVerbs)
	requireEABSystemTenantServed(t, ctx, eabQUICVerbs)
}

// seedEABQUICTenantB returns a QUIC handler over a cleanup spy whose EAB
// store holds an active tenant-a and an expired tenant-b credential, for
// the cross-tenant refusal pins below.
func seedEABQUICTenantB(t *testing.T) (*QUICServiceHandler, *eabCleanupSpy, *eab.Credential) {
	t.Helper()
	handler, _, _ := newEABQUICHandler(t, true)
	service, spy, credB := newEABCleanupSpyFixture(t)
	handler.SetEABService(service)
	return handler, spy, credB
}

func requireEABQUICPermissionDenied(t *testing.T, what string, resp *quicwire.Response) {
	t.Helper()
	if resp.Status != quicwire.StatusPermissionDenied {
		t.Fatalf("%s: status = 0x%02x (payload: %s), want StatusPermissionDenied 0x%02x",
			what, resp.Status, resp.Payload, quicwire.StatusPermissionDenied)
	}
}

// eabQUICCaller is a QUIC platform-token caller bound to tenantID that
// holds every EAB scope, so a refusal it meets is the tenant check and
// not the scope gate. It sets the QUIC context key, not the gRPC one.
func eabQUICCaller(tenantID string) context.Context {
	return quicTokenCtx(tenantID, "eab:read", "eab:write", "eab:delete")
}

func requireEABQUICOK(t *testing.T, what string, resp *quicwire.Response) {
	t.Helper()
	if resp.Status != quicwire.StatusOK {
		t.Fatalf("%s: status = 0x%02x (payload: %s), want StatusOK", what, resp.Status, resp.Payload)
	}
}

func TestEABQUIC_CreateOtherTenant_PermissionDenied(t *testing.T) {
	handler, spy, credB := seedEABQUICTenantB(t)
	before := snapshotEABStore(spy.fakeEABService)

	resp := handler.HandleRequest(eabQUICCaller("tenant-a"),
		eabQUICRequest(t, quicwire.EABSubCreateCredential,
			&platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-b"}))
	requireEABQUICPermissionDenied(t, "create tenant-b", resp)
	requireEABStoredNoSweep(t, spy, credB.ID)
	requireEABStoreUnchanged(t, "create tenant-b", before, snapshotEABStore(spy.fakeEABService))
}

func TestEABQUIC_ListOtherTenant_PermissionDenied(t *testing.T) {
	handler, spy, credB := seedEABQUICTenantB(t)
	before := snapshotEABStore(spy.fakeEABService)

	resp := handler.HandleRequest(eabQUICCaller("tenant-a"),
		eabQUICRequest(t, quicwire.EABSubListCredentials,
			&platformv1.ListEABCredentialsRequest{TenantId: "tenant-b"}))
	requireEABQUICPermissionDenied(t, "list tenant-b", resp)
	requireEABStoredNoSweep(t, spy, credB.ID)
	requireEABStoreUnchanged(t, "list tenant-b", before, snapshotEABStore(spy.fakeEABService))
}

// snapshotEABStore copies every stored credential by value, so an
// in-place mutation of a stored credential after the snapshot shows up as
// a difference (slice 3 of #2008: a refused list leaves the store as it was).
func snapshotEABStore(svc *fakeEABService) map[uint64]eab.Credential {
	out := make(map[uint64]eab.Credential, len(svc.byID))
	for id, cred := range svc.byID {
		snap := *cred
		// Clone the key: a struct copy shares the slice, so an in-place
		// change to the stored key would show in both snapshots.
		snap.HMACKey = bytes.Clone(cred.HMACKey)
		out[id] = snap
	}
	return out
}

// requireEABStoreUnchanged fails when the store size or any stored
// credential differs between the two snapshots.
func requireEABStoreUnchanged(t *testing.T, what string, before, after map[uint64]eab.Credential) {
	t.Helper()
	if len(after) != len(before) {
		t.Fatalf("%s: store holds %d credentials, want %d", what, len(after), len(before))
	}
	for id, want := range before {
		got, ok := after[id]
		if !ok {
			t.Fatalf("%s: credential %d was removed", what, id)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: credential %d changed: %+v, want %+v", what, id, got, want)
		}
	}
}

// TestSnapshotEABStore_IndependentOfStore proves a snapshot does not
// share mutable state with the stored credentials: an in-place change
// to a stored HMAC key after the snapshot must show up as a difference,
// or requireEABStoreUnchanged could miss a refused request that clears
// or overwrites key bytes (docs/plans/2008.md slice 3).
func TestSnapshotEABStore_IndependentOfStore(t *testing.T) {
	_, spy, credB := seedEABQUICTenantB(t)
	if len(credB.HMACKey) == 0 {
		t.Fatalf("fixture: tenant-b credential %d has no HMAC key", credB.ID)
	}
	before := snapshotEABStore(spy.fakeEABService)

	for i := range spy.byID[credB.ID].HMACKey {
		spy.byID[credB.ID].HMACKey[i] ^= 0xFF
	}
	if reflect.DeepEqual(before[credB.ID], *spy.byID[credB.ID]) {
		t.Fatalf("snapshot of credential %d followed an in-place HMAC key change", credB.ID)
	}
}

func TestEABQUIC_CleanupOtherTenant_PermissionDenied(t *testing.T) {
	handler, spy, credB := seedEABQUICTenantB(t)
	credA := expireEABTenantCredential(t, spy, "tenant-a")
	before := snapshotEABStore(spy.fakeEABService)

	resp := handler.HandleRequest(eabQUICCaller("tenant-a"),
		eabQUICRequest(t, quicwire.EABSubCleanupExpiredCredentials,
			&platformv1.CleanupExpiredEABCredentialsRequest{TenantId: "tenant-b"}))
	requireEABQUICPermissionDenied(t, "cleanup tenant-b", resp)
	requireEABRefusedCleanupUntouched(t, spy, credA, credB)
	requireEABStoreUnchanged(t, "cleanup tenant-b", before, snapshotEABStore(spy.fakeEABService))
}

// TestEABQUIC_OwnTenant_Succeeds is the control for the refusals above:
// the same caller and context naming its own tenant is served, so the
// refusals come from the tenant check and not from the context or scopes.
func TestEABQUIC_OwnTenant_Succeeds(t *testing.T) {
	handler, spy, credB := seedEABQUICTenantB(t)
	ctx := eabQUICCaller("tenant-a")

	resp := handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubCreateCredential,
		&platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-a"}))
	requireEABQUICOK(t, "create tenant-a", resp)
	if got := spy.lastGenerate.TenantID; got != "tenant-a" {
		t.Fatalf("created for tenant %q, want tenant-a", got)
	}

	resp = handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubListCredentials,
		&platformv1.ListEABCredentialsRequest{TenantId: "tenant-a"}))
	requireEABQUICOK(t, "list tenant-a", resp)
	var listResp platformv1.ListEABCredentialsResponse
	decodeEABOK(t, resp, &listResp)
	// The seeded tenant-a credential and the one just created must both be
	// listed: an empty answer would hide a filter that drops the caller's own.
	want := map[uint64]bool{}
	for id, cred := range spy.byID {
		if cred.TenantID == "tenant-a" {
			want[id] = true
		}
	}
	if len(want) != 2 {
		t.Fatalf("fixture: tenant-a has %d stored credentials, want 2", len(want))
	}
	got := map[uint64]bool{}
	for _, c := range listResp.GetCredentials() {
		if c.GetTenantId() != "tenant-a" {
			t.Fatalf("list tenant-a returned a %q credential", c.GetTenantId())
		}
		got[c.GetId()] = true
	}
	if len(got) != len(want) {
		t.Fatalf("list tenant-a ids = %v, want %v", got, want)
	}
	for id := range want {
		if !got[id] {
			t.Fatalf("list tenant-a ids = %v, missing own credential %d", got, id)
		}
	}

	// Expire one tenant-a credential so a cleanup that returns StatusOK
	// without cleaning the named tenant is caught.
	var expiredA uint64
	for id := range want {
		expiredA = id
		break
	}
	expireEABCredential(t, spy.byID[expiredA])

	resp = handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubCleanupExpiredCredentials,
		&platformv1.CleanupExpiredEABCredentialsRequest{TenantId: "tenant-a"}))
	requireEABQUICOK(t, "cleanup tenant-a", resp)
	var cleanupResp platformv1.CleanupExpiredEABCredentialsResponse
	decodeEABOK(t, resp, &cleanupResp)
	if got := cleanupResp.GetDeletedCount(); got != 1 {
		t.Fatalf("cleanup tenant-a deleted_count = %d, want 1", got)
	}
	if _, ok := spy.byID[expiredA]; ok {
		t.Fatalf("tenant-a's expired credential %d survived the cleanup", expiredA)
	}
	requireEABStoredNoSweep(t, spy, credB.ID)
}

// A tenant-bound caller's cleanup with no tenant never runs the store-wide
// cleanup. What it does instead is the owner's question Q2 (plan line 144),
// so only the store-wide call count and tenant-b's expired credential are
// pinned.
func TestEABQUIC_CleanupNoTenant_TenantBoundNeverStoreWide(t *testing.T) {
	handler, spy, credB := seedEABQUICTenantB(t)

	_ = handler.HandleRequest(eabQUICCaller("tenant-a"),
		eabQUICRequest(t, quicwire.EABSubCleanupExpiredCredentials,
			&platformv1.CleanupExpiredEABCredentialsRequest{}))
	requireEABStoredNoSweep(t, spy, credB.ID)
}

// TestEABQUIC_TimestampRoundTrip pins that pb Timestamp messages survive
// the msgpack field-name codec both ways.
func TestEABQUIC_TimestampRoundTrip(t *testing.T) {
	handler, svc, _ := newEABQUICHandler(t, true)
	ctx := operatorContext()
	cred, _ := svc.Generate(ctx, eab.GenerateParams{
		ProfileID: 1,
		TenantID:  "system",
		ExpiresIn: time.Hour,
	})

	var getResp platformv1.GetEABCredentialResponse
	decodeEABOK(t, handler.HandleRequest(ctx, eabQUICRequest(t, quicwire.EABSubGetCredential,
		&platformv1.GetEABCredentialRequest{CredentialId: cred.ID})), &getResp)
	if got := getResp.GetCredential().GetCreatedAt().AsTime().Unix(); got != cred.CreatedAt.Unix() {
		t.Errorf("created_at = %d, want %d", got, cred.CreatedAt.Unix())
	}
	if got := getResp.GetCredential().GetExpiresAt().AsTime().Unix(); got != cred.ExpiresAt.Unix() {
		t.Errorf("expires_at = %d, want %d", got, cred.ExpiresAt.Unix())
	}
}
