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

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// eabServer records the List and Get requests and answers with the
// configured responses or err.
type eabServer struct {
	platformv1.UnimplementedEABServiceServer
	gotList *platformv1.ListEABCredentialsRequest
	gotGet  *platformv1.GetEABCredentialRequest
	gotKey  *platformv1.GetEABCredentialByKeyIDRequest
	gotURL  *platformv1.GetEABEnrollmentURLRequest
	gotQR   *platformv1.GetEABCredentialQRCodeRequest
	list    *platformv1.ListEABCredentialsResponse
	get     *platformv1.GetEABCredentialResponse
	url     *platformv1.GetEABEnrollmentURLResponse
	qr      *platformv1.GetEABCredentialQRCodeResponse
	gotUsed *platformv1.MarkEABCredentialUsedRequest
	used    *platformv1.MarkEABCredentialUsedResponse
	gotRev  *platformv1.RevokeEABCredentialRequest
	rev     *platformv1.RevokeEABCredentialResponse
	gotDel  *platformv1.DeleteEABCredentialRequest
	del     *platformv1.DeleteEABCredentialResponse
	gotCln  *platformv1.CleanupExpiredEABCredentialsRequest
	cln     *platformv1.CleanupExpiredEABCredentialsResponse
	gotVal  *platformv1.ValidateEABCredentialRequest
	val     *platformv1.ValidateEABCredentialResponse
	gotCrt  *platformv1.CreateEABCredentialRequest
	crt     *platformv1.CreateEABCredentialResponse
	err     error
}

func (s *eabServer) CleanupExpiredCredentials(_ context.Context, req *platformv1.CleanupExpiredEABCredentialsRequest) (*platformv1.CleanupExpiredEABCredentialsResponse, error) {
	s.gotCln = req
	return s.cln, s.err
}

func (s *eabServer) MarkCredentialUsed(_ context.Context, req *platformv1.MarkEABCredentialUsedRequest) (*platformv1.MarkEABCredentialUsedResponse, error) {
	s.gotUsed = req
	return s.used, s.err
}

func (s *eabServer) RevokeCredential(_ context.Context, req *platformv1.RevokeEABCredentialRequest) (*platformv1.RevokeEABCredentialResponse, error) {
	s.gotRev = req
	return s.rev, s.err
}

func (s *eabServer) DeleteCredential(_ context.Context, req *platformv1.DeleteEABCredentialRequest) (*platformv1.DeleteEABCredentialResponse, error) {
	s.gotDel = req
	return s.del, s.err
}

func (s *eabServer) ListCredentials(_ context.Context, req *platformv1.ListEABCredentialsRequest) (*platformv1.ListEABCredentialsResponse, error) {
	s.gotList = req
	return s.list, s.err
}

func (s *eabServer) GetCredential(_ context.Context, req *platformv1.GetEABCredentialRequest) (*platformv1.GetEABCredentialResponse, error) {
	s.gotGet = req
	return s.get, s.err
}

func (s *eabServer) GetCredentialByKeyID(_ context.Context, req *platformv1.GetEABCredentialByKeyIDRequest) (*platformv1.GetEABCredentialResponse, error) {
	s.gotKey = req
	return s.get, s.err
}

func (s *eabServer) GetEnrollmentURL(_ context.Context, req *platformv1.GetEABEnrollmentURLRequest) (*platformv1.GetEABEnrollmentURLResponse, error) {
	s.gotURL = req
	return s.url, s.err
}

// eabBindingOver returns an EABBinding whose client reaches server through
// the SDK's embedded transport.
func eabBindingOver(t *testing.T, server platformv1.EABServiceServer) *EABBinding {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{
			Daemon: platformv1.UnimplementedPlatformDaemonServer{},
			EAB:    server,
		}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	conn.SetClient(&cl)
	return NewEABBinding(logger, conn)
}

// The desktop credential list sends the tenant and the active-only filter
// and returns the credentials with the server's total (#2050).
func TestEABBinding_ListCredentialsReturnsTheCredentials(t *testing.T) {
	server := &eabServer{list: &platformv1.ListEABCredentialsResponse{
		Credentials: []*platformv1.EABCredential{{Id: 7, KeyId: "kid-7", TenantId: "t1"}},
		Total:       1,
	}}
	binding := eabBindingOver(t, server)

	result, err := binding.ListCredentials("t1", true)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if server.gotList.GetTenantId() != "t1" || !server.gotList.GetActiveOnly() {
		t.Fatalf("request = %v, want tenant t1 and active only", server.gotList)
	}
	if result.Total != 1 || len(result.Credentials) != 1 || result.Credentials[0].GetKeyId() != "kid-7" {
		t.Fatalf("result = %+v, want the one credential kid-7", result)
	}
}

func TestEABBinding_GetCredentialReturnsTheCredential(t *testing.T) {
	server := &eabServer{get: &platformv1.GetEABCredentialResponse{
		Credential: &platformv1.EABCredential{Id: 9, KeyId: "kid-9"},
	}}
	binding := eabBindingOver(t, server)

	cred, err := binding.GetCredential(9)
	if err != nil {
		t.Fatalf("GetCredential: %v", err)
	}
	if server.gotGet.GetCredentialId() != 9 {
		t.Fatalf("request = %v, want credential 9", server.gotGet)
	}
	if cred.GetId() != 9 || cred.GetKeyId() != "kid-9" {
		t.Fatalf("credential = %+v, want id 9 kid-9", cred)
	}
}

// An answer without a credential is refused rather than shown as empty.
func TestEABBinding_GetCredentialRefusesAnEmptyAnswer(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{get: &platformv1.GetEABCredentialResponse{}})

	_, err := binding.GetCredential(9)
	var none *NoCredentialReturnedError
	if !errors.As(err, &none) || none.ID != 9 {
		t.Fatalf("err = %v, want NoCredentialReturnedError{9}", err)
	}
}

func TestEABBinding_GetCredentialByKeyIDReturnsTheCredential(t *testing.T) {
	server := &eabServer{get: &platformv1.GetEABCredentialResponse{
		Credential: &platformv1.EABCredential{Id: 4, KeyId: "kid-4"},
	}}
	binding := eabBindingOver(t, server)

	cred, err := binding.GetCredentialByKeyID("kid-4")
	if err != nil {
		t.Fatalf("GetCredentialByKeyID: %v", err)
	}
	if server.gotKey.GetKeyId() != "kid-4" {
		t.Fatalf("request = %v, want key kid-4", server.gotKey)
	}
	if cred.GetId() != 4 || cred.GetKeyId() != "kid-4" {
		t.Fatalf("credential = %+v, want id 4 kid-4", cred)
	}
}

func TestEABBinding_GetCredentialByKeyIDRefusesAnEmptyAnswer(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{get: &platformv1.GetEABCredentialResponse{}})

	_, err := binding.GetCredentialByKeyID("kid-4")
	var none *NoCredentialForKeyError
	if !errors.As(err, &none) || none.KeyID != "kid-4" {
		t.Fatalf("err = %v, want NoCredentialForKeyError{kid-4}", err)
	}
}

func TestEABBinding_GetCredentialByKeyIDNeedsAKeyID(t *testing.T) {
	server := &eabServer{}
	binding := eabBindingOver(t, server)

	if _, err := binding.GetCredentialByKeyID(""); err == nil {
		t.Fatal("GetCredentialByKeyID(\"\") = nil error, want a refusal")
	}
	if server.gotKey != nil {
		t.Fatalf("an empty key ID reached the server: %v", server.gotKey)
	}
}

func TestEABBinding_GetEnrollmentURLReturnsTheURL(t *testing.T) {
	server := &eabServer{url: &platformv1.GetEABEnrollmentURLResponse{
		Url: "https://acme.example/enroll?kid=kid-4",
	}}
	binding := eabBindingOver(t, server)

	url, err := binding.GetEnrollmentURL(4, "/enroll")
	if err != nil {
		t.Fatalf("GetEnrollmentURL: %v", err)
	}
	if server.gotURL.GetCredentialId() != 4 || server.gotURL.GetPath() != "/enroll" {
		t.Fatalf("request = %v, want credential 4 path /enroll", server.gotURL)
	}
	if url != "https://acme.example/enroll?kid=kid-4" {
		t.Fatalf("url = %q, want the server's URL", url)
	}
}

func TestEABBinding_GetEnrollmentURLRefusesAnEmptyAnswer(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{url: &platformv1.GetEABEnrollmentURLResponse{}})

	_, err := binding.GetEnrollmentURL(4, "")
	var none *NoEnrollmentURLError
	if !errors.As(err, &none) || none.ID != 4 {
		t.Fatalf("err = %v, want NoEnrollmentURLError{4}", err)
	}
}

func TestEABBinding_GetEnrollmentURLReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("not found")})

	if _, err := binding.GetEnrollmentURL(4, ""); err == nil {
		t.Fatal("GetEnrollmentURL = nil error, want the server's refusal")
	}
}

func TestEABBinding_MarkCredentialUsedMarksTheCredential(t *testing.T) {
	server := &eabServer{used: &platformv1.MarkEABCredentialUsedResponse{
		Status: &platformv1.Status{Success: true},
	}}
	binding := eabBindingOver(t, server)

	if err := binding.MarkCredentialUsed(6); err != nil {
		t.Fatalf("MarkCredentialUsed: %v", err)
	}
	if server.gotUsed.GetCredentialId() != 6 {
		t.Fatalf("request = %v, want credential 6", server.gotUsed)
	}
}

func TestEABBinding_MarkCredentialUsedReturnsAFailedStatus(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{used: &platformv1.MarkEABCredentialUsedResponse{
		Status: &platformv1.Status{Success: false, Message: "credential already used"},
	}})

	err := binding.MarkCredentialUsed(6)
	var failed *EABStatusError
	if !errors.As(err, &failed) || failed.ID != 6 || failed.Message != "credential already used" {
		t.Fatalf("err = %v, want EABStatusError{6, credential already used}", err)
	}
}

func TestEABBinding_MarkCredentialUsedReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("not found")})

	if err := binding.MarkCredentialUsed(6); err == nil {
		t.Fatal("MarkCredentialUsed = nil error, want the server's refusal")
	}
}

func TestEABBinding_RevokeCredentialRevokesTheCredential(t *testing.T) {
	server := &eabServer{rev: &platformv1.RevokeEABCredentialResponse{
		Status: &platformv1.Status{Success: true},
	}}
	binding := eabBindingOver(t, server)

	if err := binding.RevokeCredential(7, 99); err != nil {
		t.Fatalf("RevokeCredential: %v", err)
	}
	if server.gotRev.GetCredentialId() != 7 || server.gotRev.GetRevokerId() != 99 {
		t.Fatalf("request = %v, want credential 7 revoked by 99", server.gotRev)
	}
}

func TestEABBinding_RevokeCredentialReturnsAFailedStatus(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{rev: &platformv1.RevokeEABCredentialResponse{
		Status: &platformv1.Status{Success: false, Message: "credential already revoked"},
	}})

	err := binding.RevokeCredential(7, 99)
	var failed *EABStatusError
	if !errors.As(err, &failed) || failed.ID != 7 || failed.Message != "credential already revoked" {
		t.Fatalf("err = %v, want EABStatusError{7, credential already revoked}", err)
	}
}

func TestEABBinding_RevokeCredentialReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("not found")})

	if err := binding.RevokeCredential(7, 99); err == nil {
		t.Fatal("RevokeCredential = nil error, want the server's refusal")
	}
}

func TestEABBinding_CleanupExpiredCredentialsReturnsTheDeletedCount(t *testing.T) {
	server := &eabServer{cln: &platformv1.CleanupExpiredEABCredentialsResponse{
		DeletedCount: 3,
		Status:       &platformv1.Status{Success: true},
	}}
	binding := eabBindingOver(t, server)

	n, err := binding.CleanupExpiredCredentials("tenant-a")
	if err != nil {
		t.Fatalf("CleanupExpiredCredentials: %v", err)
	}
	if n != 3 {
		t.Fatalf("deleted = %d, want 3", n)
	}
	if server.gotCln.GetTenantId() != "tenant-a" {
		t.Fatalf("request = %v, want tenant-a", server.gotCln)
	}
}

func TestEABBinding_CleanupExpiredCredentialsReturnsAFailedStatus(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{cln: &platformv1.CleanupExpiredEABCredentialsResponse{
		Status: &platformv1.Status{Success: false, Message: "store unavailable"},
	}})

	_, err := binding.CleanupExpiredCredentials("")
	var failed *EABCleanupError
	if !errors.As(err, &failed) || failed.Message != "store unavailable" {
		t.Fatalf("err = %v, want EABCleanupError{store unavailable}", err)
	}
}

func TestEABBinding_CleanupExpiredCredentialsReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("permission denied")})

	if _, err := binding.CleanupExpiredCredentials(""); err == nil {
		t.Fatal("CleanupExpiredCredentials = nil error, want the server's refusal")
	}
}

func TestEABBinding_DeleteCredentialDeletesTheCredential(t *testing.T) {
	server := &eabServer{del: &platformv1.DeleteEABCredentialResponse{
		Status: &platformv1.Status{Success: true},
	}}
	binding := eabBindingOver(t, server)

	if err := binding.DeleteCredential(7); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if server.gotDel.GetCredentialId() != 7 {
		t.Fatalf("request = %v, want credential 7 deleted", server.gotDel)
	}
}

func TestEABBinding_DeleteCredentialReturnsAFailedStatus(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{del: &platformv1.DeleteEABCredentialResponse{
		Status: &platformv1.Status{Success: false, Message: "credential in use"},
	}})

	err := binding.DeleteCredential(7)
	var failed *EABStatusError
	if !errors.As(err, &failed) || failed.ID != 7 || failed.Message != "credential in use" {
		t.Fatalf("err = %v, want EABStatusError{7, credential in use}", err)
	}
}

func TestEABBinding_DeleteCredentialReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("not found")})

	if err := binding.DeleteCredential(7); err == nil {
		t.Fatal("DeleteCredential = nil error, want the server's refusal")
	}
}

func (s *eabServer) ValidateCredential(_ context.Context, req *platformv1.ValidateEABCredentialRequest) (*platformv1.ValidateEABCredentialResponse, error) {
	s.gotVal = req
	return s.val, s.err
}

func TestEABBinding_ValidateCredentialReturnsTheVerdict(t *testing.T) {
	server := &eabServer{val: &platformv1.ValidateEABCredentialResponse{
		Valid:      true,
		Credential: &platformv1.EABCredential{Id: 7, KeyId: "kid-7"},
	}}
	binding := eabBindingOver(t, server)

	resp, err := binding.ValidateCredential("kid-7", "c2VjcmV0")
	if err != nil {
		t.Fatalf("ValidateCredential: %v", err)
	}
	if !resp.GetValid() || resp.GetCredential().GetId() != 7 {
		t.Fatalf("response = %v, want valid credential 7", resp)
	}
	if server.gotVal.GetKeyId() != "kid-7" || server.gotVal.GetHmacKey() != "c2VjcmV0" {
		t.Fatalf("request = %v, want key kid-7 with its HMAC key", server.gotVal)
	}
}

func TestEABBinding_ValidateCredentialReturnsAnInvalidVerdict(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{val: &platformv1.ValidateEABCredentialResponse{
		Valid:        false,
		ErrorMessage: "HMAC mismatch",
	}})

	resp, err := binding.ValidateCredential("kid-7", "d3Jvbmc=")
	if err != nil {
		t.Fatalf("ValidateCredential: %v", err)
	}
	if resp.GetValid() || resp.GetErrorMessage() != "HMAC mismatch" {
		t.Fatalf("response = %v, want invalid with the server's reason", resp)
	}
}

func TestEABBinding_ValidateCredentialRefusesAValidVerdictWithNoCredential(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{val: &platformv1.ValidateEABCredentialResponse{Valid: true}})

	if _, err := binding.ValidateCredential("kid-7", "c2VjcmV0"); !errors.Is(err, ErrEABValidWithoutCredential) {
		t.Fatalf("err = %v, want ErrEABValidWithoutCredential", err)
	}
}

func TestEABBinding_ValidateCredentialNeedsAKeyIDAndHMACKey(t *testing.T) {
	server := &eabServer{}
	binding := eabBindingOver(t, server)

	if _, err := binding.ValidateCredential("", "c2VjcmV0"); !errors.Is(err, ErrEABKeyIDRequired) {
		t.Fatalf("empty key ID: err = %v, want ErrEABKeyIDRequired", err)
	}
	if _, err := binding.ValidateCredential("kid-7", ""); !errors.Is(err, ErrEABHMACKeyRequired) {
		t.Fatalf("empty HMAC key: err = %v, want ErrEABHMACKeyRequired", err)
	}
	if server.gotVal != nil {
		t.Fatalf("request = %v, want none sent", server.gotVal)
	}
}

func TestEABBinding_ValidateCredentialReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("unavailable")})

	if _, err := binding.ValidateCredential("kid-7", "c2VjcmV0"); err == nil {
		t.Fatal("ValidateCredential = nil error, want the server's refusal")
	}
}

func (s *eabServer) CreateCredential(_ context.Context, req *platformv1.CreateEABCredentialRequest) (*platformv1.CreateEABCredentialResponse, error) {
	s.gotCrt = req
	return s.crt, s.err
}

func TestEABBinding_CreateCredentialReturnsTheCredential(t *testing.T) {
	server := &eabServer{crt: &platformv1.CreateEABCredentialResponse{
		Credential: &platformv1.EABCredential{Id: 9, KeyId: "kid-9", HmacKey: "c2VjcmV0"},
	}}
	binding := eabBindingOver(t, server)

	cred, err := binding.CreateCredential(3, "tenant-a", 3600, 48)
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if cred.GetId() != 9 || cred.GetHmacKey() != "c2VjcmV0" {
		t.Fatalf("credential = %v, want credential 9 with its HMAC key", cred)
	}
	got := server.gotCrt
	if got.GetProfileId() != 3 || got.GetTenantId() != "tenant-a" ||
		got.GetExpiresInSeconds() != 3600 || got.GetHmacKeyLength() != 48 {
		t.Fatalf("request = %v, want profile 3, tenant-a, 3600 s, 48 bytes", got)
	}
}

// The tenant is optional, as on the server and the web form: an empty tenant
// is sent as is and the server picks the caller's.
func TestEABBinding_CreateCredentialTakesNoTenant(t *testing.T) {
	server := &eabServer{crt: &platformv1.CreateEABCredentialResponse{
		Credential: &platformv1.EABCredential{Id: 9, KeyId: "kid-9", HmacKey: "c2VjcmV0"},
	}}
	binding := eabBindingOver(t, server)

	if _, err := binding.CreateCredential(3, "", 0, 0); err != nil {
		t.Fatalf("CreateCredential with no tenant: %v", err)
	}
	if got := server.gotCrt; got.GetProfileId() != 3 || got.GetTenantId() != "" {
		t.Fatalf("request = %v, want profile 3 and no tenant", got)
	}
}

func TestEABBinding_CreateCredentialNeedsAProfile(t *testing.T) {
	server := &eabServer{}
	binding := eabBindingOver(t, server)

	if _, err := binding.CreateCredential(0, "tenant-a", 0, 0); !errors.Is(err, ErrEABProfileRequired) {
		t.Fatalf("no profile: err = %v, want ErrEABProfileRequired", err)
	}
	if _, err := binding.CreateCredential(3, "tenant-a", -1, 0); !errors.Is(err, ErrEABNegativeExpiry) {
		t.Fatalf("negative expiry: err = %v, want ErrEABNegativeExpiry", err)
	}
	if server.gotCrt != nil {
		t.Fatalf("request = %v, want none sent", server.gotCrt)
	}
}

func TestEABBinding_CreateCredentialRefusesAnEmptyAnswer(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{crt: &platformv1.CreateEABCredentialResponse{}})

	if _, err := binding.CreateCredential(3, "tenant-a", 0, 0); !errors.Is(err, ErrEABNoCredentialCreated) {
		t.Fatalf("err = %v, want ErrEABNoCredentialCreated", err)
	}
}

func TestEABBinding_CreateCredentialReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("unavailable")})

	if _, err := binding.CreateCredential(3, "tenant-a", 0, 0); err == nil {
		t.Fatal("CreateCredential = nil error, want the server's refusal")
	}
}

func (s *eabServer) GetCredentialQRCode(_ context.Context, req *platformv1.GetEABCredentialQRCodeRequest) (*platformv1.GetEABCredentialQRCodeResponse, error) {
	s.gotQR = req
	return s.qr, s.err
}

func TestEABBinding_GetCredentialQRCodeReturnsADataURL(t *testing.T) {
	server := &eabServer{qr: &platformv1.GetEABCredentialQRCodeResponse{
		QrCode:      []byte{0x89, 'P', 'N', 'G'},
		ContentType: "image/png",
	}}
	binding := eabBindingOver(t, server)

	img, err := binding.GetCredentialQRCode(4, 128)
	if err != nil {
		t.Fatalf("GetCredentialQRCode: %v", err)
	}
	if server.gotQR.GetCredentialId() != 4 || server.gotQR.GetSize() != 128 {
		t.Fatalf("request = %v, want credential 4 size 128", server.gotQR)
	}
	if img != "data:image/png;base64,iVBORw==" {
		t.Fatalf("img = %q, want the PNG as a data URL", img)
	}
}

func TestEABBinding_GetCredentialQRCodeDefaultsToPNG(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{qr: &platformv1.GetEABCredentialQRCodeResponse{
		QrCode: []byte{0x89, 'P', 'N', 'G'},
	}})

	img, err := binding.GetCredentialQRCode(4, 0)
	if err != nil {
		t.Fatalf("GetCredentialQRCode: %v", err)
	}
	if img != "data:image/png;base64,iVBORw==" {
		t.Fatalf("img = %q, want an image/png data URL", img)
	}
}

func TestEABBinding_GetCredentialQRCodeRefusesAnEmptyAnswer(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{qr: &platformv1.GetEABCredentialQRCodeResponse{}})

	_, err := binding.GetCredentialQRCode(4, 0)
	var none *NoQRCodeError
	if !errors.As(err, &none) || none.ID != 4 {
		t.Fatalf("err = %v, want NoQRCodeError{4}", err)
	}
}

func TestEABBinding_GetCredentialQRCodeReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: errors.New("not found")})

	if _, err := binding.GetCredentialQRCode(4, 0); err == nil {
		t.Fatal("GetCredentialQRCode = nil error, want the server's refusal")
	}
}

// A refusal reaches the GUI with its gRPC status intact.
func TestEABBinding_ListCredentialsReturnsTheRefusal(t *testing.T) {
	binding := eabBindingOver(t, &eabServer{err: status.Error(codes.PermissionDenied, "eab:list required")})

	result, err := binding.ListCredentials("t1", false)
	if result != nil {
		t.Fatalf("result = %+v, want nil", result)
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v, want PermissionDenied", err)
	}
}

// A closed client serves no services: EAB() is nil, and the binding
// refuses instead of dereferencing it.
func TestEABBinding_NeedsTheEABService(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	conn.SetClient(&cl)
	binding := NewEABBinding(logger, conn)

	_, err = binding.ListCredentials("t1", false)
	var unavailable *ServiceUnavailableError
	if !errors.As(err, &unavailable) || unavailable.Service != "EAB" {
		t.Fatalf("err = %v, want ServiceUnavailableError{EAB}", err)
	}
}

func TestEABBinding_NeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewEABBinding(logger, NewConnectionBinding(logger))

	_, err := binding.GetCredential(1)
	var notConnected *NotConnectedError
	if !errors.As(err, &notConnected) {
		t.Fatalf("err = %v, want NotConnectedError", err)
	}
}

// capabilitiesBindingOver returns an EABBinding connected over the SDK's REST
// transport to a server that answers the capabilities request with status and
// body.
func capabilitiesBindingOver(t *testing.T, httpStatus int, body string) *EABBinding {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /api/v1/capabilities", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(httpStatus)
		if _, err := io.WriteString(w, body); err != nil {
			t.Errorf("write the answer: %v", err)
		}
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolREST),
		platform.WithRESTAddr(server.URL),
		platform.WithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	conn.SetClient(&cl)
	return NewEABBinding(logger, conn)
}

// The view offers exactly the EAB operations the server lists: a disabled one
// carries the server's reason, and one the server lacks (here every EAB write
// but the create) is absent. Entries of other services are left out.
func TestEABBinding_CapabilitiesAreTheServersEABOperations(t *testing.T) {
	binding := capabilitiesBindingOver(t, http.StatusOK, `{"code":200,"success":true,"payload":{"capabilities":[
		{"op":"dns","kind":"service","service":"dns","enabled":true},
		{"op":"GET /api/v1/dns/zones","kind":"route","service":"dns","enabled":true},
		{"op":"GET /api/v1/eabx/credentials","kind":"route","enabled":true},
		{"op":"GET /api/v1/eab/credentials","kind":"route","enabled":true},
		{"op":"POST /api/v1/eab/credentials","kind":"route","enabled":false,"reason":"unimplemented"}],
		"total":5,"enabled":4}}`)

	got, err := binding.Capabilities()
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	want := []EABCapability{
		{Op: "GET /api/v1/eab/credentials", Enabled: true},
		{Op: "POST /api/v1/eab/credentials", Reason: "unimplemented"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("capabilities = %+v, want %+v", got, want)
	}
}

// A server that lists no EAB operation leaves the view with none, as an empty
// list and not a null.
func TestEABBinding_CapabilitiesEmptyWhenTheServerHasNoEAB(t *testing.T) {
	binding := capabilitiesBindingOver(t, http.StatusOK,
		`{"code":200,"success":true,"payload":{"capabilities":[{"op":"dns","kind":"service","service":"dns","enabled":true}],"total":1,"enabled":1}}`)

	got, err := binding.Capabilities()
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("Capabilities = %#v, %v, want an empty list and no error", got, err)
	}
}

// A list the server refuses offers nothing.
func TestEABBinding_CapabilitiesReturnTheServersRefusal(t *testing.T) {
	binding := capabilitiesBindingOver(t, http.StatusUnauthorized, `{"error":"unauthorized"}`)

	got, err := binding.Capabilities()
	var refused rest.ErrHTTPStatus
	if !errors.As(err, &refused) || refused.StatusCode != http.StatusUnauthorized || got != nil {
		t.Fatalf("Capabilities = %v, %v, want the server's 401", got, err)
	}
}

// A connection that does not carry the list offers nothing, although it
// serves EAB.
func TestEABBinding_CapabilitiesRefusedOffREST(t *testing.T) {
	got, err := eabBindingOver(t, &eabServer{}).Capabilities()
	var unsupported platform.ErrCapabilitiesUnsupported
	if !errors.As(err, &unsupported) || unsupported.Protocol != platform.ProtocolEmbedded || got != nil {
		t.Fatalf("Capabilities = %v, %v, want ErrCapabilitiesUnsupported{embedded}", got, err)
	}
}

func TestEABBinding_CapabilitiesNeedAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	got, err := NewEABBinding(logger, NewConnectionBinding(logger)).Capabilities()
	var notConnected *NotConnectedError
	if !errors.As(err, &notConnected) || got != nil {
		t.Fatalf("Capabilities = %v, %v, want NotConnectedError", got, err)
	}
}

// The desktop window exposes the EAB binding to its frontend, sharing the
// window's connection.
func TestNewGUIBindings_ExposesTheEABBinding(t *testing.T) {
	conn, bindings := newGUIBindings(slog.New(slog.NewTextHandler(io.Discard, nil)))

	var eab *EABBinding
	for _, b := range bindings {
		if found, ok := b.(*EABBinding); ok {
			eab = found
		}
	}
	if eab == nil {
		t.Fatalf("bindings = %T, want an *EABBinding among them", bindings)
	}
	if eab.conn != conn {
		t.Fatal("the EAB binding does not share the window's connection")
	}
}
