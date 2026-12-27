// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.
package kms

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// roundTripCrypto answers the crypto calls the round trip makes: Sign through
// fakeCryptoClient, data keys through fakeDataKeyCrypto, Encrypt here.
type roundTripCrypto struct {
	fakeCryptoClient
	dataKeys   fakeDataKeyCrypto
	encryptReq *cryptoclient.EncryptRequest
}

func (f *roundTripCrypto) Encrypt(_ context.Context, req *cryptoclient.EncryptRequest) (*cryptoclient.EncryptResponse, error) {
	f.encryptReq = req
	return &cryptoclient.EncryptResponse{Ciphertext: []byte("sealed"), KeyVersion: 5}, nil
}

func (f *roundTripCrypto) GenerateDataKey(ctx context.Context, req *cryptoclient.GenerateDataKeyRequest) (*cryptoclient.GenerateDataKeyResponse, error) {
	return f.dataKeys.GenerateDataKey(ctx, req)
}

func (f *roundTripCrypto) GenerateWrappedDataKey(ctx context.Context, req *cryptoclient.GenerateWrappedDataKeyRequest) (*cryptoclient.GenerateWrappedDataKeyResponse, error) {
	return f.dataKeys.GenerateWrappedDataKey(ctx, req)
}

// generatingKMS records the key it is asked to generate.
type generatingKMS struct {
	kmsclient.Client
	req *kmsclient.GenerateKeyRequest
}

func (f *generatingKMS) GenerateKey(_ context.Context, req *kmsclient.GenerateKeyRequest) (*kmsclient.GenerateKeyResponse, error) {
	f.req = req
	return &kmsclient.GenerateKeyResponse{KeyID: req.Name, Version: 1, Algorithm: req.Algorithm,
		Exportable: req.Exportable, DeletionProtection: req.DeletionProtection}, nil
}

// rotatingKMS rotates the one key it knows and reports every other as missing.
type rotatingKMS struct {
	kmsclient.Client
}

func (rotatingKMS) RotateKey(_ context.Context, keyID string) (*kmsclient.RotateKeyResponse, error) {
	if keyID != "kek" {
		return nil, errKeyNotFound
	}
	return &kmsclient.RotateKeyResponse{KeyID: keyID, NewVersion: 2}, nil
}

var errKeyNotFound = errors.New("key not found")

// kmsOverSDK serves the real KMS router under /api/v1 and returns an SDK KMS
// client connected to it over the REST transport.
func kmsOverSDK(t *testing.T, kms kmsclient.Client, crypto cryptoclient.Client) platformv1.KeyManagementServiceClient {
	t.Helper()
	logger := logging.DefaultLogger()
	root := mux.NewRouter()
	root.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	kr := NewKMSRouter(logger, kms, crypto, nil, nil, response.NewResponseWriter(logger, nil))
	kr.RegisterRoutes(root.PathPrefix("/api/v1").Subrouter())

	server := httptest.NewTLSServer(root)
	t.Cleanup(server.Close)
	trust := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	adapter, err := sdkrest.Connect(context.Background(),
		platform.NewOptions(platform.WithRESTAddr(server.URL), platform.WithTLSConfig(trust)))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })
	return platformv1.NewKeyManagementServiceClient(adapter.Connection())
}

func TestSDKRoundTrip_Encrypt(t *testing.T) {
	crypto := &roundTripCrypto{}
	client := kmsOverSDK(t, nil, crypto)

	resp, err := client.Encrypt(context.Background(),
		&platformv1.EncryptRequest{KeyId: "kek", Plaintext: []byte("secret"), Context: []byte("aad")})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if crypto.encryptReq.KeyID != "kek" || string(crypto.encryptReq.Plaintext) != "secret" || string(crypto.encryptReq.Context) != "aad" {
		t.Fatalf("service request = %+v", crypto.encryptReq)
	}
	if resp.GetKeyId() != "kek" || resp.GetKeyVersion() != 5 || string(resp.GetCiphertext()) != "sealed" {
		t.Fatalf("reply = %v", resp)
	}
}

func TestSDKRoundTrip_Rewrap(t *testing.T) {
	crypto := &fakeRewrapCrypto{}
	client := kmsOverSDK(t, nil, crypto)

	resp, err := client.Rewrap(context.Background(), &platformv1.RewrapRequest{KeyId: "kek",
		Ciphertext: []byte("sealed"), Context: []byte("aad"), Nonce: []byte("old-nonce")})
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	got := crypto.rewrapReq
	if got.KeyID != "kek" || string(got.Ciphertext) != "sealed" || string(got.Context) != "aad" || string(got.Nonce) != "old-nonce" {
		t.Fatalf("service request = %+v", got)
	}
	if resp.GetKeyId() != "kek" || resp.GetSourceVersion() != 4 || resp.GetTargetVersion() != 5 ||
		string(resp.GetCiphertext()) != "resealed" || string(resp.GetNonce()) != "new-nonce" {
		t.Fatalf("reply = %v", resp)
	}
}

func TestSDKRoundTrip_Sign(t *testing.T) {
	crypto := &roundTripCrypto{}
	client := kmsOverSDK(t, nil, crypto)

	resp, err := client.Sign(context.Background(), &platformv1.SignRequest{KeyId: "kek", Message: []byte("msg"),
		HashAlgorithm: platformv1.HashAlgorithm_HASH_ALGORITHM_SHA384, PreHashed: true})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got := crypto.signReq
	if got.KeyID != "kek" || string(got.Data) != "msg" || got.HashAlg != cryptoclient.HashSHA384 || !got.PreHashed {
		t.Fatalf("service request = %+v", got)
	}
	if resp.GetKeyId() != "kek" || resp.GetKeyVersion() != 1 || string(resp.GetSignature()) != "sig" {
		t.Fatalf("reply = %v", resp)
	}
}

func TestSDKRoundTrip_RotateKey(t *testing.T) {
	client := kmsOverSDK(t, rotatingKMS{}, nil)

	resp, err := client.RotateKey(context.Background(), &platformv1.RotateKeyRequest{KeyId: "kek"})
	if err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if resp.GetKeyId() != "kek" || resp.GetNewVersion() != 2 {
		t.Fatalf("reply = %v", resp)
	}
}

// TestSDKRoundTrip_RotateUnknownKeyIsNotFound: the route's 404 reaches the
// SDK caller as NotFound, not as a transport failure.
func TestSDKRoundTrip_RotateUnknownKeyIsNotFound(t *testing.T) {
	client := kmsOverSDK(t, rotatingKMS{}, nil)

	_, err := client.RotateKey(context.Background(), &platformv1.RotateKeyRequest{KeyId: "missing"})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("code = %v, want NotFound (err %v)", status.Code(err), err)
	}
}

func TestSDKRoundTrip_GenerateDataKey(t *testing.T) {
	crypto := &roundTripCrypto{}
	client := kmsOverSDK(t, nil, crypto)

	resp, err := client.GenerateDataKey(context.Background(),
		&platformv1.GenerateDataKeyRequest{KeyId: "kek", KeySize: 256, Context: []byte("aad")})
	if err != nil {
		t.Fatalf("GenerateDataKey: %v", err)
	}
	got := crypto.dataKeys.dataKeyReq
	if got.KeyID != "kek" || got.KeySize != 256 || string(got.Context) != "aad" {
		t.Fatalf("service request = %+v", got)
	}
	if resp.GetKeyId() != "kek" || string(resp.GetPlaintextKey()) != "plaintext-dek" || string(resp.GetEncryptedKey()) != "wrapped-dek" {
		t.Fatalf("reply = %v", resp)
	}
}

// TestSDKRoundTrip_GenerateDataKeyWithoutKeyIsRefused: the route's 400 reaches
// the SDK caller as InvalidArgument and nothing is minted.
func TestSDKRoundTrip_GenerateDataKeyWithoutKeyIsRefused(t *testing.T) {
	crypto := &roundTripCrypto{}
	client := kmsOverSDK(t, nil, crypto)

	_, err := client.GenerateDataKey(context.Background(), &platformv1.GenerateDataKeyRequest{KeySize: 256})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err %v)", status.Code(err), err)
	}
	if crypto.dataKeys.dataKeyReq != nil {
		t.Fatal("request without a key reached the crypto service")
	}
}

// TestSDKRoundTrip_DataKeyAlgorithm: the SDK sends the data-key algorithm as a
// name the route decodes. Named and absent algorithms mint a key — the CLI
// default (AES-256, 256 bits) among them — and an algorithm that is not a
// data-key cipher is refused as InvalidArgument with nothing minted.
func TestSDKRoundTrip_DataKeyAlgorithm(t *testing.T) {
	aes256 := platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256
	chacha := platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305
	rsa := platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_2048
	cases := []struct {
		name      string
		algorithm platformv1.KMSKeyAlgorithm
		keySize   int32
		wantCode  codes.Code
	}{
		{name: "CLIDefault", algorithm: aes256, keySize: 256, wantCode: codes.OK},
		{name: "NamedWithoutSize", algorithm: chacha, wantCode: codes.OK},
		{name: "None", wantCode: codes.OK},
		{name: "NotADataKeyCipher", algorithm: rsa, wantCode: codes.InvalidArgument},
	}

	for _, tc := range cases {
		t.Run("Plain/"+tc.name, func(t *testing.T) {
			crypto := &roundTripCrypto{}
			client := kmsOverSDK(t, nil, crypto)
			resp, err := client.GenerateDataKey(context.Background(), &platformv1.GenerateDataKeyRequest{
				KeyId: "kek", Algorithm: tc.algorithm, KeySize: tc.keySize})
			assertDataKeyOutcome(t, err, tc.wantCode, crypto.dataKeys.dataKeyReq != nil)
			if tc.wantCode == codes.OK && string(resp.GetEncryptedKey()) != "wrapped-dek" {
				t.Fatalf("reply = %v", resp)
			}
		})
		t.Run("Wrapped/"+tc.name, func(t *testing.T) {
			crypto := &roundTripCrypto{}
			client := kmsOverSDK(t, nil, crypto)
			resp, err := client.GenerateWrappedDataKey(context.Background(), &platformv1.GenerateWrappedDataKeyRequest{
				WrappingKeyId: "kek", KeyAlgorithm: tc.algorithm, KeySize: tc.keySize})
			assertDataKeyOutcome(t, err, tc.wantCode, crypto.dataKeys.wrappedReq != nil)
			if tc.wantCode == codes.OK && (resp.GetWrappingKeyId() != "kek" || string(resp.GetWrappedKey()) != "wrapped-dek") {
				t.Fatalf("reply = %v", resp)
			}
		})
	}
}

// assertDataKeyOutcome checks the call's status code and that a key was
// minted exactly when the call succeeded.
func assertDataKeyOutcome(t *testing.T, err error, wantCode codes.Code, minted bool) {
	t.Helper()
	if status.Code(err) != wantCode {
		t.Fatalf("code = %v, want %v (err %v)", status.Code(err), wantCode, err)
	}
	if minted != (wantCode == codes.OK) {
		t.Fatalf("minted = %v with code %v", minted, wantCode)
	}
}

// TestSDKRoundTrip_GenerateKey: the key spec's algorithm and usages reach the
// KMS service, and the reply's key handle reaches the SDK caller.
func TestSDKRoundTrip_GenerateKey(t *testing.T) {
	kms := &generatingKMS{}
	client := kmsOverSDK(t, kms, nil)

	resp, err := client.GenerateKey(context.Background(), &platformv1.GenerateKeyRequest{
		Name: "kek",
		KeySpec: &platformv1.KMSKeySpec{
			Algorithm:  platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384,
			Usage:      []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_SIGN, platformv1.KeyUsage_KEY_USAGE_VERIFY},
			Exportable: true,
		},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	got := kms.req
	wantUsage := []kmsclient.KeyUsage{kmsclient.KeyUsageSign, kmsclient.KeyUsageVerify}
	if got.Name != "kek" || got.Algorithm != kmsclient.AlgorithmECDSAP384 || !got.Exportable ||
		!reflect.DeepEqual(got.Usage, wantUsage) {
		t.Fatalf("service request = %+v", got)
	}
	key := resp.GetKey()
	if key.GetKeyId() != "kek" || key.GetVersion() != 1 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384 || !resp.GetMetadata().GetExportable() {
		t.Fatalf("reply = %v", resp)
	}
}

// TestSDKRoundTrip_GenerateKeyAlgorithmTheRouteDoesNotMint: the SDK refuses an
// algorithm the route cannot generate before anything reaches the service.
func TestSDKRoundTrip_GenerateKeyAlgorithmTheRouteDoesNotMint(t *testing.T) {
	kms := &generatingKMS{}
	client := kmsOverSDK(t, kms, nil)

	_, err := client.GenerateKey(context.Background(), &platformv1.GenerateKeyRequest{
		Name:    "kek",
		KeySpec: &platformv1.KMSKeySpec{Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_DILITHIUM3},
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err %v)", status.Code(err), err)
	}
	if kms.req != nil {
		t.Fatal("refused request reached the KMS service")
	}
}

// macCrypto records the HMAC, VerifyHMAC and Hash requests the router hands
// the crypto service, and answers with fixed replies.
type macCrypto struct {
	fakeCryptoClient
	hmacReq   *cryptoclient.GenerateHMACRequest
	verifyReq *cryptoclient.VerifyHMACRequest
	hashReq   *cryptoclient.HashRequest
	valid     bool
}

func (m *macCrypto) GenerateHMAC(_ context.Context, req *cryptoclient.GenerateHMACRequest) (*cryptoclient.GenerateHMACResponse, error) {
	m.hmacReq = req
	return &cryptoclient.GenerateHMACResponse{KeyID: req.KeyID, HMAC: []byte("tag"), HashAlg: req.HashAlg}, nil
}

func (m *macCrypto) VerifyHMAC(_ context.Context, req *cryptoclient.VerifyHMACRequest) (*cryptoclient.VerifyHMACResponse, error) {
	m.verifyReq = req
	return &cryptoclient.VerifyHMACResponse{Valid: m.valid}, nil
}

func (m *macCrypto) Hash(_ context.Context, req *cryptoclient.HashRequest) (*cryptoclient.HashResponse, error) {
	m.hashReq = req
	return &cryptoclient.HashResponse{HashAlg: req.HashAlg, Hash: []byte("digest")}, nil
}

// TestSDKRoundTrip_HMAC: the SDK HMAC reaches the router's HMAC handler with
// the key from the path and the hash by name, and the tag comes back.
func TestSDKRoundTrip_HMAC(t *testing.T) {
	crypto := &macCrypto{}
	client := kmsOverSDK(t, nil, crypto)

	resp, err := client.HMAC(context.Background(), &platformv1.HMACRequest{KeyId: "mac", Message: []byte("msg"),
		HashAlgorithm: platformv1.HashAlgorithm_HASH_ALGORITHM_SHA384})
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	got := crypto.hmacReq
	if got == nil || got.KeyID != "mac" || string(got.Message) != "msg" || got.HashAlg != cryptoclient.HashSHA384 {
		t.Fatalf("service request = %+v", got)
	}
	if resp.GetKeyId() != "mac" || string(resp.GetHmac()) != "tag" || !resp.GetStatus().GetSuccess() ||
		resp.GetHashAlgorithm() != platformv1.HashAlgorithm_HASH_ALGORITHM_SHA384 {
		t.Fatalf("reply = %v", resp)
	}
}

// TestSDKRoundTrip_VerifyHMAC: the SDK VerifyHMAC reaches the verify route
// with the tag, and a false verdict passes through as false.
func TestSDKRoundTrip_VerifyHMAC(t *testing.T) {
	for _, valid := range []bool{true, false} {
		crypto := &macCrypto{valid: valid}
		client := kmsOverSDK(t, nil, crypto)

		resp, err := client.VerifyHMAC(context.Background(), &platformv1.VerifyHMACRequest{KeyId: "mac",
			Message: []byte("msg"), Hmac: []byte("tag"), HashAlgorithm: platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256})
		if err != nil {
			t.Fatalf("VerifyHMAC: %v", err)
		}
		got := crypto.verifyReq
		if got == nil || got.KeyID != "mac" || string(got.Message) != "msg" || string(got.HMAC) != "tag" ||
			got.HashAlg != cryptoclient.HashSHA256 {
			t.Fatalf("service request = %+v", got)
		}
		if resp.GetValid() != valid || resp.GetKeyId() != "mac" {
			t.Fatalf("reply = %v, want key_id mac valid %v", resp, valid)
		}
	}
}

// TestSDKRoundTrip_Hash: the SDK Hash reaches the hash route, and the reply's
// hash name, spelled by the go-quicbaas HashAlgorithm String(), decodes back
// to the proto algorithm.
func TestSDKRoundTrip_Hash(t *testing.T) {
	for _, tc := range []struct {
		proto platformv1.HashAlgorithm
		alg   cryptoclient.HashAlgorithm
	}{
		{platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256, cryptoclient.HashSHA256},
		{platformv1.HashAlgorithm_HASH_ALGORITHM_SHA384, cryptoclient.HashSHA384},
		{platformv1.HashAlgorithm_HASH_ALGORITHM_SHA512, cryptoclient.HashSHA512},
	} {
		crypto := &macCrypto{}
		client := kmsOverSDK(t, nil, crypto)

		resp, err := client.Hash(context.Background(), &platformv1.HashRequest{Data: []byte("data"), Algorithm: tc.proto})
		if err != nil {
			t.Fatalf("Hash %v (server spells it %q): %v", tc.proto, tc.alg.String(), err)
		}
		if crypto.hashReq == nil || string(crypto.hashReq.Data) != "data" || crypto.hashReq.HashAlg != tc.alg {
			t.Fatalf("service request = %+v", crypto.hashReq)
		}
		if string(resp.GetHash()) != "digest" || resp.GetAlgorithm() != tc.proto {
			t.Fatalf("reply = %v", resp)
		}
	}
}

// TestSDKRoundTrip_HashUnspecifiedTakesTheServerDefault: an UNSPECIFIED hash
// goes out as nothing, the server applies SHA-256, and the reply says so.
func TestSDKRoundTrip_HashUnspecifiedTakesTheServerDefault(t *testing.T) {
	crypto := &macCrypto{}
	client := kmsOverSDK(t, nil, crypto)

	resp, err := client.Hash(context.Background(), &platformv1.HashRequest{Data: []byte("data")})
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if crypto.hashReq == nil || crypto.hashReq.HashAlg != cryptoclient.HashSHA256 {
		t.Fatalf("service request = %+v", crypto.hashReq)
	}
	if resp.GetAlgorithm() != platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256 {
		t.Fatalf("algorithm = %v", resp.GetAlgorithm())
	}
}

// importingKMS records the import request the route hands the service and
// answers with the key it names.
type importingKMS struct {
	kmsclient.Client
	req *kmsclient.ImportKeyRequest
}

func (k *importingKMS) ImportKey(_ context.Context, req *kmsclient.ImportKeyRequest) (*kmsclient.ImportKeyResponse, error) {
	k.req = req
	return &kmsclient.ImportKeyResponse{KeyID: "imported-kek", Version: 1, Algorithm: req.Algorithm}, nil
}

// TestSDKRoundTrip_ImportKey proves ImportKey reaches the webservice import
// route over the SDK REST transport with every field intact (#1948).
func TestSDKRoundTrip_ImportKey(t *testing.T) {
	kms := &importingKMS{}
	client := kmsOverSDK(t, kms, nil)

	material := []byte{0x01, 0x02, 0x03, 0xfe}
	resp, err := client.ImportKey(context.Background(), &platformv1.ImportKeyRequest{
		KeyMaterial:   material,
		WrappingKeyId: "wrap-kek",
		Name:          "imported",
		Description:   "an imported key",
		KeySpec: &platformv1.KMSKeySpec{
			Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384,
			Usage:     []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_SIGN, platformv1.KeyUsage_KEY_USAGE_VERIFY},
		},
		Tags: map[string]string{"team": "platform"},
	})
	if err != nil {
		t.Fatalf("ImportKey: %v", err)
	}
	got := kms.req
	if got == nil {
		t.Fatal("the service saw no import request")
	}
	wantUsage := []kmsclient.KeyUsage{kmsclient.KeyUsageSign, kmsclient.KeyUsageVerify}
	if !reflect.DeepEqual(got.KeyMaterial, material) || got.WrappingKeyID != "wrap-kek" ||
		got.Name != "imported" || got.Description != "an imported key" ||
		got.Algorithm != kmsclient.AlgorithmECDSAP384 || !reflect.DeepEqual(got.Usage, wantUsage) ||
		!reflect.DeepEqual(got.Tags, map[string]string{"team": "platform"}) {
		t.Fatalf("service request = %+v", got)
	}
	key := resp.GetKey()
	if key.GetKeyId() != "imported-kek" || key.GetVersion() != 1 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384 {
		t.Fatalf("reply key = %v", key)
	}
	meta := resp.GetMetadata()
	if meta.GetKeyId() != "imported-kek" || meta.GetVersion() != 1 ||
		meta.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384 {
		t.Fatalf("reply metadata = %v", meta)
	}
	if !resp.GetStatus().GetSuccess() {
		t.Fatalf("reply status = %v", resp.GetStatus())
	}
}

// statusKMS records the status request and answers with reply, or, when
// reply is unset, with the status it was asked to set.
type statusKMS struct {
	kmsclient.Client
	req   *kmsclient.UpdateKeyStatusRequest
	reply *kmsclient.KeyStatus
}

func (k *statusKMS) UpdateKeyStatus(_ context.Context, req *kmsclient.UpdateKeyStatusRequest) (*kmsclient.UpdateKeyStatusResponse, error) {
	k.req = req
	st := req.Status
	if k.reply != nil {
		st = *k.reply
	}
	return &kmsclient.UpdateKeyStatusResponse{KeyID: req.KeyID, Version: req.Version, Status: st}, nil
}

// TestSDKRoundTrip_UpdateKeyStatus proves UpdateKeyStatus reaches the
// webservice status route: the key id travels in the path, the version and
// status in the body (#1948).
func TestSDKRoundTrip_UpdateKeyStatus(t *testing.T) {
	kms := &statusKMS{}
	client := kmsOverSDK(t, kms, nil)

	resp, err := client.UpdateKeyStatus(context.Background(), &platformv1.UpdateKeyStatusRequest{
		KeyId:   "kek",
		Version: 3,
		Status:  platformv1.KeyStatus_KEY_STATUS_DISABLED,
	})
	if err != nil {
		t.Fatalf("UpdateKeyStatus: %v", err)
	}
	if kms.req == nil || kms.req.KeyID != "kek" || kms.req.Version != 3 || kms.req.Status != kmsclient.KeyStatusDisabled {
		t.Fatalf("service request = %+v", kms.req)
	}
	if resp.GetKeyId() != "kek" || resp.GetVersion() != 3 ||
		resp.GetKeyStatus() != platformv1.KeyStatus_KEY_STATUS_DISABLED || !resp.GetStatus().GetSuccess() {
		t.Fatalf("reply = %v", resp)
	}
}

// TestSDKRoundTrip_UpdateKeyStatusNamesEveryStatus pins the status mapping of
// the REST transport to the daemon's platformKMSStatusToSDK and
// sdkStatusToPlatformKMS, value for value, over the real route (#1948).
func TestSDKRoundTrip_UpdateKeyStatusNamesEveryStatus(t *testing.T) {
	requests := []struct {
		sent platformv1.KeyStatus
		want kmsclient.KeyStatus
	}{
		{platformv1.KeyStatus_KEY_STATUS_ENABLED, kmsclient.KeyStatusEnabled},
		{platformv1.KeyStatus_KEY_STATUS_DISABLED, kmsclient.KeyStatusDisabled},
		{platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION, kmsclient.KeyStatusPendingDeletion},
		{platformv1.KeyStatus_KEY_STATUS_DESTROYED, kmsclient.KeyStatusDeleted},
	}
	for _, tc := range requests {
		t.Run("request "+tc.sent.String(), func(t *testing.T) {
			kms := &statusKMS{}
			client := kmsOverSDK(t, kms, nil)
			if _, err := client.UpdateKeyStatus(context.Background(), &platformv1.UpdateKeyStatusRequest{
				KeyId: "kek", Status: tc.sent,
			}); err != nil {
				t.Fatalf("UpdateKeyStatus: %v", err)
			}
			if kms.req == nil || kms.req.Status != tc.want {
				t.Fatalf("service request = %+v, want status %v", kms.req, tc.want)
			}
		})
	}

	replies := []struct {
		answered kmsclient.KeyStatus
		want     platformv1.KeyStatus
	}{
		{kmsclient.KeyStatusEnabled, platformv1.KeyStatus_KEY_STATUS_ENABLED},
		{kmsclient.KeyStatusRotating, platformv1.KeyStatus_KEY_STATUS_ENABLED},
		{kmsclient.KeyStatusDisabled, platformv1.KeyStatus_KEY_STATUS_DISABLED},
		{kmsclient.KeyStatusCompromised, platformv1.KeyStatus_KEY_STATUS_DISABLED},
		{kmsclient.KeyStatusPendingDeletion, platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION},
		{kmsclient.KeyStatusDeleted, platformv1.KeyStatus_KEY_STATUS_DESTROYED},
	}
	for _, tc := range replies {
		t.Run("reply "+tc.answered.String(), func(t *testing.T) {
			answered := tc.answered
			client := kmsOverSDK(t, &statusKMS{reply: &answered}, nil)
			resp, err := client.UpdateKeyStatus(context.Background(), &platformv1.UpdateKeyStatusRequest{
				KeyId: "kek", Status: platformv1.KeyStatus_KEY_STATUS_ENABLED,
			})
			if err != nil {
				t.Fatalf("UpdateKeyStatus: %v", err)
			}
			if resp.GetKeyStatus() != tc.want {
				t.Fatalf("reply status = %v, want %v", resp.GetKeyStatus(), tc.want)
			}
		})
	}
}

// versionedKMS answers ListKeyVersions with two versions of the key.
type versionedKMS struct {
	kmsclient.Client
	keyID   string
	created time.Time
	retired time.Time
}

func (k *versionedKMS) ListKeyVersions(_ context.Context, keyID string) (*kmsclient.ListKeyVersionsResponse, error) {
	k.keyID = keyID
	return &kmsclient.ListKeyVersionsResponse{KeyID: keyID, Versions: []kmsclient.KeyVersionInfo{
		{Version: 1, Status: kmsclient.KeyStatusDisabled, Algorithm: kmsclient.AlgorithmECDSAP384,
			CreatedAt: k.created, DisabledAt: k.retired},
		{Version: 2, Status: kmsclient.KeyStatusEnabled, Algorithm: kmsclient.AlgorithmECDSAP384,
			CreatedAt: k.retired},
	}}, nil
}

// TestSDKRoundTrip_GetKeyVersions proves GetKeyVersions reaches the
// webservice versions route and every version comes back in one reply with
// the request's key id (#1948).
func TestSDKRoundTrip_GetKeyVersions(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	retired := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	kms := &versionedKMS{created: created, retired: retired}
	client := kmsOverSDK(t, kms, nil)

	resp, err := client.GetKeyVersions(context.Background(), &platformv1.GetKeyVersionsRequest{KeyId: "kek"})
	if err != nil {
		t.Fatalf("GetKeyVersions: %v", err)
	}
	if kms.keyID != "kek" {
		t.Fatalf("service saw key %q", kms.keyID)
	}
	if resp.GetKeyId() != "kek" || resp.GetHasMore() || resp.GetNextCursor() != "" {
		t.Fatalf("reply = %v", resp)
	}
	versions := resp.GetVersions()
	if len(versions) != 2 {
		t.Fatalf("versions = %v", versions)
	}
	first, second := versions[0], versions[1]
	if first.GetVersion() != 1 || first.GetStatus() != platformv1.KeyStatus_KEY_STATUS_DISABLED ||
		first.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384 ||
		first.GetCreatedAt() != created.Unix() || first.GetDisabledAt() != retired.Unix() {
		t.Fatalf("first version = %v", first)
	}
	if second.GetVersion() != 2 || second.GetStatus() != platformv1.KeyStatus_KEY_STATUS_ENABLED ||
		second.GetCreatedAt() != retired.Unix() || second.GetDisabledAt() != 0 {
		t.Fatalf("second version = %v", second)
	}
}

// backendKMS answers BackendStatus with every field set.
type backendKMS struct {
	kmsclient.Client
}

func (backendKMS) BackendStatus(context.Context) (*kmsclient.BackendStatusResponse, error) {
	return &kmsclient.BackendStatusResponse{
		BackendType:  "tpm2",
		Status:       "healthy",
		Device:       "/dev/tpmrm0",
		Region:       "lab-1",
		KeyID:        "srk",
		PCRBanks:     []string{"sha256", "sha384"},
		PCRRegisters: []int{0, 7, 23},
		Capabilities: map[string]bool{"seal": true, "export": false},
	}, nil
}

// TestSDKRoundTrip_BackendStatus proves BackendStatus reaches the webservice
// backend status route and every field of its reply arrives (#1948).
func TestSDKRoundTrip_BackendStatus(t *testing.T) {
	client := kmsOverSDK(t, backendKMS{}, nil)

	resp, err := client.BackendStatus(context.Background(), &platformv1.BackendStatusRequest{})
	if err != nil {
		t.Fatalf("BackendStatus: %v", err)
	}
	if !resp.GetStatus().GetSuccess() || resp.GetBackendType() != "tpm2" || resp.GetBackendStatus() != "healthy" ||
		resp.GetDevice() != "/dev/tpmrm0" || resp.GetRegion() != "lab-1" || resp.GetKeyId() != "srk" ||
		!reflect.DeepEqual(resp.GetPcrBanks(), []string{"sha256", "sha384"}) ||
		!reflect.DeepEqual(resp.GetPcrRegisters(), []int32{0, 7, 23}) ||
		!reflect.DeepEqual(resp.GetCapabilities(), map[string]bool{"seal": true, "export": false}) {
		t.Fatalf("reply = %v", resp)
	}
}
