package kms

import (
	"errors"
	"net/http"
	"reflect"
	"testing"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
)

func TestCoverage964_ImportKeyForwardsParsedRequest(t *testing.T) {
	f := newCovFakes(nil)
	body := `{"key_material":"AQID","name":"imp","algorithm":"ecdsa_p384","usage":["sign","Verify"],"tags":{"t":"v"}}`
	w := covServe(f.handlers().ImportKey, covRequest(http.MethodPost, "/keys/import", body, nil))
	covStatus(t, w, http.StatusCreated)

	got := f.kms.importReq
	if got.Algorithm != kmsclient.AlgorithmECDSAP384 || got.Name != "imp" || string(got.KeyMaterial) != "\x01\x02\x03" {
		t.Fatalf("forwarded request = %+v", got)
	}
	if !reflect.DeepEqual(got.Usage, []kmsclient.KeyUsage{kmsclient.KeyUsageSign, kmsclient.KeyUsageVerify}) || got.Tags["t"] != "v" {
		t.Fatalf("usage/tags = %v %v", got.Usage, got.Tags)
	}
	var out ImportKeyResponse
	decodeEnvelope(t, w, &out)
	if out != (ImportKeyResponse{KeyID: "imported", Version: 1, Algorithm: "ECDSA-P384"}) {
		t.Fatalf("response = %+v", out)
	}
}

func TestCoverage964_KeyReadHandlersEncodeSDKValues(t *testing.T) {
	f := newCovFakes(nil)
	h := f.handlers()

	w := covServe(h.ListKeys, covRequest(http.MethodGet, "/keys", "", nil))
	covStatus(t, w, http.StatusOK)
	var list ListKeysResponse
	decodeEnvelope(t, w, &list)
	want := KeyInfoResponse{KeyID: "k1", Name: "one", Algorithm: "RSA-2048", Version: 2, Usage: []string{"SIGN"}, CreatedAt: covTime, RotatedAt: covTime}
	if len(list.Keys) != 1 || !reflect.DeepEqual(list.Keys[0], want) {
		t.Fatalf("keys = %+v", list.Keys)
	}

	w = covServe(h.GetKey, covRequest(http.MethodGet, "/keys/key-1", "", nameVars))
	covStatus(t, w, http.StatusOK)
	var key KeyInfoResponse
	decodeEnvelope(t, w, &key)
	if key.KeyID != "key-1" || key.Algorithm != "ED25519" || key.Version != 3 || !reflect.DeepEqual(key.Usage, []string{"SIGN", "VERIFY"}) {
		t.Fatalf("key = %+v", key)
	}

	w = covServe(h.ListKeyVersions, covRequest(http.MethodGet, "/keys/key-1/versions", "", nameVars))
	covStatus(t, w, http.StatusOK)
	var versions ListKeyVersionsResponse
	decodeEnvelope(t, w, &versions)
	wantVersions := []KeyVersionInfoResponse{
		{Version: 1, Status: "DISABLED", Algorithm: "AES-256-GCM", CreatedAt: covTime, DisabledAt: covTime},
		{Version: 2, Status: "ENABLED", Algorithm: "AES-256-GCM", CreatedAt: covTime},
	}
	if !reflect.DeepEqual(versions.Versions, wantVersions) {
		t.Fatalf("versions = %+v", versions.Versions)
	}
}

func TestCoverage964_DeleteKeyAndUpdateStatusTargetNamedKey(t *testing.T) {
	f := newCovFakes(nil)
	h := f.handlers()

	w := covServe(h.DeleteKey, covRequest(http.MethodDelete, "/keys/key-1", "", nameVars))
	covStatus(t, w, http.StatusOK)
	if f.kms.keyID != "key-1" {
		t.Fatalf("deleted key = %q", f.kms.keyID)
	}

	w = covServe(h.UpdateKeyStatus, covRequest(http.MethodPut, "/keys/key-1/status", `{"status":" pending_deletion ","version":7}`, nameVars))
	covStatus(t, w, http.StatusOK)
	if got := f.kms.statusReq; got.KeyID != "key-1" || got.Version != 7 || got.Status != kmsclient.KeyStatusPendingDeletion {
		t.Fatalf("status request = %+v", got)
	}
	var out UpdateKeyStatusResponse
	decodeEnvelope(t, w, &out)
	if out != (UpdateKeyStatusResponse{KeyID: "key-1", Version: 7, Status: "PENDING_DELETION"}) {
		t.Fatalf("response = %+v", out)
	}
}

func TestCoverage964_CryptoHandlersForwardKeyAndHash(t *testing.T) {
	f := newCovFakes(nil)
	h := f.handlers()

	w := covServe(h.Verify, covRequest(http.MethodPost, "/", `{"data":"ZA==","signature":"cw==","hash":"sha512"}`, nameVars))
	covStatus(t, w, http.StatusOK)
	var verify VerifyResponse
	decodeEnvelope(t, w, &verify)
	if !verify.Valid || f.crypto.verify.KeyID != "key-1" || f.crypto.verify.HashAlg != cryptoclient.HashSHA512 ||
		string(f.crypto.verify.Data) != "d" || string(f.crypto.verify.Signature) != "s" {
		t.Fatalf("verify = %+v, request = %+v", verify, f.crypto.verify)
	}

	w = covServe(h.HMAC, covRequest(http.MethodPost, "/", `{"data":"ZA==","hash":"SHA-384"}`, nameVars))
	covStatus(t, w, http.StatusOK)
	var mac HMACResponse
	decodeEnvelope(t, w, &mac)
	if mac.KeyID != "key-1" || string(mac.HMAC) != "mac" || f.crypto.hmac.HashAlg != cryptoclient.HashSHA384 {
		t.Fatalf("hmac = %+v, request = %+v", mac, f.crypto.hmac)
	}

	w = covServe(h.VerifyHMAC, covRequest(http.MethodPost, "/", `{"data":"ZA==","hmac":"bQ=="}`, nameVars))
	covStatus(t, w, http.StatusOK)
	var verifyMAC VerifyHMACResponse
	decodeEnvelope(t, w, &verifyMAC)
	if !verifyMAC.Valid || string(f.crypto.verifyMAC.HMAC) != "m" || f.crypto.verifyMAC.HashAlg != cryptoclient.HashSHA256 {
		t.Fatalf("verify hmac = %+v, request = %+v", verifyMAC, f.crypto.verifyMAC)
	}

	w = covServe(h.Hash, covRequest(http.MethodPost, "/", `{"data":"ZA==","hash":"sha384"}`, nil))
	covStatus(t, w, http.StatusOK)
	var hash HashResponse
	decodeEnvelope(t, w, &hash)
	if hash.Hash != "SHA-384" || string(hash.Digest) != "digest" {
		t.Fatalf("hash = %+v", hash)
	}

	w = covServe(h.GenerateRandom, covRequest(http.MethodPost, "/", `{"num_bytes":16}`, nil))
	covStatus(t, w, http.StatusOK)
	var random GenerateRandomResponse
	decodeEnvelope(t, w, &random)
	if len(random.Bytes) != 16 || f.crypto.random.NumBytes != 16 {
		t.Fatalf("random = %d bytes, request = %+v", len(random.Bytes), f.crypto.random)
	}

	// The route keeps its contract: every positive count goes to the crypto
	// client. The console's 1..1024 limit is the console's own (#2849
	// Codex P1), so a direct caller's 4096-byte draw is served.
	w = covServe(h.GenerateRandom, covRequest(http.MethodPost, "/", `{"num_bytes":4096}`, nil))
	covStatus(t, w, http.StatusOK)
	decodeEnvelope(t, w, &random)
	if f.crypto.random.NumBytes != 4096 || len(random.Bytes) != 4096 {
		t.Fatalf("random = %d bytes, request = %+v, want 4096", len(random.Bytes), f.crypto.random)
	}
}

func TestCoverage964_CreateDEKPrefersSDKVersion(t *testing.T) {
	cases := []struct {
		name string
		dek  *dekclient.DEKInfo
		want CreateDEKResponse
	}{
		{"SDK returns DEK", &dekclient.DEKInfo{Algorithm: "CHACHA20-POLY1305", Version: 3}, CreateDEKResponse{Path: "app/db", Version: 3, Algorithm: "CHACHA20-POLY1305"}},
		{"SDK omits DEK", nil, CreateDEKResponse{Path: "app/db", Algorithm: "AES-256-GCM"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCovFakes(nil)
			f.dek.dek = tc.dek
			w := covServe(f.handlers().CreateDEK, covRequest(http.MethodPost, "/deks", `{"path":"app/db","algorithm":"AES-256-GCM","description":"d"}`, nil))
			covStatus(t, w, http.StatusCreated)
			if f.dek.createReq.Description != "d" {
				t.Fatalf("request = %+v", f.dek.createReq)
			}
			var out CreateDEKResponse
			decodeEnvelope(t, w, &out)
			if out != tc.want {
				t.Fatalf("response = %+v, want %+v", out, tc.want)
			}
		})
	}
}

func TestCoverage964_DEKHandlersUsePathVar(t *testing.T) {
	f := newCovFakes(nil)
	f.dek.dek = &dekclient.DEKInfo{
		Path: "app/db", Algorithm: "AES-256-GCM", Version: 5, Status: "active", IsDefault: true,
		CreatedAt: covTime, RotatedAt: covTime, UsageCount: 9, BytesUsed: 10, MaxUsageCount: 100,
		MaxBytesUsed: 200, WarningPercent: 80, Description: "db", BackendType: "pkcs8",
	}
	h := f.handlers()
	wantInfo := DEKInfoResponse{
		Path: "app/db", Algorithm: "AES-256-GCM", Version: 5, Status: "active", IsDefault: true,
		CreatedAt: covTime, RotatedAt: covTime, UsageCount: 9, BytesUsed: 10, Description: "db", BackendType: "pkcs8",
	}

	w := covServe(h.ListDEKs, covRequest(http.MethodGet, "/deks", "", nil))
	covStatus(t, w, http.StatusOK)
	var list ListDEKsResponse
	decodeEnvelope(t, w, &list)
	if len(list.DEKs) != 1 || list.DEKs[0] != wantInfo {
		t.Fatalf("deks = %+v", list.DEKs)
	}

	w = covServe(h.GetDEK, covRequest(http.MethodGet, "/deks/app/db", "", dekVars))
	covStatus(t, w, http.StatusOK)
	var info DEKInfoResponse
	decodeEnvelope(t, w, &info)
	if info != wantInfo || f.dek.path != "app/db" {
		t.Fatalf("dek = %+v (path %q)", info, f.dek.path)
	}

	w = covServe(h.GetDEKStatus, covRequest(http.MethodGet, "/deks/app/db/status", "", dekVars))
	covStatus(t, w, http.StatusOK)
	var st DEKStatusResponse
	decodeEnvelope(t, w, &st)
	wantStatus := DEKStatusResponse{
		Path: "app/db", Algorithm: "AES-256-GCM", Version: 5, Status: "active", IsDefault: true,
		UsageCount: 9, BytesUsed: 10, MaxUsageCount: 100, MaxBytesUsed: 200, WarningPercent: 80,
		CreatedAt: covTime, RotatedAt: covTime,
	}
	if st != wantStatus {
		t.Fatalf("status = %+v", st)
	}

	w = covServe(h.RotateDEK, covRequest(http.MethodPost, "/deks/app/db/rotate", "", dekVars))
	covStatus(t, w, http.StatusOK)
	var rot RotateDEKResponse
	decodeEnvelope(t, w, &rot)
	if rot != (RotateDEKResponse{Path: "app/db", NewVersion: 2}) || f.dek.rotateReq.Path != "app/db" {
		t.Fatalf("rotate = %+v", rot)
	}
}

func TestCoverage964_GetDEKStatusWithoutDEKIsEmpty(t *testing.T) {
	f := newCovFakes(nil)
	f.dek.dek = nil
	w := covServe(f.handlers().GetDEKStatus, covRequest(http.MethodGet, "/", "", dekVars))
	covStatus(t, w, http.StatusOK)
	var st DEKStatusResponse
	decodeEnvelope(t, w, &st)
	if st != (DEKStatusResponse{}) {
		t.Fatalf("status = %+v, want zero value", st)
	}
	if encodeDEK(nil) != (DEKInfoResponse{}) {
		t.Fatal("encodeDEK(nil) is not the zero value")
	}
}

func TestCoverage964_DeleteDEKForwardsForce(t *testing.T) {
	cases := []struct {
		target string
		force  bool
	}{
		{"/deks/app/db?force=true", true},
		{"/deks/app/db?force=yes", false},
		{"/deks/app/db", false},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			f := newCovFakes(nil)
			w := covServe(f.handlers().DeleteDEK, covRequest(http.MethodDelete, tc.target, "", dekVars))
			covStatus(t, w, http.StatusOK)
			if got := f.dek.deleteReq; got.Path != "app/db" || got.Force != tc.force {
				t.Fatalf("delete request = %+v, want force %v", got, tc.force)
			}
		})
	}
}

func TestCoverage964_StoreSecretBuildsData(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantPath string
		wantData map[string]interface{}
	}{
		{"path only", `{"path":"db/pw","value":"aGk="}`, "db/pw", map[string]interface{}{"value": SecretValue("hi")}},
		{"name promoted with metadata", `{"name":"web","value":"plain text","content_type":"text/plain","description":"d","tags":{"env":"dev"}}`, "web",
			map[string]interface{}{"value": SecretValue("plain text"), "content_type": "text/plain", "description": "d"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCovFakes(nil)
			w := covServe(f.handlers().StoreSecret, covRequest(http.MethodPost, "/secrets", tc.body, nil))
			covStatus(t, w, http.StatusCreated)
			got := f.secrets.storeReq
			if got.Path != tc.wantPath || !reflect.DeepEqual(got.Data, tc.wantData) {
				t.Fatalf("store request = %+v", got)
			}
			var out StoreSecretResponse
			decodeEnvelope(t, w, &out)
			if out != (StoreSecretResponse{Path: tc.wantPath, Version: 4}) {
				t.Fatalf("response = %+v", out)
			}
		})
	}
}

func TestCoverage964_SecretHandlersTargetNamedSecret(t *testing.T) {
	f := newCovFakes(nil)
	h := f.handlers()
	secretVars := map[string]string{"name": "db/pw", "version": "2"}

	w := covServe(h.ListSecrets, covRequest(http.MethodGet, "/secrets?prefix=db/", "", nil))
	covStatus(t, w, http.StatusOK)
	var list ListSecretsResponse
	decodeEnvelope(t, w, &list)
	if f.secrets.prefix != "db/" || len(list.Secrets) != 2 || list.Secrets[1].Path != "db/b" {
		t.Fatalf("list = %+v (prefix %q)", list, f.secrets.prefix)
	}

	w = covServe(h.DeleteSecret, covRequest(http.MethodDelete, "/", "", secretVars))
	covStatus(t, w, http.StatusOK)
	if f.secrets.deleted != "db/pw" {
		t.Fatalf("deleted = %q", f.secrets.deleted)
	}

	w = covServe(h.RollbackSecret, covRequest(http.MethodPost, "/", `{"version":2}`, secretVars))
	covStatus(t, w, http.StatusOK)
	var rb RollbackSecretResponse
	decodeEnvelope(t, w, &rb)
	if rb != (RollbackSecretResponse{Path: "db/pw", Version: 12}) || f.secrets.rollbackReq.TargetVersion != 2 {
		t.Fatalf("rollback = %+v", rb)
	}

	w = covServe(h.ListSecretVersions, covRequest(http.MethodGet, "/", "", secretVars))
	covStatus(t, w, http.StatusOK)
	var versions ListSecretVersionsResponse
	decodeEnvelope(t, w, &versions)
	wantVersions := []SecretVersionResponse{{Path: "db/pw", Version: 1, CreatedAt: covTime}, {Path: "db/pw", Version: 2, CreatedAt: covTime}}
	if !reflect.DeepEqual(versions.Versions, wantVersions) {
		t.Fatalf("versions = %+v", versions.Versions)
	}

	w = covServe(h.GetSecretVersion, covRequest(http.MethodGet, "/", "", secretVars))
	covStatus(t, w, http.StatusOK)
	var v SecretVersionResponse
	decodeEnvelope(t, w, &v)
	if !reflect.DeepEqual(v, SecretVersionResponse{Path: "db/pw", Version: 2, Value: []byte("v"), CreatedAt: covTime}) ||
		f.secrets.versionReq.SecretID != "db/pw" {
		t.Fatalf("version = %+v", v)
	}
}

func TestCoverage964_UpdateSecretStatusMapsEnabled(t *testing.T) {
	cases := []struct {
		body string
		want secretsclient.SecretStatus
	}{
		{`{"enabled":true}`, secretsclient.SecretStatusEnabled},
		{`{"enabled":false}`, secretsclient.SecretStatusDisabled},
	}
	for _, tc := range cases {
		t.Run(tc.body, func(t *testing.T) {
			f := newCovFakes(nil)
			w := covServe(f.handlers().UpdateSecretStatus, covRequest(http.MethodPut, "/", tc.body, nameVars))
			covStatus(t, w, http.StatusOK)
			if got := f.secrets.statusReq; got.SecretID != "key-1" || got.Status != tc.want {
				t.Fatalf("status request = %+v, want %q", got, tc.want)
			}
		})
	}
}

func TestCoverage964_ParseKeyAlgorithm(t *testing.T) {
	cases := []struct {
		in   string
		want kmsclient.KeyAlgorithm
	}{
		{"aes-256-gcm", kmsclient.AlgorithmAES256GCM},
		{"AES256GCM", kmsclient.AlgorithmAES256GCM},
		{" aes_256 ", kmsclient.AlgorithmAES256GCM},
		{"chacha20_poly1305", kmsclient.AlgorithmChaCha20Poly1305},
		{"CHACHA20POLY1305", kmsclient.AlgorithmChaCha20Poly1305},
		{"rsa-2048", kmsclient.AlgorithmRSA2048},
		{"RSA2048", kmsclient.AlgorithmRSA2048},
		{"rsa_4096", kmsclient.AlgorithmRSA4096},
		{"RSA4096", kmsclient.AlgorithmRSA4096},
		{"ecdsa-p256", kmsclient.AlgorithmECDSAP256},
		{"ECDSAP256", kmsclient.AlgorithmECDSAP256},
		{"p256", kmsclient.AlgorithmECDSAP256},
		{"ECDSA-P384", kmsclient.AlgorithmECDSAP384},
		{"ecdsap384", kmsclient.AlgorithmECDSAP384},
		{"P384", kmsclient.AlgorithmECDSAP384},
		{"ed25519", kmsclient.AlgorithmED25519},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := parseKeyAlgorithm(tc.in)
			if err != nil || got != tc.want {
				t.Fatalf("parseKeyAlgorithm(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
			}
		})
	}

	_, err := parseKeyAlgorithm("DES")
	var unknown *ErrUnknownAlgorithm
	if !errors.As(err, &unknown) || unknown.Algorithm != "DES" {
		t.Fatalf("parseKeyAlgorithm(DES) error = %v, want *ErrUnknownAlgorithm", err)
	}
}

func TestCoverage964_ParseKeyStatus(t *testing.T) {
	cases := []struct {
		in   string
		want kmsclient.KeyStatus
	}{
		{"enabled", kmsclient.KeyStatusEnabled},
		{"DISABLED", kmsclient.KeyStatusDisabled},
		{" pending_deletion ", kmsclient.KeyStatusPendingDeletion},
		{"Deleted", kmsclient.KeyStatusDeleted},
		{"rotating", kmsclient.KeyStatusRotating},
		{"COMPROMISED", kmsclient.KeyStatusCompromised},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := parseKeyStatus(tc.in)
			if err != nil || got != tc.want {
				t.Fatalf("parseKeyStatus(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
			}
		})
	}

	_, err := parseKeyStatus("asleep")
	var invalid *ErrInvalidRequest
	if !errors.As(err, &invalid) || invalid.Field != "status" {
		t.Fatalf("parseKeyStatus(asleep) error = %v, want *ErrInvalidRequest on status", err)
	}
}

func TestCoverage964_ParseHashAlgorithm(t *testing.T) {
	cases := map[string]cryptoclient.HashAlgorithm{
		"sha-384": cryptoclient.HashSHA384,
		"SHA384":  cryptoclient.HashSHA384,
		"sha-512": cryptoclient.HashSHA512,
		"SHA512":  cryptoclient.HashSHA512,
		"sha-256": cryptoclient.HashSHA256,
		"":        cryptoclient.HashSHA256,
		"md5":     cryptoclient.HashSHA256,
	}
	for in, want := range cases {
		if got := parseHashAlgorithm(in); got != want {
			t.Errorf("parseHashAlgorithm(%q) = %v, want %v", in, got, want)
		}
	}
}
