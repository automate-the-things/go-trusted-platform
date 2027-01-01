package kms

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
)

// covErr is the typed SDK error the fakes return. Its text drives
// the status mapping in Handlers.fail.
type covErr string

func (e covErr) Error() string { return string(e) }

var covTime = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

// covKMS records the requests the key handlers send and returns err when set.
type covKMS struct {
	kmsclient.Client
	err       error
	importReq *kmsclient.ImportKeyRequest
	statusReq *kmsclient.UpdateKeyStatusRequest
	keyID     string
}

func (f *covKMS) ImportKey(_ context.Context, req *kmsclient.ImportKeyRequest) (*kmsclient.ImportKeyResponse, error) {
	f.importReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &kmsclient.ImportKeyResponse{KeyID: "imported", Version: 1, Algorithm: req.Algorithm}, nil
}

func (f *covKMS) ListKeys(_ context.Context) (*kmsclient.ListKeysResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &kmsclient.ListKeysResponse{Keys: []kmsclient.KeyInfo{{
		KeyID: "k1", Name: "one", Algorithm: kmsclient.AlgorithmRSA2048, Version: 2,
		Usage: []kmsclient.KeyUsage{kmsclient.KeyUsageSign}, CreatedAt: covTime, RotatedAt: covTime,
	}}}, nil
}

func (f *covKMS) GetKey(_ context.Context, keyID string) (*kmsclient.KeyInfo, error) {
	f.keyID = keyID
	if f.err != nil {
		return nil, f.err
	}
	return &kmsclient.KeyInfo{
		KeyID: keyID, Name: "named", Algorithm: kmsclient.AlgorithmED25519, Version: 3,
		Usage: []kmsclient.KeyUsage{kmsclient.KeyUsageSign, kmsclient.KeyUsageVerify},
	}, nil
}

func (f *covKMS) DeleteKey(_ context.Context, keyID string) error {
	f.keyID = keyID
	return f.err
}

func (f *covKMS) UpdateKeyStatus(_ context.Context, req *kmsclient.UpdateKeyStatusRequest) (*kmsclient.UpdateKeyStatusResponse, error) {
	f.statusReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &kmsclient.UpdateKeyStatusResponse{KeyID: req.KeyID, Version: req.Version, Status: req.Status}, nil
}

func (f *covKMS) ListKeyVersions(_ context.Context, keyID string) (*kmsclient.ListKeyVersionsResponse, error) {
	f.keyID = keyID
	if f.err != nil {
		return nil, f.err
	}
	return &kmsclient.ListKeyVersionsResponse{KeyID: keyID, Versions: []kmsclient.KeyVersionInfo{
		{Version: 1, Status: kmsclient.KeyStatusDisabled, Algorithm: kmsclient.AlgorithmAES256GCM, CreatedAt: covTime, DisabledAt: covTime},
		{Version: 2, Status: kmsclient.KeyStatusEnabled, Algorithm: kmsclient.AlgorithmAES256GCM, CreatedAt: covTime},
	}}, nil
}

// covCrypto records the requests the crypto handlers send.
type covCrypto struct {
	cryptoclient.Client
	err       error
	verify    *cryptoclient.VerifyRequest
	hmac      *cryptoclient.GenerateHMACRequest
	verifyMAC *cryptoclient.VerifyHMACRequest
	hash      *cryptoclient.HashRequest
	random    *cryptoclient.GenerateRandomRequest
}

func (f *covCrypto) Verify(_ context.Context, req *cryptoclient.VerifyRequest) (*cryptoclient.VerifyResponse, error) {
	f.verify = req
	if f.err != nil {
		return nil, f.err
	}
	return &cryptoclient.VerifyResponse{Valid: true}, nil
}

func (f *covCrypto) GenerateHMAC(_ context.Context, req *cryptoclient.GenerateHMACRequest) (*cryptoclient.GenerateHMACResponse, error) {
	f.hmac = req
	if f.err != nil {
		return nil, f.err
	}
	return &cryptoclient.GenerateHMACResponse{KeyID: req.KeyID, HMAC: []byte("mac")}, nil
}

func (f *covCrypto) VerifyHMAC(_ context.Context, req *cryptoclient.VerifyHMACRequest) (*cryptoclient.VerifyHMACResponse, error) {
	f.verifyMAC = req
	if f.err != nil {
		return nil, f.err
	}
	return &cryptoclient.VerifyHMACResponse{Valid: true}, nil
}

func (f *covCrypto) Hash(_ context.Context, req *cryptoclient.HashRequest) (*cryptoclient.HashResponse, error) {
	f.hash = req
	if f.err != nil {
		return nil, f.err
	}
	return &cryptoclient.HashResponse{HashAlg: req.HashAlg, Hash: []byte("digest")}, nil
}

func (f *covCrypto) GenerateRandom(_ context.Context, req *cryptoclient.GenerateRandomRequest) (*cryptoclient.GenerateRandomResponse, error) {
	f.random = req
	if f.err != nil {
		return nil, f.err
	}
	return &cryptoclient.GenerateRandomResponse{RandomBytes: make([]byte, req.NumBytes)}, nil
}

// covDEK records the requests the DEK handlers send. A nil dek makes the
// lookups return a nil DEKInfo, as an SDK that omits it would.
type covDEK struct {
	dekclient.Client
	err       error
	dek       *dekclient.DEKInfo
	createReq *dekclient.CreateDEKRequest
	deleteReq *dekclient.DeleteDEKRequest
	rotateReq *dekclient.RotateDEKRequest
	path      string
}

func (f *covDEK) CreateDEK(_ context.Context, req *dekclient.CreateDEKRequest) (*dekclient.CreateDEKResponse, error) {
	f.createReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.CreateDEKResponse{DEK: f.dek}, nil
}

func (f *covDEK) GetDEK(_ context.Context, path string) (*dekclient.DEKInfo, error) {
	f.path = path
	if f.err != nil {
		return nil, f.err
	}
	return f.dek, nil
}

func (f *covDEK) ListDEKs(_ context.Context, _ *dekclient.ListDEKsRequest) (*dekclient.ListDEKsResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.ListDEKsResponse{DEKs: []dekclient.DEKInfo{*f.dek}, TotalCount: 1}, nil
}

func (f *covDEK) RotateDEK(_ context.Context, req *dekclient.RotateDEKRequest) (*dekclient.RotateDEKResponse, error) {
	f.rotateReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.RotateDEKResponse{Path: req.Path, OldVersion: 1, NewVersion: 2}, nil
}

func (f *covDEK) DeleteDEK(_ context.Context, req *dekclient.DeleteDEKRequest) (*dekclient.DeleteDEKResponse, error) {
	f.deleteReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.DeleteDEKResponse{Path: req.Path, Deleted: true}, nil
}

func (f *covDEK) GetDEKStatus(_ context.Context, path string) (*dekclient.DEKStatusResponse, error) {
	f.path = path
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.DEKStatusResponse{DEK: f.dek}, nil
}

// covSecrets records the requests the secret handlers send.
type covSecrets struct {
	secretsclient.Client
	err         error
	storeReq    *secretsclient.StoreSecretRequest
	rollbackReq *secretsclient.RollbackSecretRequest
	statusReq   *secretsclient.UpdateSecretStatusRequest
	versionReq  *secretsclient.GetSecretVersionRequest
	prefix      string
	deleted     string
}

func (f *covSecrets) Store(_ context.Context, req *secretsclient.StoreSecretRequest) (*secretsclient.StoreSecretResponse, error) {
	f.storeReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &secretsclient.StoreSecretResponse{Version: 4}, nil
}

func (f *covSecrets) List(_ context.Context, prefix string) (*secretsclient.ListSecretsResponse, error) {
	f.prefix = prefix
	if f.err != nil {
		return nil, f.err
	}
	return &secretsclient.ListSecretsResponse{Paths: []string{prefix + "a", prefix + "b"}}, nil
}

func (f *covSecrets) Delete(_ context.Context, path string) error {
	f.deleted = path
	return f.err
}

func (f *covSecrets) Rollback(_ context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	f.rollbackReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &secretsclient.RollbackSecretResponse{SecretID: req.SecretID, NewVersion: req.TargetVersion + 10}, nil
}

func (f *covSecrets) UpdateStatus(_ context.Context, req *secretsclient.UpdateSecretStatusRequest) error {
	f.statusReq = req
	return f.err
}

func (f *covSecrets) ListVersions(_ context.Context, _ string) (*secretsclient.ListSecretVersionsResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &secretsclient.ListSecretVersionsResponse{Versions: []secretsclient.SecretVersionInfo{
		{Version: 1, CreatedAt: covTime},
		{Version: 2, CreatedAt: covTime},
	}}, nil
}

func (f *covSecrets) GetVersion(_ context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	f.versionReq = req
	if f.err != nil {
		return nil, f.err
	}
	data, err := common.EncodeSecretData(map[string]interface{}{"value": []byte("v")})
	if err != nil {
		return nil, err
	}
	return &secretsclient.SecretVersionInfo{SecretID: req.SecretID, Version: req.Version, Data: data, CreatedAt: covTime}, nil
}

// covFakes bundles one of each fake so a test can wire every service.
type covFakes struct {
	kms     *covKMS
	crypto  *covCrypto
	dek     *covDEK
	secrets *covSecrets
}

func newCovFakes(err error) *covFakes {
	return &covFakes{
		kms:     &covKMS{err: err},
		crypto:  &covCrypto{err: err},
		dek:     &covDEK{err: err, dek: &dekclient.DEKInfo{Path: "app/db", Algorithm: "AES-256-GCM", Version: 5}},
		secrets: &covSecrets{err: err},
	}
}

func (f *covFakes) handlers() *Handlers {
	logger := logging.DefaultLogger()
	return NewHandlers(logger, f.kms, f.crypto, f.dek, f.secrets, response.NewResponseWriter(logger, nil))
}

// covRequest builds a request with a raw body and the given mux vars.
func covRequest(method, target, body string, vars map[string]string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	return mux.SetURLVars(req, vars)
}

func covServe(h http.HandlerFunc, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h(w, req)
	return w
}

func covStatus(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status = %d, want %d (body: %s)", w.Code, want, w.Body.String())
	}
}

var (
	nameVars = map[string]string{"name": "key-1"}
	dekVars  = map[string]string{"path": "app/db"}
)
