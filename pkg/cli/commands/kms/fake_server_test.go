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

package kms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/secureboot/secureboottest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// errBackend964 is the failure the in-process KMS answers with when told to fail.
var errBackend964 = status.Error(codes.Unavailable, "kms backend down")

// errFactory964 is the error a test client factory returns.
var errFactory964 = errors.New("no kms client")

// fakeKMSServer964 is platformd's KeyManagementService in process: each RPC
// answers with its canned response, or with fail when fail is set.
type fakeKMSServer964 struct {
	platformv1.UnimplementedKeyManagementServiceServer

	fail   error
	signer *secureboottest.KMS

	encrypt      *platformv1.EncryptResponse
	decrypt      *platformv1.DecryptResponse
	sign         *platformv1.SignResponse
	verify       *platformv1.VerifyResponse
	hash         *platformv1.HashResponse
	hmac         *platformv1.HMACResponse
	verifyHMAC   *platformv1.VerifyHMACResponse
	random       *platformv1.GenerateRandomResponse
	dataKey      *platformv1.GenerateDataKeyResponse
	wrappedKey   *platformv1.GenerateWrappedDataKeyResponse
	rewrap       *platformv1.RewrapResponse
	batchEncrypt *platformv1.BatchEncryptResponse
	batchDecrypt *platformv1.BatchDecryptResponse
	generateKey  *platformv1.GenerateKeyResponse
	getKey       *platformv1.GetKeyResponse
	listKeys     *platformv1.ListKeysResponse
	deleteKey    *platformv1.DeleteKeyResponse
	rotateKey    *platformv1.RotateKeyResponse
	keyVersions  *platformv1.GetKeyVersionsResponse

	gotBatchEncrypt atomic.Pointer[platformv1.BatchEncryptRequest]
	gotBatchDecrypt atomic.Pointer[platformv1.BatchDecryptRequest]
	gotDecrypt      atomic.Pointer[platformv1.DecryptRequest]
}

// answer964 returns resp, or fail when it is set.
func answer964[T any](fail error, resp T) (T, error) {
	if fail != nil {
		var zero T
		return zero, fail
	}
	return resp, nil
}

func (s *fakeKMSServer964) Encrypt(_ context.Context, _ *platformv1.EncryptRequest) (*platformv1.EncryptResponse, error) {
	return answer964(s.fail, s.encrypt)
}

func (s *fakeKMSServer964) Decrypt(_ context.Context, req *platformv1.DecryptRequest) (*platformv1.DecryptResponse, error) {
	s.gotDecrypt.Store(req)
	return answer964(s.fail, s.decrypt)
}

func (s *fakeKMSServer964) Sign(ctx context.Context, req *platformv1.SignRequest) (*platformv1.SignResponse, error) {
	if s.signer != nil {
		return s.signer.Sign(ctx, req)
	}
	return answer964(s.fail, s.sign)
}

func (s *fakeKMSServer964) Verify(_ context.Context, _ *platformv1.VerifyRequest) (*platformv1.VerifyResponse, error) {
	return answer964(s.fail, s.verify)
}

func (s *fakeKMSServer964) Hash(_ context.Context, _ *platformv1.HashRequest) (*platformv1.HashResponse, error) {
	return answer964(s.fail, s.hash)
}

func (s *fakeKMSServer964) HMAC(_ context.Context, _ *platformv1.HMACRequest) (*platformv1.HMACResponse, error) {
	return answer964(s.fail, s.hmac)
}

func (s *fakeKMSServer964) VerifyHMAC(_ context.Context, _ *platformv1.VerifyHMACRequest) (*platformv1.VerifyHMACResponse, error) {
	return answer964(s.fail, s.verifyHMAC)
}

func (s *fakeKMSServer964) GenerateRandom(_ context.Context, _ *platformv1.GenerateRandomRequest) (*platformv1.GenerateRandomResponse, error) {
	return answer964(s.fail, s.random)
}

func (s *fakeKMSServer964) GenerateDataKey(_ context.Context, _ *platformv1.GenerateDataKeyRequest) (*platformv1.GenerateDataKeyResponse, error) {
	return answer964(s.fail, s.dataKey)
}

func (s *fakeKMSServer964) GenerateWrappedDataKey(_ context.Context, _ *platformv1.GenerateWrappedDataKeyRequest) (*platformv1.GenerateWrappedDataKeyResponse, error) {
	return answer964(s.fail, s.wrappedKey)
}

func (s *fakeKMSServer964) Rewrap(_ context.Context, _ *platformv1.RewrapRequest) (*platformv1.RewrapResponse, error) {
	return answer964(s.fail, s.rewrap)
}

func (s *fakeKMSServer964) BatchEncrypt(_ context.Context, req *platformv1.BatchEncryptRequest) (*platformv1.BatchEncryptResponse, error) {
	s.gotBatchEncrypt.Store(req)
	return answer964(s.fail, s.batchEncrypt)
}

func (s *fakeKMSServer964) BatchDecrypt(_ context.Context, req *platformv1.BatchDecryptRequest) (*platformv1.BatchDecryptResponse, error) {
	s.gotBatchDecrypt.Store(req)
	return answer964(s.fail, s.batchDecrypt)
}

func (s *fakeKMSServer964) GenerateKey(_ context.Context, _ *platformv1.GenerateKeyRequest) (*platformv1.GenerateKeyResponse, error) {
	return answer964(s.fail, s.generateKey)
}

func (s *fakeKMSServer964) GetKey(_ context.Context, _ *platformv1.GetKeyRequest) (*platformv1.GetKeyResponse, error) {
	return answer964(s.fail, s.getKey)
}

func (s *fakeKMSServer964) ListKeys(_ context.Context, _ *platformv1.ListKeysRequest) (*platformv1.ListKeysResponse, error) {
	return answer964(s.fail, s.listKeys)
}

func (s *fakeKMSServer964) DeleteKey(_ context.Context, _ *platformv1.DeleteKeyRequest) (*platformv1.DeleteKeyResponse, error) {
	return answer964(s.fail, s.deleteKey)
}

func (s *fakeKMSServer964) RotateKey(_ context.Context, _ *platformv1.RotateKeyRequest) (*platformv1.RotateKeyResponse, error) {
	return answer964(s.fail, s.rotateKey)
}

func (s *fakeKMSServer964) GetKeyVersions(_ context.Context, _ *platformv1.GetKeyVersionsRequest) (*platformv1.GetKeyVersionsResponse, error) {
	return answer964(s.fail, s.keyVersions)
}

// newFakeKMSServer964 returns a server whose every RPC has a full answer.
func newFakeKMSServer964() *fakeKMSServer964 {
	handle := &platformv1.KMSKeyHandle{
		KeyId:     "tenant-kek",
		Version:   3,
		Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
		Status:    platformv1.KeyStatus_KEY_STATUS_ENABLED,
		CreatedAt: 1700000000,
	}
	metadata := &platformv1.KMSKeyMetadata{
		KeyId:              "tenant-kek",
		Name:               "Tenant KEK",
		Description:        "wraps tenant DEKs",
		Algorithm:          platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
		Status:             platformv1.KeyStatus_KEY_STATUS_ENABLED,
		Usage:              []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_ENCRYPT},
		Version:            3,
		Exportable:         true,
		DeletionProtection: true,
		CreatedAt:          1700000000,
		UpdatedAt:          1700000100,
	}
	return &fakeKMSServer964{
		encrypt:    &platformv1.EncryptResponse{KeyId: "tenant-kek", KeyVersion: 3, Ciphertext: []byte("sealed"), Nonce: []byte("nonce-123456")},
		decrypt:    &platformv1.DecryptResponse{KeyId: "tenant-kek", KeyVersion: 3, Plaintext: []byte("opened")},
		sign:       &platformv1.SignResponse{KeyId: "signing-key", KeyVersion: 1, Signature: []byte("sig-bytes"), HashAlgorithm: platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256},
		verify:     &platformv1.VerifyResponse{KeyId: "signing-key", KeyVersion: 1, Valid: true},
		hash:       &platformv1.HashResponse{Algorithm: platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256, Hash: []byte{0xde, 0xad, 0xbe, 0xef}},
		hmac:       &platformv1.HMACResponse{KeyId: "mac-key", KeyVersion: 2, Hmac: []byte("mac-bytes"), HashAlgorithm: platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256},
		verifyHMAC: &platformv1.VerifyHMACResponse{KeyId: "mac-key", KeyVersion: 2, Valid: true},
		random:     &platformv1.GenerateRandomResponse{RandomBytes: []byte{0x01, 0x02, 0x03, 0x04}},
		dataKey:    &platformv1.GenerateDataKeyResponse{KeyId: "tenant-kek", PlaintextKey: []byte("plain-dek"), EncryptedKey: []byte("wrapped-dek")},
		wrappedKey: &platformv1.GenerateWrappedDataKeyResponse{WrappingKeyId: "tenant-kek", WrappedKey: []byte("wrapped-only")},
		rewrap:     &platformv1.RewrapResponse{KeyId: "tenant-kek", SourceVersion: 2, TargetVersion: 3, Ciphertext: []byte("resealed"), Nonce: []byte("nonce-2")},
		batchEncrypt: &platformv1.BatchEncryptResponse{
			KeyId: "tenant-kek",
			Results: []*platformv1.BatchEncryptResultItem{
				{ItemId: "item-0", Status: &platformv1.Status{Success: true}, Ciphertext: bytes.Repeat([]byte("c"), 40), Nonce: bytes.Repeat([]byte("n"), 30), KeyVersion: 3},
				{ItemId: "second", Status: &platformv1.Status{Success: false, Message: "quota exceeded"}},
			},
			SuccessCount: 1,
			FailureCount: 1,
		},
		batchDecrypt: &platformv1.BatchDecryptResponse{
			KeyId: "tenant-kek",
			Results: []*platformv1.BatchDecryptResultItem{
				{ItemId: "item-0", Status: &platformv1.Status{Success: true}, Plaintext: []byte("hello"), KeyVersion: 3},
				{ItemId: "second", Status: &platformv1.Status{Success: false, Message: "bad tag"}},
			},
			SuccessCount: 1,
			FailureCount: 1,
		},
		generateKey: &platformv1.GenerateKeyResponse{Key: handle, Metadata: metadata},
		getKey:      &platformv1.GetKeyResponse{Key: handle, Metadata: metadata},
		listKeys:    &platformv1.ListKeysResponse{Keys: []*platformv1.KMSKeyHandle{handle}, NextCursor: "page-2", HasMore: true, TotalCount: 7},
		deleteKey:   &platformv1.DeleteKeyResponse{KeyId: "tenant-kek", KeyStatus: platformv1.KeyStatus_KEY_STATUS_ENABLED, DeletionDate: 1700086400},
		rotateKey:   &platformv1.RotateKeyResponse{KeyId: "tenant-kek", OldVersion: 3, NewVersion: 4},
		keyVersions: &platformv1.GetKeyVersionsResponse{
			KeyId:    "tenant-kek",
			Versions: []*platformv1.KMSKeyVersionInfo{{Version: 3, Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256, Status: platformv1.KeyStatus_KEY_STATUS_ENABLED}},
		},
	}
}

// startKMSServer964 serves srv on a unix socket in a temp dir and returns the
// CLI flags that reach it in format.
func startKMSServer964(t *testing.T, srv *fakeKMSServer964) func(cli.OutputFormat) *cli.CommonFlags {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	gs := grpc.NewServer()
	platformv1.RegisterKeyManagementServiceServer(gs, srv)
	served := make(chan error, 1)
	go func() { served <- gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		// Stop can win the race with Serve's start; Serve then returns ErrServerStopped.
		if err := <-served; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})

	return func(format cli.OutputFormat) *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: format,
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
			},
		}
	}
}

// capture964 runs fn with os.Stdout redirected and returns what it wrote.
func capture964(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdout
	os.Stdout = w

	var buf bytes.Buffer
	copied := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(&buf, r)
		copied <- copyErr
	}()

	runErr := fn()
	os.Stdout = orig
	require.NoError(t, w.Close())
	require.NoError(t, <-copied)
	require.NoError(t, r.Close())
	return buf.String(), runErr
}

// json964 decodes the JSON the CLI printed.
func json964(t *testing.T, out string) map[string]any {
	t.Helper()
	var v map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &v), "output: %q", out)
	return v
}

// inputFile964 writes data to a temp file and returns its path.
func inputFile964(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
	return path
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
