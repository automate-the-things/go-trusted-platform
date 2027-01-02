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

package commands

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/registry"
	platformquicbaas "github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

var errRegistryTestKeyNotFound = errors.New("kms: key not found")

// registryTestSDK is an SDK client whose Security().KMS() and
// Security().Crypto() hold one real ECDSA key. Only the calls the registry
// signer makes are implemented; any other call panics on the nil embedded
// interface.
type registryTestSDK struct {
	quicbaassdk.Client
	security *registryTestSecurity
}

func (c *registryTestSDK) Security() quicbaassdk.SecurityService { return c.security }

type registryTestSecurity struct {
	quicbaassdk.SecurityService
	kms    *registryTestKMS
	crypto *registryTestCrypto
}

func (s *registryTestSecurity) KMS() quicbaassdk.KMSClient       { return s.kms }
func (s *registryTestSecurity) Crypto() quicbaassdk.CryptoClient { return s.crypto }

type registryTestKMS struct {
	kms.Client
	keyID string
}

func (k *registryTestKMS) GetKey(_ context.Context, keyID string) (*kms.KeyInfo, error) {
	if keyID != k.keyID {
		return nil, errRegistryTestKeyNotFound
	}
	return &kms.KeyInfo{KeyID: keyID, Algorithm: kms.AlgorithmECDSAP256}, nil
}

type registryTestCrypto struct {
	quicbaassdk.CryptoClient
	priv *ecdsa.PrivateKey
}

func (c *registryTestCrypto) Sign(_ context.Context, req *quicbaassdk.SignRequest) (*quicbaassdk.SignResponse, error) {
	sig, err := ecdsa.SignASN1(rand.Reader, c.priv, req.Data)
	if err != nil {
		return nil, err
	}
	return &quicbaassdk.SignResponse{Signature: sig}, nil
}

func newRegistryTestSDK(t *testing.T, keyID string) *registryTestSDK {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return &registryTestSDK{security: &registryTestSecurity{
		kms:    &registryTestKMS{keyID: keyID},
		crypto: &registryTestCrypto{priv: priv},
	}}
}

func registryTestImage() *registry.Image {
	const layerType = "application/vnd.oci.image.layer.v1.tar"
	content := []byte("layer")
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	return &registry.Image{
		Manifest: &registry.ImageManifest{
			SchemaVersion: 2,
			MediaType:     "application/vnd.oci.image.manifest.v1+json",
			Layers:        []registry.Descriptor{{MediaType: layerType, Digest: digest, Size: int64(len(content))}},
		},
		Layers: []registry.Layer{{Digest: digest, MediaType: layerType, Size: int64(len(content)), Content: content}},
	}
}

func TestRegistryManifestSigner_SignsWithTheSDKKey(t *testing.T) {
	sdk := newRegistryTestSDK(t, "web-sign")
	signer, err := registryManifestSigner(sdk)
	if err != nil || signer == nil {
		t.Fatalf("registryManifestSigner = (%v, %v), want a signer", signer, err)
	}
	digest := sha256.Sum256([]byte("manifest"))
	sig, alg, err := signer.Sign(context.Background(), "web-sign", digest[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if alg != registry.SignatureAlgorithmECDSAP256SHA256 {
		t.Errorf("algorithm = %q, want %q", alg, registry.SignatureAlgorithmECDSAP256SHA256)
	}
	if !ecdsa.VerifyASN1(&sdk.security.crypto.priv.PublicKey, digest[:], sig) {
		t.Fatal("the signature does not verify under the SDK KMS key")
	}
	_, _, err = signer.Sign(context.Background(), "no-such-key", digest[:])
	if !errors.As(err, &registry.ErrSigningKeyUnavailable{}) {
		t.Fatalf("Sign with a missing key = %v, want ErrSigningKeyUnavailable", err)
	}
}

func TestRegistryManifestSigner_NoSDKClientGivesNoSigner(t *testing.T) {
	signer, err := registryManifestSigner(nil)
	if err != nil || signer != nil {
		t.Fatalf("registryManifestSigner(nil) = (%v, %v), want no signer and no error", signer, err)
	}
}

// Without an SDK client the daemon wires no signer: a signed push is
// refused with ErrSigningNotConfigured rather than signed with local keys.
func TestInitRegistryService_NoSDKClientRefusesSignedPush(t *testing.T) {
	cfg := &daemon.Config{}
	initRegistryServiceOnConfig(newTestLogger(), &app.App{PlatformDir: t.TempDir()}, cfg)
	t.Cleanup(func() { delete(registryBackends, cfg) })

	reg, ok := registryBackends[cfg].(*registry.Registry)
	if !ok || cfg.RegistryService == nil {
		t.Fatalf("registry not wired: backend %T", registryBackends[cfg])
	}
	err := reg.Push(context.Background(), "apps/web:v1", registryTestImage(), registry.PushOptions{SignImage: true})
	if !errors.As(err, &registry.ErrSigningNotConfigured{}) {
		t.Fatalf("signed Push = %v, want ErrSigningNotConfigured", err)
	}
	if err := reg.Push(context.Background(), "apps/web:v1", registryTestImage(), registry.PushOptions{}); err != nil {
		t.Fatalf("unsigned Push: %v", err)
	}
}

// TestRegistryStorage_MetadataEntities checks the daemon's registry
// storage wiring (#2422): without entity storage manifests stay on the KV
// path; with the node's QuicBaaS entity storage new manifests are stored
// as RegistryManifest entities and read back from them.
func TestRegistryStorage_MetadataEntities(t *testing.T) {
	ctx := context.Background()
	client, err := registry.NewFileStorageClient(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStorageClient: %v", err)
	}
	digest := "sha256:" + hex.EncodeToString(make([]byte, 32))

	// No entity storage on this node: the KV path.
	plain, err := registryStorage(newTestLogger(), client, nil)
	if err != nil {
		t.Fatalf("registryStorage without entity storage: %v", err)
	}
	if err := plain.StoreManifest(ctx, "apps/web:v1", &registry.ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config:        registry.Descriptor{Digest: digest},
	}); err != nil {
		t.Fatalf("StoreManifest on the KV path: %v", err)
	}
	if _, err := plain.GetManifest(ctx, "apps/web:v1"); err != nil {
		t.Fatalf("GetManifest on the KV path: %v", err)
	}

	meta := platformquicbaas.NewMockStorage()
	if err := meta.Start(ctx); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	s, err := registryStorage(newTestLogger(), client, meta)
	if err != nil {
		t.Fatalf("registryStorage with entity storage: %v", err)
	}
	before := meta.Count("RegistryManifest")
	if err := s.StoreManifest(ctx, "apps/web:v2", &registry.ImageManifest{
		SchemaVersion: 2,
		Config:        registry.Descriptor{Digest: digest},
	}); err != nil {
		t.Fatalf("StoreManifest on the entity path: %v", err)
	}
	if n := meta.Count("RegistryManifest"); n != before+1 {
		t.Fatalf("RegistryManifest entities = %d; want %d, new manifests stored as entities", n, before+1)
	}
	got, err := s.GetManifest(ctx, "apps/web:v2")
	if err != nil {
		t.Fatalf("GetManifest on the entity path: %v", err)
	}
	if got.Config.Digest != digest {
		t.Fatalf("config digest = %s; want %s", got.Config.Digest, digest)
	}
}

func TestInitRegistryServiceOnConfig_HoldsNoRegistryKeyOnDisk(t *testing.T) {
	// SPEC row registry: the daemon holds no registry key on disk. It wires
	// no encryptor, so it creates no key directory, and a push or pull that
	// asks the registry to encrypt or decrypt is refused, storing nothing.
	platformDir := t.TempDir()
	cfg := &daemon.Config{}
	initRegistryServiceOnConfig(newTestLogger(), &app.App{PlatformDir: platformDir}, cfg)
	t.Cleanup(func() { delete(registryBackends, cfg) })

	reg, ok := registryBackends[cfg].(*registry.Registry)
	require.True(t, ok, "registry not wired: backend %T", registryBackends[cfg])

	_, err := os.Stat(filepath.Join(platformDir, "registry", "keys"))
	assert.True(t, os.IsNotExist(err), "the daemon must create no registry key directory, stat = %v", err)

	ctx := context.Background()
	err = reg.Push(ctx, "apps/web:enc", registryTestImage(), registry.PushOptions{Encrypt: true, KeyID: "k1"})
	var notConfigured registry.ErrEncryptionNotConfigured
	require.ErrorAs(t, err, &notConfigured, "an encrypted push must be refused")
	_, err = reg.Pull(ctx, "apps/web:enc", registry.PullOptions{})
	require.Error(t, err, "a refused encrypted push must store nothing")

	require.NoError(t, reg.Push(ctx, "apps/web:v1", registryTestImage(), registry.PushOptions{}))
	_, err = reg.Pull(ctx, "apps/web:v1", registry.PullOptions{DecryptIfEncrypted: true})
	require.NoError(t, err, "a pull of a plain image needs no layer key")
}

func TestInitRegistryServiceOnConfig_WithoutSDKWiresUnsigned(t *testing.T) {
	logger, logs := bufferLogger()
	cfg := &daemon.Config{}
	platformDir := t.TempDir()
	initRegistryServiceOnConfig(logger, &app.App{PlatformDir: platformDir}, cfg)
	t.Cleanup(func() { delete(registryBackends, cfg) })

	require.NotNil(t, cfg.RegistryService)
	assert.NotNil(t, registryDistBackend(cfg))
	assert.Contains(t, logs.String(), "no QuicBaaS SDK client, signed pushes are refused")
}

// regularFile returns the path of a regular file, used where a helper expects
// a directory so that creating anything beneath it fails.
func regularFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	return path
}

func TestInitRegistryServiceOnConfig_GuardsAndFailures(t *testing.T) {
	t.Run("nil inputs are a no-op", func(t *testing.T) {
		cfg := &daemon.Config{}
		initRegistryServiceOnConfig(newTestLogger(), nil, cfg)
		initRegistryServiceOnConfig(newTestLogger(), &app.App{}, nil)
		assert.Nil(t, cfg.RegistryService)
		assert.Nil(t, registryDistBackend(cfg))
	})
	t.Run("a preconfigured service is kept", func(t *testing.T) {
		first := &daemon.Config{}
		initRegistryServiceOnConfig(newTestLogger(), &app.App{PlatformDir: t.TempDir()}, first)
		t.Cleanup(func() { delete(registryBackends, first) })
		require.NotNil(t, first.RegistryService)
		assert.NotNil(t, registryDistBackend(first), "the wired registry is the distribution backend")

		cfg := &daemon.Config{RegistryService: first.RegistryService}
		initRegistryServiceOnConfig(newTestLogger(), &app.App{PlatformDir: t.TempDir()}, cfg)
		assert.Equal(t, first.RegistryService, cfg.RegistryService)
		assert.Nil(t, registryDistBackend(cfg), "no second registry is built")
	})
	t.Run("unusable storage leaves the surface dark", func(t *testing.T) {
		logger, logs := bufferLogger()
		cfg := &daemon.Config{}
		initRegistryServiceOnConfig(logger, &app.App{PlatformDir: regularFile(t)}, cfg)
		assert.Nil(t, cfg.RegistryService)
		assert.Nil(t, registryDistBackend(cfg))
		assert.Contains(t, logs.String(), "registry:")
	})
}
