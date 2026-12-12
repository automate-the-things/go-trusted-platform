package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsBackendPkg "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	xkmsCertStorePkg "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/certstore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/internal/caverify"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

type (
	objectStorageClient = objectstorage.Client
	xkmsBackend         = xkmsBackendPkg.Backend
	xkmsCertStore       = xkmsCertStorePkg.CertStore
	xkmsStorage         = xkmssdk.StorageBackend
)

// newStoredRootCA builds a real go-xkms root CA whose key, certificate and
// object stores live in storage under platformDir, through the daemon's
// app.CAStoreFactory. Calling it twice over the same storage reloads the CA
// a restarted daemon would load.
// testCAObjectStores is the per-CA object store factory the platform hands
// the CA SDK (App.CAObjectStores) over storage under platformDir: the CA
// writes its records through it and verification reads them through it.
func testCAObjectStores(storage objectStorageClient, platformDir string) quicbaasca.ObjectStoreFactoryFunc {
	return (&app.App{Logger: logging.DefaultLogger(), PlatformDir: platformDir, Storage: storage}).CAObjectStores()
}

func newStoredRootCA(t *testing.T, storage objectStorageClient, keys, keyCerts xkmsStorage, platformDir string) quicbaasca.CACertificateAuthority {
	t.Helper()
	factory := app.NewCAStoreFactory(&app.App{Logger: logging.DefaultLogger(), PlatformDir: platformDir}, platformDir, storage, nil, nil)
	key := &xkmssdk.KeyConfig{KeyAlgorithm: "ECDSA", Hash: "SHA-256", SignatureAlgorithm: "ECDSA-SHA256"}
	// The ECC config type is not re-exported by the go-quicbaas seam;
	// allocate it through the field's type.
	key.ECCConfig = verifyTestNewOf(key.ECCConfig)
	key.ECCConfig.Curve = "P-256"
	root, _, err := quicbaasca.NewCA(context.Background(), &quicbaasca.Params{
		Identity: []quicbaasca.CAIdentity{{
			Subject:      quicbaasca.CASubject{CommonName: "verify-test-root", Organization: "Test Org", Country: "US"},
			Valid:        1,
			Keys:         []*xkmssdk.KeyConfig{key},
			KeystoreType: xkmssdk.StoreSoftware,
			IsRoot:       true,
		}},
		KeyStoreFactory: func(string) (xkmsBackend, error) {
			pkcs8, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
				KeyStorage:         keys,
				AllowPlaintextKeys: true,
			})
			if err != nil {
				return nil, err
			}
			return xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
				Backend:     pkcs8,
				CertStorage: keyCerts,
			})
		},
		CertStoreFactory: func(cn string) (xkmsCertStore, error) {
			cs, err := factory.CreateCertStore(cn)
			if err != nil {
				return nil, err
			}
			return cs.(xkmsCertStore), nil
		},
		ObjectStoreFactory: testCAObjectStores(storage, platformDir),
	})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	full, ok := root.(quicbaasca.CACertificateAuthority)
	if !ok {
		t.Fatalf("NewCA returned %T, want a CACertificateAuthority", root)
	}
	return full
}

// verifyTestNewOf allocates a zero value of the type p points to.
func verifyTestNewOf[T any](_ *T) *T { return new(T) }

// signTestCSR has ca sign a fresh P-256 CSR for cn.
func signTestCSR(t *testing.T, ca quicbaasca.CACertificateAuthority, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	cert, err := ca.SignCSR(context.Background(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil)
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	return cert
}

// TestCAGRPCService_VerifyCertificate_RevokedSurvivesReload revokes through a
// real go-xkms CA (RevokeCert, no hand-written record), reloads the CA from
// the same storage the way a restarted daemon does, and checks that
// VerifyCertificate still reports the certificate revoked while a sibling
// certificate stays valid.
func TestCAGRPCService_VerifyCertificate_RevokedSurvivesReload(t *testing.T) {
	const platformDir = "trusted-data"
	storage := object.NewMemoryClient()
	keys, keyCerts := xkmssdk.NewStorageMemory(), xkmssdk.NewStorageMemory()

	ca := newStoredRootCA(t, storage, keys, keyCerts, platformDir)
	revoked := signTestCSR(t, ca, "revoked.example.com")
	kept := signTestCSR(t, ca, "kept.example.com")
	if err := ca.RevokeCert(context.Background(), revoked, quicbaasca.RevokeOptions{}); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}

	reloaded := newStoredRootCA(t, storage, keys, keyCerts, platformDir)
	svc := (&CAGRPCService{ca: reloaded}).WithCAObjectStores(testCAObjectStores(storage, platformDir))
	verify := func(cert *x509.Certificate) *platformv1.VerifyCertificateResponse {
		t.Helper()
		resp, err := svc.VerifyCertificate(context.Background(), &platformv1.VerifyCertificateRequest{
			CertificateDer:   cert.Raw,
			VerifyRevocation: true,
		})
		if err != nil {
			t.Fatalf("VerifyCertificate: %v", err)
		}
		return resp
	}

	if resp := verify(revoked); resp.Valid || !resp.Revoked {
		t.Errorf("revoked after reload: Valid=%v Revoked=%v errors=%v, want revoked", resp.Valid, resp.Revoked, resp.Errors)
	}
	if resp := verify(kept); !resp.Valid || resp.Revoked {
		t.Errorf("unrevoked after reload: Valid=%v Revoked=%v errors=%v, want valid", resp.Valid, resp.Revoked, resp.Errors)
	}
}

// recordOnlyCA exposes a CA's certificates and nothing else: no IsRevoked and
// no CRL, so the revocation record in the CA's object store is the only
// source a verifier can consult.
type recordOnlyCA struct {
	ca quicbaasca.CACertificateAuthority
}

func (c recordOnlyCA) TrustedRoot() (*x509.Certificate, error) { return c.ca.TrustedRoot() }
func (c recordOnlyCA) TrustedIntermediate() (*x509.Certificate, error) {
	return c.ca.TrustedIntermediate()
}
func (c recordOnlyCA) CACertificate() (*x509.Certificate, error) { return c.ca.CACertificate() }

// TestCAVerify_RecordLookupFindsRealCARevocation pins the platform's
// revocation record lookup (caverify's record key, read through the CA SDK's
// object store factory) to the record a real go-xkms CA writes when it
// revokes. If the CA's record path or key format changes upstream, this test
// fails instead of a revoked certificate verifying as not revoked.
func TestCAVerify_RecordLookupFindsRealCARevocation(t *testing.T) {
	const platformDir = "trusted-data"
	storage := object.NewMemoryClient()
	keys, keyCerts := xkmssdk.NewStorageMemory(), xkmssdk.NewStorageMemory()

	ca := newStoredRootCA(t, storage, keys, keyCerts, platformDir)
	revoked := signTestCSR(t, ca, "revoked.example.com")
	kept := signTestCSR(t, ca, "kept.example.com")
	if err := ca.RevokeCert(context.Background(), revoked, quicbaasca.RevokeOptions{}); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}

	only := recordOnlyCA{ca: ca}
	resolve := caverify.PlatformResolver(only, caverify.StoresFrom(testCAObjectStores(storage, platformDir)))
	verify := func(cert *x509.Certificate) caverify.Result {
		t.Helper()
		return caverify.Verify(context.Background(), only, resolve, caverify.Request{Cert: cert, VerifyRevocation: true})
	}

	if res := verify(revoked); res.Valid || !res.Revoked {
		t.Errorf("revoked: Valid=%v Revoked=%v errors=%v, want revoked from the CA's record", res.Valid, res.Revoked, res.Errors)
	}
	if res := verify(kept); !res.Valid || res.Revoked {
		t.Errorf("unrevoked: Valid=%v Revoked=%v errors=%v, want valid", res.Valid, res.Revoked, res.Errors)
	}
}
