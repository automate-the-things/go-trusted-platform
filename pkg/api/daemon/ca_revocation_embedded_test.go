//go:build raft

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
	"context"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsbackend "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	xkmscertstore "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/certstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/issuance"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

type notRevokedCA struct{}

func (notRevokedCA) IsRevoked(*big.Int) (bool, error) { return false, nil }

// namespacedObjects reads each key in a namespace, the form the embedded
// catalog accepts.
type namespacedObjects struct {
	issuance.RevocationObjects
}

func (n namespacedObjects) GetObject(ctx context.Context, req *objectstorage.GetObjectRequest) (*objectstorage.GetObjectResponse, error) {
	return n.RevocationObjects.GetObject(ctx, &objectstorage.GetObjectRequest{Key: "docs:" + req.Key})
}

// recordKeepingCA knows no revocation in memory and keeps its records in a
// store of its own.
type recordKeepingCA struct {
	notRevokedCA
	records xkmssdk.ObjectStorage
}

func (c recordKeepingCA) ObjectStore() xkmssdk.ObjectStorage { return c.records }

// newEmbeddedObjects starts the embedded backend and returns its object store.
func newEmbeddedObjects(t *testing.T) objectstorage.Client {
	t.Helper()
	factory, err := quicbaas.NewFactory(quicbaas.TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, factory.Start(context.Background()))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(stopCtx))
	})
	require.NotNil(t, factory.SDK())
	return factory.SDK().ObjectStorage()
}

// storedCAParams returns the parameters of a root CA that keeps its objects
// in store, as the daemon's CA does. Opening them twice opens the same CA: the
// key, certificate and revocation stores are shared. The revocation store is
// in memory here; pkg/app tests the durable one the daemon passes.
func storedCAParams(t *testing.T, store objectstorage.Client) *quicbaasca.Params {
	t.Helper()
	pkcs8, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
		KeyStorage: xkmssdk.NewStorageMemory(), AllowPlaintextKeys: true,
	})
	require.NoError(t, err)
	keys, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
		Backend: pkcs8, CertStorage: xkmssdk.NewStorageMemory(),
	})
	require.NoError(t, err)
	certs, err := xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{
		CertStorage: xkmssdk.NewStorageCertAdapter(xkmssdk.NewStorageMemory()),
	})
	require.NoError(t, err)
	return &quicbaasca.Params{
		Identity: []quicbaasca.CAIdentity{{
			Subject: quicbaasca.CASubject{CommonName: "revocation-test-root", Organization: "Test Org", Country: "US"},
			Valid:   1,
			Keys: []*xkmssdk.KeyConfig{{
				KeyAlgorithm:       "RSA",
				Hash:               "SHA-256",
				SignatureAlgorithm: "SHA256-RSAPSS",
				StoreType:          xkmssdk.StoreSoftware,
				RSAConfig:          &xkmssdk.KeyRSAConfig{KeySize: 2048},
			}},
			IsRoot: true,
		}},
		KeyStoreFactory:  func(string) (xkmsbackend.Backend, error) { return keys, nil },
		CertStoreFactory: func(string) (xkmscertstore.CertStore, error) { return certs, nil },
		ObjectStoreFactory: func(cn string) (xkmssdk.ObjectStorage, error) {
			records := object.NewObjStoreAdapter(store)
			return records, records.Configure(map[string]string{"path": "/platform/ca/" + cn})
		},
		RevocationStore: xkmssdk.NewStorageMemory(),
		BackendForStore: func(string, xkmssdk.StoreType) (xkmsbackend.Backend, error) { return keys, nil },
	}
}

// TestVerifyCertificate_RevocationOutlivesTheCA revokes a certificate and
// verifies it with the CA that revoked it and with that CA opened anew, which
// is what a daemon restart does. The good certificate is looked up in the
// embedded object store too, which has no record of it.
func TestVerifyCertificate_RevocationOutlivesTheCA(t *testing.T) {
	ctx := context.Background()
	store := newEmbeddedObjects(t)
	params := storedCAParams(t, store)
	open := func() quicbaasca.CACertificateAuthority {
		root, _, err := quicbaasca.NewCA(ctx, params)
		require.NoError(t, err)
		ca, ok := root.(quicbaasca.CACertificateAuthority)
		require.Truef(t, ok, "NewCA returned %T", root)
		return ca
	}
	issue := func(ca quicbaasca.CACertificateAuthority, cn string) *x509.Certificate {
		issued, err := ca.IssueCertificate(ctx, &quicbaasca.CACertificateRequest{
			Subject:     quicbaasca.CASubject{CommonName: cn, Organization: "Test Org", Country: "US"},
			Valid:       1,
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		require.NoError(t, err)
		return issued.Certificate
	}
	check := func(ca quicbaasca.CACertificateAuthority, cert *x509.Certificate) bool {
		service := &CAGRPCService{ca: ca, objStorage: store}
		resp, err := service.VerifyCertificate(ctx, &platformv1.VerifyCertificateRequest{
			CertificateDer: cert.Raw, VerifyRevocation: true,
		})
		require.NoError(t, err)
		return resp.GetRevoked()
	}

	ca := open()
	bad, good := issue(ca, "bad.test"), issue(ca, "good.test")
	assert.False(t, check(ca, bad), "not revoked yet")
	require.NoError(t, ca.RevokeCert(ctx, bad, quicbaasca.RevokeOptions{}))
	assert.True(t, check(ca, bad))
	assert.False(t, check(ca, good))

	reopened := open()
	assert.True(t, check(reopened, bad), "the revocation outlives the CA that made it")
	assert.False(t, check(reopened, good))

	service := &CAGRPCService{ca: reopened, objStorage: store, logger: logging.DefaultLogger()}
	_, err := service.RenewCertificate(ctx, &platformv1.RenewCertificateRequest{Serial: "bad.test", ValidDays: 1})
	require.ErrorContains(t, err, "already revoked", "nor is it renewed after a restart")
}

// TestIsRevoked_EmbeddedStore reads the answers of the store the daemon
// passes to the CA services, not of a fake that guesses their wording.
func TestIsRevoked_EmbeddedStore(t *testing.T) {
	ctx := context.Background()
	store := newEmbeddedObjects(t)
	serial := big.NewInt(255)

	// The catalog refuses a key without a namespace. A CA that reads its own
	// records from the store still answers for a good certificate.
	records := object.NewObjStoreAdapter(store)
	require.NoError(t, records.Configure(map[string]string{"path": "/platform/ca/good"}))
	revoked, err := issuance.IsRevoked(ctx, recordKeepingCA{records: records}, store, serial)
	require.NoError(t, err, "a good certificate is answered as not revoked")
	assert.False(t, revoked)
	var lookup *issuance.RevocationLookupError
	_, err = issuance.IsRevoked(ctx, notRevokedCA{}, store, serial)
	require.ErrorAs(t, err, &lookup, "the memory of a CA whose records nobody read establishes nothing")
	_, err = issuance.IsRevoked(ctx, nil, store, serial)
	require.ErrorAs(t, err, &lookup, "a refused name alone establishes nothing")

	// The catalog accepts the key and has no entry for it.
	named := namespacedObjects{store}
	revoked, err = issuance.IsRevoked(ctx, nil, named, serial)
	require.NoError(t, err)
	assert.False(t, revoked)

	_, err = store.PutObject(ctx, &objectstorage.PutObjectRequest{
		Key: "docs:revocations/255.json", Value: []byte("{}"), TargetBackend: embeddedObjectBackend,
	})
	require.NoError(t, err)
	revoked, err = issuance.IsRevoked(ctx, notRevokedCA{}, named, serial)
	require.NoError(t, err)
	assert.True(t, revoked)
}
