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

package initrd_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/gorilla/mux"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	xkmsbackend "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	xkmsca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	xkmscertstore "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/certstore"
	"github.com/stretchr/testify/require"

	acmequicbaas "github.com/jeremyhahn/go-trusted-platform/pkg/acme/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
)

const (
	acmeTestEKCertIndex     = 0x01C00002
	acmeTestIAKCertIndex    = 0x01C90000
	acmeTestIDevIDCertIndex = 0x01C90001
)

func acmeTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// newInitrdTPM is a provisioned TPM as an initrd finds it: the EK certificate
// in NVRAM, the IAK and IDevID certificate indices configured, and no blob,
// certificate or signer store behind it.
//
// go-tpm-tools allows one simulator per process and hands the next caller a
// lock only Close releases, so the Close cleanup is registered before anything
// else can fail.
func newInitrdTPM(t *testing.T) xkmssdk.TrustedPlatformModule {
	t.Helper()
	sim, err := simulator.GetWithFixedSeedInsecure(1234567890)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sim.Close()) })

	rsa2048 := func() *xkmssdk.RSAConfig { return &xkmssdk.RSAConfig{KeySize: 2048} }
	tpm, err := xkmssdk.NewTPM2(&xkmssdk.TPMParams{
		Config: &xkmssdk.TPMConfig{
			Hash: "SHA-256",
			EK: &xkmssdk.EKConfig{
				CertHandle:    acmeTestEKCertIndex,
				Handle:        0x81010001,
				HierarchyAuth: xkmssdk.DEFAULT_PASSWORD,
				RSAConfig:     rsa2048(),
			},
			IdentityProvisioningStrategy: "IAK_IDEVID_SINGLE_PASS",
			IAK: &xkmssdk.IAKConfig{
				CertHandle:         acmeTestIAKCertIndex,
				CN:                 "node-01",
				Hash:               crypto.SHA256.String(),
				Handle:             0x81010002,
				KeyAlgorithm:       x509.RSA.String(),
				RSAConfig:          rsa2048(),
				SignatureAlgorithm: x509.SHA256WithRSA.String(),
			},
			IDevID: &xkmssdk.IDevIDConfig{
				CertHandle:         acmeTestIDevIDCertIndex,
				CN:                 "node-01",
				Hash:               crypto.SHA256.String(),
				Handle:             0x81020000,
				KeyAlgorithm:       x509.RSA.String(),
				Model:              "worker",
				RSAConfig:          rsa2048(),
				Serial:             "tp-node-01",
				SignatureAlgorithm: x509.SHA256WithRSA.String(),
			},
			PlatformPCR:     16,
			PlatformPCRBank: "sha256",
			GoldenPCRs:      []uint{0, 7},
			SSRK: &xkmssdk.SRKConfig{
				Handle:        0x81000001,
				HierarchyAuth: xkmssdk.DEFAULT_PASSWORD,
				KeyAlgorithm:  x509.RSA.String(),
				RSAConfig:     rsa2048(),
			},
		},
		FQDN:      "node-01.example.com",
		Logger:    acmeTestLogger(),
		Transport: transport.FromReadWriter(sim),
	})
	if err == xkmssdk.ErrTPMNotInitialized {
		require.NoError(t, tpm.Provision(nil))
	} else {
		require.NoError(t, err)
	}
	t.Cleanup(func() { require.NoError(t, tpm.Close()) })

	ekPub, err := tpm.EKRSA()
	require.NoError(t, err)
	require.NoError(t, tpm.ProvisionEKCert(nil, issueTestCertificate(t, ekPub, time.Hour, tpmManufacturerName(t)).Raw))
	return tpm
}

// tpmManufacturerName is the subject alternative name an EK certificate names
// the TPM's maker in (TCG EK Credential Profile): the CA issues no IDevID
// without it.
func tpmManufacturerName(t *testing.T) pkix.Extension {
	t.Helper()
	maker := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{2, 23, 133, 2, 1}, Value: "id:49424D00"},
		{Type: asn1.ObjectIdentifier{2, 23, 133, 2, 2}, Value: "simulator"},
		{Type: asn1.ObjectIdentifier{2, 23, 133, 2, 3}, Value: "id:00000001"},
	}}
	rdn, err := asn1.Marshal(maker.ToRDNSequence())
	require.NoError(t, err)
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: rdn}})
	require.NoError(t, err)
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: san}
}

// issueTestCertificate certifies pub under a throwaway key, ending validFor
// from now.
func issueTestCertificate(t *testing.T, pub crypto.PublicKey, validFor time.Duration, extensions ...pkix.Extension) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(7),
		Subject:         pkix.Name{CommonName: "node-01"},
		NotBefore:       time.Now().Add(-48 * time.Hour),
		NotAfter:        time.Now().Add(validFor),
		ExtraExtensions: extensions,
	}
	issuer := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "TPM maker"},
		SubjectKeyId: []byte("TPM maker"), // becomes the authority key identifier
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, pub, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// newACMETestCA is a CA in memory, the control plane's.
func newACMETestCA(t *testing.T) xkmsca.TCGCA {
	t.Helper()
	identity := func(cn string, root bool) xkmsca.CAIdentity {
		return xkmsca.CAIdentity{
			Subject: xkmsca.CASubject{CommonName: cn, Organization: "Test Org", Country: "US"},
			Valid:   1,
			Keys: []*xkmssdk.KeyConfig{{
				KeyAlgorithm:       "RSA",
				Hash:               "SHA-256",
				SignatureAlgorithm: "SHA256-RSA",
				RSAConfig:          &xkmssdk.KeyRSAConfig{KeySize: 2048},
			}},
			KeystoreType: xkmssdk.StoreSoftware,
			IsRoot:       root,
		}
	}
	root, _, err := xkmsca.NewCA(context.Background(), &xkmsca.Params{
		Identity: []xkmsca.CAIdentity{identity("enroll-test-root", true)},
		KeyStoreFactory: func(string) (xkmsbackend.Backend, error) {
			pkcs8, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
				KeyStorage:         xkmssdk.NewStorageMemory(),
				AllowPlaintextKeys: true,
			})
			if err != nil {
				return nil, err
			}
			return xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
				Backend:     pkcs8,
				CertStorage: xkmssdk.NewStorageMemory(),
			})
		},
		CertStoreFactory: func(string) (xkmscertstore.CertStore, error) {
			return xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{
				CertStorage: xkmssdk.NewStorageCertAdapter(xkmssdk.NewStorageMemory()),
			})
		},
	})
	require.NoError(t, err)
	ca, ok := root.(xkmsca.TCGCA)
	require.True(t, ok, "the CA verifies TCG-CSR-IDEVID")
	return ca
}

// acmeTestServer is go-quicbaas's own ACME server behind the routes the
// control plane registers, over TLS.
type acmeTestServer struct {
	*httptest.Server
	bundle   []byte
	requests atomic.Int64
	port     int
}

// newACMETestServer serves enroll-01. The verifier calls the port the client
// answers on, which each server picks anew: the SDK's client keeps its
// listener open for the life of the process.
//
// The server makes its credential with a TPM too. go-tpm-tools has one
// simulator per process, so it is lent the node's; TPM2_MakeCredential uses
// only the public keys it is given.
func newACMETestServer(t *testing.T, serverTPM xkmssdk.TrustedPlatformModule) *acmeTestServer {
	t.Helper()
	ca := newACMETestCA(t)
	ca.SetTPM(serverTPM)
	factory, err := acmequicbaas.NewFactory(object.NewMemoryClient())
	require.NoError(t, err)

	s := &acmeTestServer{port: freeTCPPort(t)}
	routes := mux.NewRouter()
	s.Server = httptest.NewUnstartedServer(routes)
	s.Server.Config.ErrorLog = slog.NewLogLogger(acmeTestLogger().Handler(), slog.LevelError)
	s.StartTLS()
	t.Cleanup(s.Close)

	service, err := trustedca.NewACMERestService(&trustedca.ACMERestServiceParams{
		BaseRESTURI: s.URL,
		CA:          ca,
		ChallengeMap: map[string]quicbaassdk.ACMEChallengeVerifierFunc{
			"enroll-01": func(resolver *net.Resolver, _ quicbaassdk.ACMECertificateAuthority, authz, _, token, keyAuth string) error {
				return quicbaassdk.ACMEVerifyEnroll01(resolver, ca, authz, strconv.Itoa(s.port), token, keyAuth)
			},
		},
		Logger:             acmeTestLogger(),
		OrderFinalizeHooks: trustedca.NewACMEOrderFinalizeHookRegistry(),
		OrderPreSignHooks:  trustedca.NewACMEOrderPreSignHookRegistry(),
		StorageFactory:     factory,
		// The node of these tests is on the loopback address.
		AllowLoopbackIdentifier: true,
	})
	require.NoError(t, err)
	router.NewACMERouter(service).RegisterRoutes(routes)
	s.bundle = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	return s
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, l.Close()) }()
	return l.Addr().(*net.TCPAddr).Port
}

// accountsInMemory keeps nothing: the SDK's client only saves its account.
type accountsInMemory struct {
	trustedca.GenericDAO[*trustedca.ACMEAccountEntity]
}

func (accountsInMemory) Save(context.Context, *trustedca.ACMEAccountEntity) error { return nil }

// TestACMEIdentityClient_EnrollsWithNoDatastore proves that the SDK's client
// completes enroll-01 against go-quicbaas's own ACME server with a TPM, an
// account key in memory and the server's CA bundle: no datastore, no platform
// CA and no PIN.
func TestACMEIdentityClient_EnrollsWithNoDatastore(t *testing.T) {
	tpm := newInitrdTPM(t)
	server := newACMETestServer(t, tpm)

	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	client, err := trustedca.NewACMEClient(&trustedca.ACMEClientParams{
		AccountEmail:  "node-01@initrd.invalid", // the client always sends a contact
		AccountSigner: account,
		Config: &trustedca.ACMEClientConfig{
			DirectoryURL: server.URL + "/acme/directory",
			TrustedRoots: []string{string(server.bundle)},
			Timeout:      time.Minute,
		},
		Logger:  acmeTestLogger(),
		Storage: accountsInMemory{},
	})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := client.EnrollDevice(ctx, &trustedca.ACMEEnrollmentConfig{
		Challenge:  "enroll-01",
		IPAddress:  "127.0.0.1",
		ListenHost: "127.0.0.1",
		Port:       strconv.Itoa(server.port),
		CommonName: "node-01",
		TPMModule:  trustedca.NewACMEXKMSTPMAdapter(tpm),
	})
	require.NoError(t, err)
	key, err := tpm.IDevID()
	require.NoError(t, err)
	require.Equal(t, key, result.IDevIDCertificate.PublicKey, "the certificate is for the TPM's own IDevID key")
	require.Equal(t, "enroll-test-root", result.IDevIDCertificate.Issuer.CommonName)
}
