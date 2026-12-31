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
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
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
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/internal/secretvalue"
	acmequicbaas "github.com/jeremyhahn/go-trusted-platform/pkg/acme/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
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

	hierarchyAuth, err := secretvalue.NewLiteral([]byte(xkmssdk.DEFAULT_PASSWORD))
	require.NoError(t, err)
	rsa2048 := func() *xkmssdk.RSAConfig { return &xkmssdk.RSAConfig{KeySize: 2048} }
	tpm, err := xkmssdk.NewTPM2(&xkmssdk.TPMParams{
		Config: &xkmssdk.TPMConfig{
			Hash: "SHA-256",
			EK: &xkmssdk.EKConfig{
				CertHandle:    acmeTestEKCertIndex,
				Handle:        0x81010001,
				HierarchyAuth: hierarchyAuth,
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
				HierarchyAuth: hierarchyAuth,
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
	require.NoError(t, tpm.ProvisionEKCert(nil, issueTestCertificate(t, ekPub, time.Hour, tpmManufacturerName(t), ekCertificateUsage(t)).Raw))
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

// ekCertificateUsage is tcg-kp-EKCertificate, the extended key usage the CA
// requires of an EK certificate.
func ekCertificateUsage(t *testing.T) pkix.Extension {
	t.Helper()
	usage, err := asn1.Marshal([]asn1.ObjectIdentifier{{2, 23, 133, 8, 1}})
	require.NoError(t, err)
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: usage}
}

// testMaker is the TPM maker's root: it issues every EK certificate of these
// tests, and the test CA's only trust anchor is its certificate.
type testMaker struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

var tpmMaker = sync.OnceValues(func() (*testMaker, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "TPM maker"},
		NotBefore:             time.Now().Add(-72 * time.Hour),
		NotAfter:              time.Now().Add(72 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &testMaker{key: key, cert: cert}, nil
})

// tpmMakerAnchors is the CA configuration that trusts the TPM maker's root.
func tpmMakerAnchors(t *testing.T) *xkmsca.CAConfig {
	t.Helper()
	maker, err := tpmMaker()
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "tpm-maker.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: maker.cert.Raw}), 0o600))
	cfg := &xkmsca.CAConfig{}
	require.NoError(t, yaml.Unmarshal([]byte("trust-anchors:\n  external_root_paths: ["+path+"]\n"), &cfg.TCGConfig))
	return cfg
}

// issueTestCertificate certifies pub under the TPM maker's root, ending
// validFor from now.
func issueTestCertificate(t *testing.T, pub crypto.PublicKey, validFor time.Duration, extensions ...pkix.Extension) *x509.Certificate {
	t.Helper()
	maker, err := tpmMaker()
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(7),
		Subject:         pkix.Name{CommonName: "node-01"},
		NotBefore:       time.Now().Add(-48 * time.Hour),
		NotAfter:        time.Now().Add(validFor),
		ExtraExtensions: extensions,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, maker.cert, pub, maker.key)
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
				StoreType:          xkmssdk.StoreSoftware,
				RSAConfig:          &xkmssdk.KeyRSAConfig{KeySize: 2048},
			}},
			IsRoot: root,
		}
	}
	pkcs8, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
		KeyStorage:         xkmssdk.NewStorageMemory(),
		AllowPlaintextKeys: true,
	})
	require.NoError(t, err)
	keys, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
		Backend:     pkcs8,
		CertStorage: xkmssdk.NewStorageMemory(),
	})
	require.NoError(t, err)
	root, _, err := xkmsca.NewCA(context.Background(), &xkmsca.Params{
		Identity:        []xkmsca.CAIdentity{identity("enroll-test-root", true)},
		Config:          tpmMakerAnchors(t),
		KeyStoreFactory: func(string) (xkmsbackend.Backend, error) { return keys, nil },
		BackendForStore: func(string, xkmssdk.StoreType) (xkmsbackend.Backend, error) { return keys, nil },
		RevocationStore: xkmssdk.NewStorageMemory(),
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
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		routes.ServeHTTP(w, r)
	}))
	s.Config.ErrorLog = slog.NewLogLogger(acmeTestLogger().Handler(), slog.LevelError)
	s.StartTLS()
	t.Cleanup(s.Close)

	service, err := trustedca.NewACMERestService(&trustedca.ACMERestServiceParams{
		BaseRESTURI: s.URL,
		CA:          ca,
		ChallengeMap: map[string]quicbaassdk.ACMEChallengeVerifierFunc{
			"enroll-01": func(resolver *net.Resolver, _ quicbaassdk.ACMECertificateAuthority, authz, _, token, keyAuth string) error {
				client := quicbaassdk.NewACMEChallengeClient(quicbaassdk.ACMEChallengeClientConfig{
					Resolver: resolver,
					// The node answers on the loopback address.
					AllowPrivateTargets: true,
				})
				return quicbaassdk.ACMEVerifyEnroll01(client, ca, authz, strconv.Itoa(s.port), token, keyAuth)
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
		TPMModule:  trustedca.NewACMEXKMSTPMAdapter(tpm, nil),
	})
	require.NoError(t, err)
	key, err := tpm.IDevID()
	require.NoError(t, err)
	require.Equal(t, key, result.IDevIDCertificate.PublicKey, "the certificate is for the TPM's own IDevID key")
	require.Equal(t, "enroll-test-root", result.IDevIDCertificate.Issuer.CommonName)
}

// newInitrdClient is the client of a node that knows its TPM, the control
// plane's address and the CA bundle.
func newInitrdClient(tpm xkmssdk.TrustedPlatformModule, server *acmeTestServer) *initrd.ACMEIdentityClient {
	return &initrd.ACMEIdentityClient{
		TPM:          tpm,
		ControlPlane: server.URL,
		CABundle:     server.bundle,
		Address:      netip.MustParseAddr("127.0.0.1"),
		CommonName:   "node-01",
		Port:         server.port,
		Timeout:      30 * time.Second,
	}
}

// enrollStep runs the attach's enroll-01 step with client.
func enrollStep(t *testing.T, client *initrd.ACMEIdentityClient) *x509.Certificate {
	t.Helper()
	step := &initrd.ACMEIdentityEnroll{Client: client}
	require.NoError(t, step.Enroll(context.Background()))
	return step.IDevID
}

// requireHeld checks that cert is for the TPM's IDevID key and that the TPM
// holds it.
func requireHeld(t *testing.T, tpm xkmssdk.TrustedPlatformModule, cert *x509.Certificate) {
	t.Helper()
	held, err := tpm.IDevIDCertificate()
	require.NoError(t, err)
	require.Equal(t, cert.Raw, held.Raw, "the TPM holds the certificate the step returned")
	key, err := tpm.IDevID()
	require.NoError(t, err)
	require.Equal(t, key, cert.PublicKey)
}

// TestACMEIdentityClient_PresentsTheHeldIDevID enrolls once; the next start
// presents that certificate and makes no request.
func TestACMEIdentityClient_PresentsTheHeldIDevID(t *testing.T) {
	tpm := newInitrdTPM(t)
	server := newACMETestServer(t, tpm)

	issued := enrollStep(t, newInitrdClient(tpm, server))
	require.Equal(t, "enroll-test-root", issued.Issuer.CommonName)
	requireHeld(t, tpm, issued)
	iak, err := tpm.IAKCertificate()
	require.NoError(t, err)
	require.Equal(t, "enroll-test-root", iak.Issuer.CommonName)

	requests := server.requests.Load()
	require.NotZero(t, requests)
	presented := enrollStep(t, newInitrdClient(tpm, server))
	require.Equal(t, issued.Raw, presented.Raw)
	require.Equal(t, requests, server.requests.Load(), "a held IDevID needs no order")
}

// TestACMEIdentityClient_OrdersWhenTheHeldOneHasEnded replaces an IDevID
// certificate that has ended, in the NVRAM index that holds it.
func TestACMEIdentityClient_OrdersWhenTheHeldOneHasEnded(t *testing.T) {
	tpm := newInitrdTPM(t)
	enrollStep(t, newInitrdClient(tpm, newACMETestServer(t, tpm)))
	key, err := tpm.IDevID()
	require.NoError(t, err)
	ended := issueTestCertificate(t, key, -time.Hour)
	require.NoError(t, tpm.DeleteIDevIDCertificate())
	require.NoError(t, tpm.ProvisionIDevIDCert(ended))
	requireHeld(t, tpm, ended)

	server := newACMETestServer(t, tpm)
	renewed := enrollStep(t, newInitrdClient(tpm, server))
	require.NotZero(t, server.requests.Load())
	require.Equal(t, "enroll-test-root", renewed.Issuer.CommonName)
	require.True(t, renewed.NotAfter.After(time.Now()))
	requireHeld(t, tpm, renewed)
}

// TestACMEIdentityClient_UntrustedServerRefused checks that a control plane
// the CA bundle does not verify gets no request, and that the error names the
// step.
func TestACMEIdentityClient_UntrustedServerRefused(t *testing.T) {
	tpm := newInitrdTPM(t)
	server := newACMETestServer(t, tpm)
	stranger := issueTestCertificate(t, serverKey(t), time.Hour)
	other := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stranger.Raw})

	for name, tt := range map[string]struct {
		change func(*initrd.ACMEIdentityClient)
		step   string
	}{
		"bundle of another CA": {func(c *initrd.ACMEIdentityClient) { c.CABundle = other }, initrd.IdentityEnrollStepOrder},
		"no bundle":            {func(c *initrd.ACMEIdentityClient) { c.CABundle = nil }, initrd.IdentityEnrollStepSettings},
		"plain http": {func(c *initrd.ACMEIdentityClient) {
			c.ControlPlane = "http://" + server.Listener.Addr().String()
		}, initrd.IdentityEnrollStepSettings},
		"no address": {func(c *initrd.ACMEIdentityClient) { c.Address = netip.Addr{} }, initrd.IdentityEnrollStepSettings},
		"no TPM":     {func(c *initrd.ACMEIdentityClient) { c.TPM = nil }, initrd.IdentityEnrollStepSettings},
	} {
		t.Run(name, func(t *testing.T) {
			client := newInitrdClient(tpm, server)
			tt.change(client)
			step := &initrd.ACMEIdentityEnroll{Client: client}
			err := step.Enroll(context.Background())
			var failed *initrd.IdentityEnrollError
			require.ErrorAs(t, err, &failed)
			require.Equal(t, tt.step, failed.Step)
			require.ErrorContains(t, err, tt.step)
			require.Nil(t, step.IDevID)
			require.Zero(t, server.requests.Load(), "nothing is sent to a server that is not verified")
			_, err = tpm.IDevIDCertificate()
			require.Error(t, err, "the TPM is given no certificate")
		})
	}
}

func serverKey(t *testing.T) crypto.PublicKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key.Public()
}

// TestACMEIdentityClient_WritesNoFile enrolls with every directory the process
// writes to by default inside one root, and compares the whole root.
func TestACMEIdentityClient_WritesNoFile(t *testing.T) {
	root := t.TempDir()
	tpm := newInitrdTPM(t)
	server := newACMETestServer(t, tpm)
	for variable, dir := range map[string]string{
		"HOME": "root", "TMPDIR": "tmp", "XDG_CONFIG_HOME": "etc", "XDG_DATA_HOME": "var",
		"XDG_CACHE_HOME": "cache", "XDG_STATE_HOME": "state", "XDG_RUNTIME_DIR": "run",
	} {
		path := filepath.Join(root, dir)
		require.NoError(t, os.Mkdir(path, 0o700))
		t.Setenv(variable, path)
	}
	t.Chdir(root)

	before := filesUnder(t, root)
	enrollStep(t, newInitrdClient(tpm, server))
	require.Equal(t, before, filesUnder(t, root))
}

// filesUnder describes every file and directory under root, a write to one of
// them included.
func filesUnder(t *testing.T, root string) map[string]string {
	t.Helper()
	found := map[string]string{}
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		found[path] = fmt.Sprint(info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	}))
	return found
}
