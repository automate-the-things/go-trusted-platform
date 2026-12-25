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

package vm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"
)

// testCAKeyPair holds a CA certificate and private key for testing.
// cachedRSAKey returns a generator that makes one RSA-2048 key on first use
// and returns it after that. Key generation is the bulk of this package's test
// time; no test needs a fresh key, only keys of different roles that differ.
func cachedRSAKey() func() (*rsa.PrivateKey, error) {
	return sync.OnceValues(func() (*rsa.PrivateKey, error) {
		return rsa.GenerateKey(rand.Reader, 2048)
	})
}

var (
	// testCARSAKey signs the test CA certificates.
	testCARSAKey = cachedRSAKey()
	// testRSAKey is the AIK / EK / subject key the tests sign and verify with.
	testRSAKey = cachedRSAKey()
	// testRogueRSAKey signs certificates that must not chain to the test CA.
	testRogueRSAKey = cachedRSAKey()
)

type testCAKeyPair struct {
	cert    *x509.Certificate
	privKey *rsa.PrivateKey
}

// newTestCA creates a new test CA certificate and key pair.
func newTestCA() *testCAKeyPair {
	privKey, _ := testCARSAKey()

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test Platform CA",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour * 24 * 365),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certBytes, _ := x509.CreateCertificate(rand.Reader, &template, &template, &privKey.PublicKey, privKey)
	cert, _ := x509.ParseCertificate(certBytes)

	return &testCAKeyPair{
		cert:    cert,
		privKey: privKey,
	}
}

// issueEKCertificate issues an EK certificate with the given subject CN,
// signed by this CA.
func (ca *testCAKeyPair) issueEKCertificate(commonName string, pubKey *rsa.PublicKey) (*x509.Certificate, []byte) {
	return ca.issueCertificate(commonName, pubKey, func(template *x509.Certificate) {
		// The form the platform CA writes: the marker is an extension.
		template.ExtraExtensions = []pkix.Extension{{Id: oidEKCertificate}}
	})
}

// issueCertificate issues a leaf certificate for key encipherment, changed by
// edit before this CA signs it.
func (ca *testCAKeyPair) issueCertificate(commonName string, pubKey *rsa.PublicKey, edit func(*x509.Certificate)) (*x509.Certificate, []byte) {
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(time.Hour * 24 * 365),
		KeyUsage:    x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	edit(&template)

	certBytes, _ := x509.CreateCertificate(rand.Reader, &template, ca.cert, pubKey, ca.privKey)
	cert, _ := x509.ParseCertificate(certBytes)

	return cert, certBytes
}

// createTestQuote creates a test quote with valid signature.
func createTestQuote(privKey *rsa.PrivateKey, nonce []byte, pcrs []PCRValue) *VMQuote {
	// Create quote data
	quoteData := make([]byte, 64)
	rand.Read(quoteData)

	// Sign the quote
	hashed := sha256.Sum256(quoteData)
	signature, _ := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, hashed[:])

	// Marshal public key
	pubKeyBytes, _ := x509.MarshalPKIXPublicKey(&privKey.PublicKey)

	return &VMQuote{
		QuoteData:          quoteData,
		Signature:          signature,
		SignatureAlgorithm: x509.SHA256WithRSA.String(),
		PCRs:               pcrs,
		PCRDigest:          make([]byte, 32),
		Nonce:              nonce,
		Timestamp:          time.Now().UTC(),
		AIKPublicKey:       pubKeyBytes,
		HashAlgorithm:      HashAlgorithmSHA256,
	}
}

// enrolled returns a lookup that knows one VM and its EK and AIK.
func enrolled(t *testing.T, vmID string, ek, aik func() (*rsa.PrivateKey, error)) VMEnrollmentLookup {
	t.Helper()
	public := func(key func() (*rsa.PrivateKey, error)) []byte {
		priv, err := key()
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		return der
	}
	enrollment := &VMEnrollment{EKPublicKey: public(ek), AIKPublicKey: public(aik)}
	return func(_ context.Context, id string) (*VMEnrollment, error) {
		if id != vmID {
			return nil, nil
		}
		return enrollment, nil
	}
}

// requireOnlyHostBindingMissing fails unless every check passed but the host
// binding, for which there is no appraiser, and the quote is refused for it.
func requireOnlyHostBindingMissing(t *testing.T, result *VerificationResult) {
	t.Helper()
	if result.Status != VerificationStatusFailed || result.HostBindingValid {
		t.Errorf("Status = %s, HostBindingValid = %t; want failed without a host binding", result.Status, result.HostBindingValid)
	}
	if want := []string{ErrHostBindingUnavailable{}.Error()}; !slices.Equal(result.Errors, want) {
		t.Errorf("Errors = %q, want %q", result.Errors, want)
	}
}

func TestNewVMVerifier(t *testing.T) {
	t.Run("with defaults", func(t *testing.T) {
		verifier := NewVMVerifier()
		if verifier == nil {
			t.Error("Expected non-nil verifier")
		}
	})

	t.Run("with logger", func(t *testing.T) {
		logger := slog.Default()
		verifier := NewVMVerifier(WithVerifierLogger(logger))
		if verifier == nil {
			t.Error("Expected non-nil verifier")
		}
	})
}

func TestVMVerifier_Initialize(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()

	t.Run("successful initialization", func(t *testing.T) {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert: ca.cert,
			MaxQuoteAge:    300,
		}

		err := verifier.Initialize(ctx, config)
		if err != nil {
			t.Errorf("Initialize() unexpected error: %v", err)
		}
	})

	t.Run("nil config", func(t *testing.T) {
		verifier := NewVMVerifier()

		err := verifier.Initialize(ctx, nil)
		if err == nil {
			t.Error("Expected error for nil config")
		}
		var configErr ErrInvalidConfig
		if !errors.As(err, &configErr) {
			t.Errorf("Expected ErrInvalidConfig, got %T", err)
		}
	})

	t.Run("nil platform CA cert", func(t *testing.T) {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert: nil,
		}

		err := verifier.Initialize(ctx, config)
		if err == nil {
			t.Error("Expected error for nil platform CA cert")
		}
	})

	t.Run("already initialized", func(t *testing.T) {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert: ca.cert,
		}

		err := verifier.Initialize(ctx, config)
		if err != nil {
			t.Errorf("First Initialize() unexpected error: %v", err)
		}

		err = verifier.Initialize(ctx, config)
		if err == nil {
			t.Error("Expected error for already initialized")
		}
	})

	t.Run("context canceled", func(t *testing.T) {
		verifier := NewVMVerifier()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		config := &VerifierConfig{
			PlatformCACert: ca.cert,
		}

		err := verifier.Initialize(ctx, config)
		if err == nil {
			t.Error("Expected error for canceled context")
		}
	})
}

func TestVMVerifier_VerifyQuote(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()

	setupVerifier := func() VMVerifier {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert:   ca.cert,
			MaxQuoteAge:      300,
			LookupEnrollment: enrolled(t, "vm-123", testRSAKey, testRSAKey),
		}

		if err := verifier.Initialize(ctx, config); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}
		return verifier
	}

	t.Run("every check but the host binding passes", func(t *testing.T) {
		verifier := setupVerifier()

		// Create test keys and certificate
		aikPrivKey, _ := testRSAKey()
		ekCert, _ := ca.issueEKCertificate("vm-123.example.internal", &aikPrivKey.PublicKey)

		nonce := []byte{0x01, 0x02, 0x03, 0x04}
		pcrs := []PCRValue{
			{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
			{Index: 14, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
		}

		quote := createTestQuote(aikPrivKey, nonce, pcrs)

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: ekCert,
		}

		expectedPCRs := map[int][]byte{
			0:  make([]byte, 32),
			14: make([]byte, 32),
		}

		request := &VerifyRequest{
			Quote:          quote,
			Identity:       identity,
			ExpectedNonce:  nonce,
			ExpectedPCRs:   expectedPCRs,
			PlatformCACert: ca.cert,
			MaxQuoteAge:    300,
		}

		result, err := verifier.VerifyQuote(ctx, request)
		if err != nil {
			t.Errorf("VerifyQuote() unexpected error: %v", err)
		}
		if result == nil {
			t.Error("Expected non-nil result")
			return
		}

		requireOnlyHostBindingMissing(t, result)
		if !result.SignatureValid {
			t.Error("Expected valid signature")
		}
		if !result.CertificateChainValid {
			t.Error("Expected valid certificate chain")
		}
		if !result.IdentityValid {
			t.Error("Expected valid identity")
		}
		if !result.NonceValid {
			t.Error("Expected valid nonce")
		}
		if !result.PCRsValid {
			t.Error("Expected valid PCRs")
		}
	})

	t.Run("not initialized", func(t *testing.T) {
		verifier := NewVMVerifier()

		request := &VerifyRequest{
			Quote:          &VMQuote{},
			Identity:       &VMIdentity{VMID: "vm"},
			ExpectedNonce:  []byte{0x01},
			PlatformCACert: ca.cert,
		}

		_, err := verifier.VerifyQuote(ctx, request)
		if err == nil {
			t.Error("Expected error for not initialized")
		}
		var initErr ErrVerifierNotInitialized
		if !errors.As(err, &initErr) {
			t.Errorf("Expected ErrVerifierNotInitialized, got %T", err)
		}
	})

	t.Run("nil request", func(t *testing.T) {
		verifier := setupVerifier()

		_, err := verifier.VerifyQuote(ctx, nil)
		if err == nil {
			t.Error("Expected error for nil request")
		}
	})

	t.Run("nonce mismatch", func(t *testing.T) {
		verifier := setupVerifier()

		aikPrivKey, _ := testRSAKey()
		ekCert, _ := ca.issueEKCertificate("vm-123.example.internal", &aikPrivKey.PublicKey)

		nonce := []byte{0x01, 0x02, 0x03, 0x04}
		quote := createTestQuote(aikPrivKey, nonce, []PCRValue{
			{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
		})

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: ekCert,
		}

		request := &VerifyRequest{
			Quote:          quote,
			Identity:       identity,
			ExpectedNonce:  []byte{0x05, 0x06, 0x07, 0x08}, // Different nonce
			PlatformCACert: ca.cert,
		}

		result, err := verifier.VerifyQuote(ctx, request)
		if err != nil {
			t.Errorf("VerifyQuote() unexpected error: %v", err)
		}

		if result.Status != VerificationStatusFailed {
			t.Errorf("Expected failed status, got %s", result.Status)
		}
		if result.NonceValid {
			t.Error("Expected invalid nonce")
		}
	})

	t.Run("PCR mismatch", func(t *testing.T) {
		verifier := setupVerifier()

		aikPrivKey, _ := testRSAKey()
		ekCert, _ := ca.issueEKCertificate("vm-123.example.internal", &aikPrivKey.PublicKey)

		nonce := []byte{0x01, 0x02, 0x03, 0x04}
		actualPCR := make([]byte, 32)
		actualPCR[0] = 0x01
		quote := createTestQuote(aikPrivKey, nonce, []PCRValue{
			{Index: 0, Value: actualPCR, Algorithm: HashAlgorithmSHA256},
		})

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: ekCert,
		}

		expectedPCR := make([]byte, 32)
		expectedPCR[0] = 0x02 // Different value
		request := &VerifyRequest{
			Quote:         quote,
			Identity:      identity,
			ExpectedNonce: nonce,
			ExpectedPCRs: map[int][]byte{
				0: expectedPCR,
			},
			PlatformCACert: ca.cert,
		}

		result, err := verifier.VerifyQuote(ctx, request)
		if err != nil {
			t.Errorf("VerifyQuote() unexpected error: %v", err)
		}

		if result.Status != VerificationStatusFailed {
			t.Errorf("Expected failed status, got %s", result.Status)
		}
		if result.PCRsValid {
			t.Error("Expected invalid PCRs")
		}
		if len(result.PCRMismatches) != 1 {
			t.Errorf("Expected 1 PCR mismatch, got %d", len(result.PCRMismatches))
		}
	})

	t.Run("invalid signature", func(t *testing.T) {
		verifier := setupVerifier()

		aikPrivKey, _ := testRSAKey()
		ekCert, _ := ca.issueEKCertificate("vm-123.example.internal", &aikPrivKey.PublicKey)

		nonce := []byte{0x01, 0x02, 0x03, 0x04}
		quote := createTestQuote(aikPrivKey, nonce, []PCRValue{
			{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
		})
		// Corrupt signature
		quote.Signature[0] ^= 0xFF

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: ekCert,
		}

		request := &VerifyRequest{
			Quote:          quote,
			Identity:       identity,
			ExpectedNonce:  nonce,
			PlatformCACert: ca.cert,
		}

		result, err := verifier.VerifyQuote(ctx, request)
		if err != nil {
			t.Errorf("VerifyQuote() unexpected error: %v", err)
		}

		if result.Status != VerificationStatusFailed {
			t.Errorf("Expected failed status, got %s", result.Status)
		}
		if result.SignatureValid {
			t.Error("Expected invalid signature")
		}
	})

	// verifyDeclaredScheme verifies a quote the AIK signed with RSA-PSS after
	// declare rewrites the scheme the quote names.
	verifyDeclaredScheme := func(t *testing.T, declare func(*VMQuote)) *VerificationResult {
		t.Helper()
		verifier := setupVerifier()

		aikPrivKey, err := testRSAKey()
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		ekCert, _ := ca.issueEKCertificate("vm-123.example.internal", &aikPrivKey.PublicKey)

		nonce := []byte{0x01, 0x02, 0x03, 0x04}
		quote := createTestQuote(aikPrivKey, nonce, nil)
		hashed := sha256.Sum256(quote.QuoteData)
		quote.Signature, err = rsa.SignPSS(rand.Reader, aikPrivKey, crypto.SHA256, hashed[:],
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			t.Fatalf("SignPSS: %v", err)
		}
		declare(quote)

		result, err := verifier.VerifyQuote(ctx, &VerifyRequest{
			Quote:          quote,
			Identity:       &VMIdentity{VMID: "vm-123", EKCertificate: ekCert},
			ExpectedNonce:  nonce,
			PlatformCACert: ca.cert,
		})
		if err != nil {
			t.Fatalf("VerifyQuote() unexpected error: %v", err)
		}
		return result
	}

	t.Run("RSA-PSS quote verifies under its declared scheme", func(t *testing.T) {
		result := verifyDeclaredScheme(t, func(q *VMQuote) {
			q.SignatureAlgorithm = x509.SHA256WithRSAPSS.String()
		})
		if !result.SignatureValid {
			t.Errorf("Expected a valid PSS signature: %v", result.Errors)
		}
		requireOnlyHostBindingMissing(t, result)
	})

	t.Run("undeclared or mismatched scheme is refused", func(t *testing.T) {
		for name, scheme := range map[string]string{
			"undeclared": "",
			"PKCS#1 v1.5 declared for a PSS signature": x509.SHA256WithRSA.String(),
			"ECDSA declared for an RSA AIK":            x509.ECDSAWithSHA256.String(),
		} {
			t.Run(name, func(t *testing.T) {
				result := verifyDeclaredScheme(t, func(q *VMQuote) { q.SignatureAlgorithm = scheme })
				if result.SignatureValid || result.Status != VerificationStatusFailed {
					t.Errorf("Expected the signature refused, got %s", result.Status)
				}
			})
		}
	})

	t.Run("context canceled", func(t *testing.T) {
		verifier := setupVerifier()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		aikPrivKey, _ := testRSAKey()
		nonce := []byte{0x01, 0x02}
		quote := createTestQuote(aikPrivKey, nonce, []PCRValue{
			{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
		})

		request := &VerifyRequest{
			Quote:          quote,
			Identity:       &VMIdentity{VMID: "vm"},
			ExpectedNonce:  nonce,
			PlatformCACert: ca.cert,
		}

		_, err := verifier.VerifyQuote(ctx, request)
		if err == nil {
			t.Error("Expected error for canceled context")
		}
	})
}

// TestVMVerifier_VerifyQuote_AnyCommonName proves the EK certificate's subject
// CN plays no part in appraisal: only its chain does.
func TestVMVerifier_VerifyQuote_AnyCommonName(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()
	aikPrivKey, err := testRSAKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rogueKey, err := testRogueRSAKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// The rogue CA has the trusted CA's subject name but its own key and key ID.
	rogueTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               ca.cert.Subject,
		NotBefore:             ca.cert.NotBefore,
		NotAfter:              ca.cert.NotAfter,
		KeyUsage:              ca.cert.KeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte("rogue"),
	}
	rogueDER, err := x509.CreateCertificate(rand.Reader, rogueTemplate, rogueTemplate, &rogueKey.PublicKey, rogueKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	rogueCert, err := x509.ParseCertificate(rogueDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	rogueCA := &testCAKeyPair{cert: rogueCert, privKey: rogueKey}

	tests := []struct {
		name       string
		issuer     *testCAKeyPair
		commonName string
		wantChain  bool
	}{
		{name: "hostname", issuer: ca, commonName: "guest.example.internal", wantChain: true},
		{name: "empty", issuer: ca, commonName: "", wantChain: true},
		{name: "names another VM and host", issuer: ca, commonName: "vm:other@host:other", wantChain: true},
		{name: "untrusted chain", issuer: rogueCA, commonName: "guest.example.internal", wantChain: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifier := NewVMVerifier()
			if err := verifier.Initialize(ctx, &VerifierConfig{
				PlatformCACert:   ca.cert,
				LookupEnrollment: enrolled(t, "vm-123", testRSAKey, testRSAKey),
			}); err != nil {
				t.Fatalf("Initialize failed: %v", err)
			}
			ekCert, _ := tt.issuer.issueEKCertificate(tt.commonName, &aikPrivKey.PublicKey)
			if ekCert == nil {
				t.Fatal("no EK certificate issued")
			}
			nonce := []byte{0x01, 0x02, 0x03, 0x04}

			result, err := verifier.VerifyQuote(ctx, &VerifyRequest{
				Quote:          createTestQuote(aikPrivKey, nonce, nil),
				Identity:       &VMIdentity{VMID: "vm-123", EKCertificate: ekCert},
				ExpectedNonce:  nonce,
				PlatformCACert: ca.cert,
			})
			if err != nil {
				t.Fatalf("VerifyQuote() unexpected error: %v", err)
			}
			if tt.wantChain {
				requireOnlyHostBindingMissing(t, result)
			}
			if result.Status != VerificationStatusFailed || result.CertificateChainValid != tt.wantChain {
				t.Errorf("Status = %s, CertificateChainValid = %t, want failed, %t: %v", result.Status, result.CertificateChainValid, tt.wantChain, result.Errors)
			}
			if !result.SignatureValid || !result.NonceValid {
				t.Errorf("signature and nonce must stay valid, so only the chain decides: %v", result.Errors)
			}
		})
	}
}

// TestVMVerifier_EKProfile proves that chaining to a trusted root is not
// enough: the leaf must be a certificate for an endorsement key.
func TestVMVerifier_EKProfile(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()
	key, err := testRSAKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	marker := []pkix.Extension{{Id: oidEKCertificate}}

	tests := []struct {
		name   string
		edit   func(*x509.Certificate)
		wantOK bool
	}{
		{name: "marker as an extension", wantOK: true, edit: func(c *x509.Certificate) {
			c.ExtraExtensions = marker
		}},
		{name: "marker as an extended key usage", wantOK: true, edit: func(c *x509.Certificate) {
			c.ExtKeyUsage = nil
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oidEKCertificate}
		}},
		{name: "key agreement", wantOK: true, edit: func(c *x509.Certificate) {
			c.ExtraExtensions = marker
			c.KeyUsage = x509.KeyUsageKeyAgreement
		}},
		{name: "TLS leaf", edit: func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
			c.DNSNames = []string{"vm-123.example.internal"}
		}},
		{name: "signing key", edit: func(c *x509.Certificate) {
			c.ExtraExtensions = marker
			c.KeyUsage = x509.KeyUsageDigitalSignature
		}},
		{name: "CA certificate", edit: func(c *x509.Certificate) {
			c.ExtraExtensions = marker
			c.BasicConstraintsValid, c.IsCA = true, true
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifier := NewVMVerifier()
			if err := verifier.Initialize(ctx, &VerifierConfig{PlatformCACert: ca.cert}); err != nil {
				t.Fatalf("Initialize failed: %v", err)
			}
			cert, _ := ca.issueCertificate("vm-123.example.internal", &key.PublicKey, tt.edit)
			if cert == nil {
				t.Fatal("no certificate issued")
			}
			identity := &VMIdentity{VMID: "vm-123", EKCertificate: cert}

			err := verifier.VerifyEKCertificate(ctx, identity)
			var profileErr ErrEKCertificateInvalid
			if tt.wantOK && err != nil {
				t.Errorf("VerifyEKCertificate() = %v, want nil", err)
			}
			if !tt.wantOK && !errors.As(err, &profileErr) {
				t.Errorf("VerifyEKCertificate() = %v, want ErrEKCertificateInvalid", err)
			}

			nonce := []byte{0x01, 0x02, 0x03, 0x04}
			result, err := verifier.VerifyQuote(ctx, &VerifyRequest{
				Quote:          createTestQuote(key, nonce, nil),
				Identity:       identity,
				ExpectedNonce:  nonce,
				PlatformCACert: ca.cert,
			})
			if err != nil {
				t.Fatalf("VerifyQuote() unexpected error: %v", err)
			}
			if result.CertificateChainValid != tt.wantOK {
				t.Errorf("CertificateChainValid = %t, want %t: %v", result.CertificateChainValid, tt.wantOK, result.Errors)
			}
			if !tt.wantOK && result.Status != VerificationStatusFailed {
				t.Errorf("Status = %s, want failed", result.Status)
			}
		})
	}
}

// TestVMVerifier_Identity proves that a claimed VM ID counts only with the keys
// enrolled for it, on both entry points. In every case the signature, chain
// and nonce are valid, so only the identity decides.
func TestVMVerifier_Identity(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()
	// Three keys of different roles: the VM's EK, its AIK, and another VM's key.
	ekKey, aikKey, otherKey := testCARSAKey, testRSAKey, testRogueRSAKey
	lookupErr := errors.New("store unavailable")

	tests := []struct {
		name    string
		vmID    string
		ek, aik func() (*rsa.PrivateKey, error)
		lookup  VMEnrollmentLookup
		wantOK  bool
		cause   error
	}{
		{name: "enrolled keys", vmID: "vm-123", ek: ekKey, aik: aikKey, lookup: enrolled(t, "vm-123", ekKey, aikKey), wantOK: true},
		{name: "another VM claims the ID with its own keys", vmID: "vm-123", ek: otherKey, aik: otherKey, lookup: enrolled(t, "vm-123", ekKey, aikKey)},
		{name: "copied EK certificate, quote signed by another key", vmID: "vm-123", ek: ekKey, aik: otherKey, lookup: enrolled(t, "vm-123", ekKey, aikKey)},
		{name: "enrolled AIK, another VM's EK certificate", vmID: "vm-123", ek: otherKey, aik: aikKey, lookup: enrolled(t, "vm-123", ekKey, aikKey)},
		{name: "VM not enrolled", vmID: "vm-456", ek: ekKey, aik: aikKey, lookup: enrolled(t, "vm-123", ekKey, aikKey)},
		{name: "no lookup", vmID: "vm-123", ek: ekKey, aik: aikKey},
		{name: "lookup fails", vmID: "vm-123", ek: ekKey, aik: aikKey, cause: lookupErr, lookup: func(context.Context, string) (*VMEnrollment, error) {
			return nil, lookupErr
		}},
		{name: "enrollment without keys", vmID: "vm-123", ek: ekKey, aik: aikKey, lookup: func(context.Context, string) (*VMEnrollment, error) {
			return &VMEnrollment{}, nil
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			verifier := NewVMVerifier(WithVerifierLogger(slog.New(slog.NewTextHandler(&logs, nil))))
			if err := verifier.Initialize(ctx, &VerifierConfig{PlatformCACert: ca.cert, LookupEnrollment: tt.lookup}); err != nil {
				t.Fatalf("Initialize failed: %v", err)
			}
			ek, err := tt.ek()
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			aik, err := tt.aik()
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			ekCert, _ := ca.issueEKCertificate("guest.example.internal", &ek.PublicKey)
			nonce := []byte{0x01, 0x02, 0x03, 0x04}
			attestation := &VMAttestation{
				Identity: &VMIdentity{VMID: tt.vmID, EKCertificate: ekCert},
				Quote: createTestQuote(aik, nonce, []PCRValue{
					{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
				}),
			}
			request := &VerifyRequest{
				Quote:          attestation.Quote,
				Identity:       attestation.Identity,
				ExpectedNonce:  nonce,
				PlatformCACert: ca.cert,
			}

			fromQuote, err := verifier.VerifyQuote(ctx, request)
			if err != nil {
				t.Fatalf("VerifyQuote() unexpected error: %v", err)
			}
			fromAttestation, err := verifier.VerifyAttestation(ctx, attestation, nil, nonce)
			if err != nil {
				t.Fatalf("VerifyAttestation() unexpected error: %v", err)
			}
			for entry, result := range map[string]*VerificationResult{"VerifyQuote": fromQuote, "VerifyAttestation": fromAttestation} {
				if !result.SignatureValid || !result.CertificateChainValid || !result.NonceValid {
					t.Errorf("%s: signature, chain and nonce must be valid: %v", entry, result.Errors)
				}
				if result.IdentityValid != tt.wantOK {
					t.Errorf("%s: IdentityValid = %t, want %t: %v", entry, result.IdentityValid, tt.wantOK, result.Errors)
				}
				if tt.wantOK {
					requireOnlyHostBindingMissing(t, result)
				} else if result.Status != VerificationStatusFailed {
					t.Errorf("%s: Status = %s, want failed", entry, result.Status)
				}
			}
			if attestation.IsVerified() || bytes.Contains(logs.Bytes(), []byte("attestation verified")) {
				t.Errorf("a refused attestation is reported as verified: %s", logs.String())
			}

			err = verifier.(*vmVerifier).verifyIdentity(ctx, request)
			var unverified ErrVMIdentityUnverified
			if tt.wantOK != (err == nil) || (err != nil && !errors.As(err, &unverified)) {
				t.Errorf("verifyIdentity() = %v, want ErrVMIdentityUnverified: %t", err, !tt.wantOK)
			}
			if tt.cause != nil && !errors.Is(err, tt.cause) {
				t.Errorf("verifyIdentity() = %v, want it to wrap %v", err, tt.cause)
			}
		})
	}

	t.Run("empty VM ID", func(t *testing.T) {
		verifier := NewVMVerifier()
		if err := verifier.Initialize(ctx, &VerifierConfig{PlatformCACert: ca.cert, LookupEnrollment: enrolled(t, "", ekKey, aikKey)}); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}
		aik, err := aikKey()
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		nonce := []byte{0x01}
		quote := createTestQuote(aik, nonce, []PCRValue{{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256}})
		var invalid ErrInvalidVMIdentity
		if _, err := verifier.VerifyQuote(ctx, &VerifyRequest{Quote: quote, Identity: &VMIdentity{}, ExpectedNonce: nonce, PlatformCACert: ca.cert}); !errors.As(err, &invalid) {
			t.Errorf("VerifyQuote() = %v, want ErrInvalidVMIdentity", err)
		}
		if _, err := verifier.VerifyAttestation(ctx, &VMAttestation{Identity: &VMIdentity{}, Quote: quote}, nil, nonce); !errors.As(err, &invalid) {
			t.Errorf("VerifyAttestation() = %v, want ErrInvalidVMIdentity", err)
		}
	})
}

func TestVMVerifier_VerifyAttestation(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()

	setupVerifier := func() VMVerifier {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert:   ca.cert,
			MaxQuoteAge:      300,
			LookupEnrollment: enrolled(t, "vm-123", testRSAKey, testRSAKey),
		}

		if err := verifier.Initialize(ctx, config); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}
		return verifier
	}

	t.Run("every check but the host binding passes", func(t *testing.T) {
		verifier := setupVerifier()

		aikPrivKey, _ := testRSAKey()
		ekCert, _ := ca.issueEKCertificate("vm-123.example.internal", &aikPrivKey.PublicKey)

		nonce := []byte{0x01, 0x02, 0x03, 0x04}
		pcrs := []PCRValue{
			{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
			{Index: 14, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256},
		}

		quote := createTestQuote(aikPrivKey, nonce, pcrs)

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: ekCert,
		}

		attestation := &VMAttestation{
			Identity:  identity,
			Quote:     quote,
			Timestamp: time.Now().UTC(),
		}

		expectedPCRs := map[int][]byte{
			0:  make([]byte, 32),
			14: make([]byte, 32),
		}

		result, err := verifier.VerifyAttestation(ctx, attestation, expectedPCRs, nonce)
		if err != nil {
			t.Errorf("VerifyAttestation() unexpected error: %v", err)
		}
		if result == nil {
			t.Error("Expected non-nil result")
			return
		}

		requireOnlyHostBindingMissing(t, result)

		// Check attestation was updated with result
		if attestation.VerificationResult == nil {
			t.Error("Expected attestation to be updated with verification result")
		}
		if attestation.IsVerified() {
			t.Error("Expected an attestation without a host binding not to be verified")
		}
	})

	t.Run("not initialized", func(t *testing.T) {
		verifier := NewVMVerifier()

		attestation := &VMAttestation{
			Identity: &VMIdentity{VMID: "vm"},
			Quote: &VMQuote{
				QuoteData:     []byte{0x01},
				Signature:     []byte{0x02},
				PCRs:          []PCRValue{{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256}},
				Nonce:         []byte{0x03},
				HashAlgorithm: HashAlgorithmSHA256,
			},
		}

		_, err := verifier.VerifyAttestation(ctx, attestation, nil, []byte{0x03})
		if err == nil {
			t.Error("Expected error for not initialized")
		}
	})

	t.Run("nil attestation", func(t *testing.T) {
		verifier := setupVerifier()

		_, err := verifier.VerifyAttestation(ctx, nil, nil, []byte{0x01})
		if err == nil {
			t.Error("Expected error for nil attestation")
		}
	})

	t.Run("invalid attestation", func(t *testing.T) {
		verifier := setupVerifier()

		attestation := &VMAttestation{
			Identity: nil, // Invalid
			Quote: &VMQuote{
				QuoteData:     []byte{0x01},
				Signature:     []byte{0x02},
				PCRs:          []PCRValue{{Index: 0, Value: make([]byte, 32), Algorithm: HashAlgorithmSHA256}},
				Nonce:         []byte{0x03},
				HashAlgorithm: HashAlgorithmSHA256,
			},
		}

		_, err := verifier.VerifyAttestation(ctx, attestation, nil, []byte{0x03})
		if err == nil {
			t.Error("Expected error for invalid attestation")
		}
	})
}

func TestVMVerifier_VerifyEKCertificate(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()

	setupVerifier := func() VMVerifier {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert: ca.cert,
		}

		if err := verifier.Initialize(ctx, config); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}
		return verifier
	}

	t.Run("valid certificate", func(t *testing.T) {
		verifier := setupVerifier()

		privKey, _ := testRSAKey()
		ekCert, _ := ca.issueEKCertificate("vm-123.example.internal", &privKey.PublicKey)

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: ekCert,
		}

		err := verifier.VerifyEKCertificate(ctx, identity)
		if err != nil {
			t.Errorf("VerifyEKCertificate() unexpected error: %v", err)
		}
	})

	t.Run("not initialized", func(t *testing.T) {
		verifier := NewVMVerifier()

		identity := &VMIdentity{
			VMID: "vm-123",
		}

		err := verifier.VerifyEKCertificate(ctx, identity)
		if err == nil {
			t.Error("Expected error for not initialized")
		}
	})

	t.Run("nil identity", func(t *testing.T) {
		verifier := setupVerifier()

		err := verifier.VerifyEKCertificate(ctx, nil)
		if err == nil {
			t.Error("Expected error for nil identity")
		}
	})

	t.Run("nil EK certificate", func(t *testing.T) {
		verifier := setupVerifier()

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: nil,
		}

		err := verifier.VerifyEKCertificate(ctx, identity)
		if err == nil {
			t.Error("Expected error for nil EK certificate")
		}
	})

	t.Run("certificate not signed by CA", func(t *testing.T) {
		verifier := setupVerifier()

		// Create self-signed certificate (not signed by CA)
		privKey, _ := testRogueRSAKey()
		template := x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "vm-123.example.internal"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(time.Hour),
		}
		certBytes, _ := x509.CreateCertificate(rand.Reader, &template, &template, &privKey.PublicKey, privKey)
		cert, _ := x509.ParseCertificate(certBytes)

		identity := &VMIdentity{
			VMID:          "vm-123",
			EKCertificate: cert,
		}

		err := verifier.VerifyEKCertificate(ctx, identity)
		if err == nil {
			t.Error("Expected error for certificate not signed by CA")
		}
	})
}

func TestVMVerifier_Close(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA()

	t.Run("successful close", func(t *testing.T) {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert: ca.cert,
		}

		if err := verifier.Initialize(ctx, config); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}

		err := verifier.Close()
		if err != nil {
			t.Errorf("Close() unexpected error: %v", err)
		}
	})

	t.Run("double close", func(t *testing.T) {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert: ca.cert,
		}

		if err := verifier.Initialize(ctx, config); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}

		err := verifier.Close()
		if err != nil {
			t.Errorf("First Close() unexpected error: %v", err)
		}

		err = verifier.Close()
		if err != nil {
			t.Errorf("Second Close() unexpected error: %v", err)
		}
	})

	t.Run("operations after close", func(t *testing.T) {
		verifier := NewVMVerifier()

		config := &VerifierConfig{
			PlatformCACert: ca.cert,
		}

		if err := verifier.Initialize(ctx, config); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}
		if err := verifier.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}

		identity := &VMIdentity{
			VMID: "vm-123",
		}

		err := verifier.VerifyEKCertificate(ctx, identity)
		if err == nil {
			t.Error("Expected error for operation after close")
		}
	})
}

func TestParsePublicKey(t *testing.T) {
	privKey, err := testRSAKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pkixDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "PKIX DER", data: pkixDER},
		{name: "PKIX PEM", data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})},
		{name: "PKCS#1 DER", data: x509.MarshalPKCS1PublicKey(&privKey.PublicKey)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pubKey, err := parsePublicKey(tt.data)
			if err != nil {
				t.Fatalf("parsePublicKey() unexpected error: %v", err)
			}
			rsaKey, ok := pubKey.(*rsa.PublicKey)
			if !ok || !rsaKey.Equal(&privKey.PublicKey) {
				t.Errorf("parsePublicKey() = %T, want the generated RSA public key", pubKey)
			}
		})
	}

	refusals := []struct {
		name string
		data []byte
	}{
		{name: "garbage", data: []byte{0x00, 0x01, 0x02}},
		{name: "PEM with a non-key body", data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{0x30, 0x00}})},
	}
	for _, tt := range refusals {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parsePublicKey(tt.data)
			var sigErr ErrSignatureInvalid
			if !errors.As(err, &sigErr) {
				t.Fatalf("want ErrSignatureInvalid, got %v", err)
			}
		})
	}
}

func TestParseEKCertificate(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vm-1.example.internal"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privKey.PublicKey, privKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "DER", data: certDER},
		{name: "PEM", data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert, err := parseEKCertificate(tt.data)
			if err != nil {
				t.Fatalf("parseEKCertificate() unexpected error: %v", err)
			}
			if !bytes.Equal(cert.Raw, certDER) {
				t.Error("parseEKCertificate() returned a different certificate")
			}
		})
	}

	refusals := []struct {
		name string
		data []byte
	}{
		{name: "garbage", data: []byte{0x00, 0x01, 0x02}},
		{name: "PEM of another type", data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: certDER})},
		{name: "PEM certificate with a corrupt body", data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER[:len(certDER)/2]})},
	}
	for _, tt := range refusals {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseEKCertificate(tt.data)
			var ekErr ErrEKCertificateInvalid
			if !errors.As(err, &ekErr) {
				t.Fatalf("want ErrEKCertificateInvalid, got %v", err)
			}
			if ekErr.Cause == nil {
				t.Error("ErrEKCertificateInvalid should carry the x509 parse cause")
			}
		})
	}
}
