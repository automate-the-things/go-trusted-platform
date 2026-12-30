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

//go:build integration

// Package ca provides multi-protocol integration tests for Certificate Authority services.
// These tests verify that CA operations work consistently across all protocol adapters
// (CLI, REST, gRPC, QUIC, MCP, Unix) using a unified CACommands interface.
//
// Run tests via:
//
//	make integration-test-ca
//
// The multiprotocol pattern enables:
//   - Testing all protocols against the same test scenarios
//   - Ensuring API consistency across transport layers
//   - Easy addition of new protocol adapters
package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers/surface"
)

// =============================================================================
// Multi-Protocol Test Entry Point
// =============================================================================

// TestCAMultiProtocol runs the complete CA test suite against all protocol adapters.
// Each adapter implements the CACommands interface, enabling unified testing across
// CLI, REST, gRPC, QUIC, MCP, and Unix protocols.
func TestCAMultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	// All protocol adapters that implement CACommands
	adapters := []CACommands{
		NewCLIAdapter(),
		NewRESTAdapter(),
		NewGRPCAdapter(),
		NewQUICAdapter(),
		NewMCPAdapter(),
		NewUnixAdapter(),
	}

	gate := helpers.NewAdapterGate(t, "ca", helpers.AdapterNames(adapters)...)
	for _, adapter := range adapters {
		adapter := adapter // Capture for closure
		t.Run(adapter.Name(), func(t *testing.T) {
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			defer func() {
				if err := adapter.Teardown(); err != nil {
					t.Logf("Warning: teardown error for %s: %v", adapter.Name(), err)
				}
			}()

			testCAProtocol(t, ctx, adapter)
		})
	}
}

// testCAProtocol runs the complete CA test suite against a single protocol adapter.
func testCAProtocol(t *testing.T, ctx context.Context, cmd CACommands) {
	// Generate unique test prefix for this protocol run
	prefix := fmt.Sprintf("%s-%d", cmd.Name(), time.Now().Unix())

	t.Run("Info", func(t *testing.T) {
		testCAInfo(t, ctx, cmd)
	})

	t.Run("IssueCertificate", func(t *testing.T) {
		testIssueCertificate(t, ctx, cmd, prefix)
	})

	t.Run("SignCSR", func(t *testing.T) {
		testSignCSR(t, ctx, cmd, prefix)
	})

	t.Run("GetCertificate", func(t *testing.T) {
		testGetCertificate(t, ctx, cmd, prefix)
	})

	t.Run("ListCertificates", func(t *testing.T) {
		testListCertificates(t, ctx, cmd)
	})

	t.Run("VerifyCertificate", func(t *testing.T) {
		testVerifyCertificate(t, ctx, cmd, prefix)
	})

	t.Run("RenewCertificate", func(t *testing.T) {
		testRenewCertificate(t, ctx, cmd, prefix)
	})

	t.Run("RevokeCertificate", func(t *testing.T) {
		testRevokeCertificate(t, ctx, cmd, prefix)
	})

	t.Run("CRL", func(t *testing.T) {
		testCRL(t, ctx, cmd)
	})

	t.Run("ExportBundle", func(t *testing.T) {
		testExportBundle(t, ctx, cmd)
	})

	t.Run("Init", func(t *testing.T) {
		testCAInit(t, ctx, cmd)
	})

	t.Run("TrustInstallUninstall", func(t *testing.T) {
		testCATrustInstallUninstall(t, ctx, cmd)
	})
}

// =============================================================================
// CA Info Tests
// =============================================================================

func testCAInfo(t *testing.T, ctx context.Context, cmd CACommands) {
	testCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	t.Run("GetCAInfo", func(t *testing.T) {
		result, err := cmd.Info(testCtx)
		surface.RequireImplemented(t, err)
		require.NoError(t, err, "Info should succeed")
		require.NotNil(t, result, "Result should not be nil")

		// CA should be initialized
		assert.True(t, result.IsInitialized, "CA should be initialized")

		// Common name should be present
		assert.NotEmpty(t, result.CommonName, "Common name should not be empty")

		// Root certificate should be present
		assert.NotNil(t, result.RootCertificate, "Root certificate should be present")
	})
}

// =============================================================================
// Certificate Issue Tests
// =============================================================================

func testIssueCertificate(t *testing.T, ctx context.Context, cmd CACommands, prefix string) {
	testCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	t.Run("IssueECDSACertificate", func(t *testing.T) {
		opts := IssueCertificateOptions{
			CommonName: fmt.Sprintf("%s-ecdsa.example.com", prefix),
			StoreType:  "pkcs8",
			Algorithm:  "ECDSA-P256",
			ValidDays:  365,
		}

		result, err := cmd.IssueCertificate(testCtx, opts)
		surface.RequireImplemented(t, err)
		require.NoError(t, err, "Issue certificate should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Issue should be successful")
		assert.NotNil(t, result.Certificate, "Certificate should be present")
		assert.NotEmpty(t, result.Certificate.Serial, "Serial should not be empty")
	})

	t.Run("IssueRSACertificate", func(t *testing.T) {
		opts := IssueCertificateOptions{
			CommonName: fmt.Sprintf("%s-rsa.example.com", prefix),
			StoreType:  "pkcs8",
			Algorithm:  "RSA-2048",
			ValidDays:  365,
		}

		result, err := cmd.IssueCertificate(testCtx, opts)
		require.NoError(t, err, "Issue RSA certificate should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Issue should be successful")
	})

	t.Run("IssueCertificateWithSANs", func(t *testing.T) {
		opts := IssueCertificateOptions{
			CommonName: fmt.Sprintf("%s-sans.example.com", prefix),
			StoreType:  "pkcs8",
			Algorithm:  "ECDSA-P256",
			ValidDays:  365,
			SANsDNS:    []string{"www.example.com", "api.example.com"},
			SANsIPs:    []string{"198.51.100.1", "192.0.2.1"},
		}

		result, err := cmd.IssueCertificate(testCtx, opts)
		require.NoError(t, err, "Issue certificate with SANs should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Issue should be successful")

		if result.Certificate != nil {
			assert.NotEmpty(t, result.Certificate.SANsDNS, "DNS SANs should be present")
		}
	})

	// An unknown store must fail, not fall back to a new software key.
	t.Run("RejectsUnknownStoreType", func(t *testing.T) {
		_, err := cmd.IssueCertificate(testCtx, IssueCertificateOptions{
			CommonName: fmt.Sprintf("%s-badstore.example.com", prefix),
			StoreType:  "kms",
			Algorithm:  "RSA-2048",
			ValidDays:  30,
		})
		require.Error(t, err, "An unknown store type must be rejected")
	})
}

// =============================================================================
// CSR Signing Tests
// =============================================================================

// platformAdminAdapters are the adapters that reach platformd as the
// platform admin: root on the Unix socket. The devcontainer issues no
// platform tokens, so every other adapter holds no ca:sign-csr grant.
var platformAdminAdapters = map[string]bool{
	"CLI":  true,
	"Unix": true,
}

// testSignCSR certifies a KMS key's CSR for code signing, and checks that a
// CSR whose key the KMS does not hold under the named key is refused. Only
// the platform admin may sign a CSR: over any other adapter even the KMS
// key's own CSR is refused.
func testSignCSR(t *testing.T, ctx context.Context, cmd CACommands, prefix string) {
	testCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	keyID := fmt.Sprintf("%s-fleet", prefix)
	csrPEM := kmsKeyCSR(t, testCtx, keyID)

	if !platformAdminAdapters[cmd.Name()] {
		t.Run("RefusesACallerWithoutCASignCSR", func(t *testing.T) {
			_, err := cmd.SignCSR(testCtx, SignCSROptions{CSRPEM: string(csrPEM), ValidDays: 30})
			require.Error(t, err, "Signing a CSR without ca:sign-csr must be refused")
		})
		return
	}

	t.Run("CertifiesTheKMSKeyForCodeSigning", func(t *testing.T) {
		result, err := cmd.SignCSR(testCtx, SignCSROptions{CSRPEM: string(csrPEM), ValidDays: 30})
		require.NoError(t, err, "Signing the KMS key's CSR should succeed")
		require.NotNil(t, result.Certificate, "Certificate should be present")
		assert.True(t, result.Success, "Signing should be successful")

		got, err := cmd.GetCertificate(testCtx, GetCertificateOptions{Serial: result.Certificate.Serial, IncludePEM: true})
		require.NoError(t, err, "The certified CSR should be retrievable")
		require.NotNil(t, got.Certificate)
		cert := parseCertificatePEM(t, got.Certificate.PEM)

		csrBlock, _ := pem.Decode(csrPEM)
		require.NotNil(t, csrBlock, "CSR PEM should decode")
		csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
		require.NoError(t, err)
		csrKey, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		require.True(t, ok, "CSR public key type %T has no Equal", csr.PublicKey)

		assert.True(t, csrKey.Equal(cert.PublicKey), "The certificate must hold the KMS key")
		assert.Equal(t, keyID, cert.Subject.CommonName)
		assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, cert.ExtKeyUsage, "The certificate must be for code signing only")
		assert.Empty(t, cert.Subject.Organization, "The certificate must not name a tenant")
		assert.Empty(t, cert.DNSNames, "The certificate must carry no SANs")
	})

	// A key generated here has the right CN but is not the KMS key: signing
	// it would certify a key the platform does not hold.
	t.Run("RefusesAKeyTheKMSDoesNotHold", func(t *testing.T) {
		_, err := cmd.SignCSR(testCtx, SignCSROptions{CSRPEM: localCSR(t, keyID), ValidDays: 30})
		require.Error(t, err, "A CSR for a key the KMS does not hold must be refused")
	})

	t.Run("RefusesACommonNameThatNamesNoKMSKey", func(t *testing.T) {
		_, err := cmd.SignCSR(testCtx, SignCSROptions{CSRPEM: localCSR(t, keyID+"-missing"), ValidDays: 30})
		require.Error(t, err, "A CSR naming no KMS key must be refused")
	})
}

// kmsKeyCSR creates an ECDSA signing key in the KMS and returns the CSR the
// KMS signs for it, both through platformctl.
func kmsKeyCSR(t *testing.T, ctx context.Context, keyID string) []byte {
	t.Helper()

	cli := NewCLIAdapter()
	require.NoError(t, cli.Setup(ctx), "platformctl setup")
	t.Cleanup(func() {
		require.NoError(t, cli.Teardown())
	})

	_, err := cli.runCommand(ctx, "kms", "key", "generate", keyID, "--algorithm", "ECDSA-P256", "--purpose", "sign")
	require.NoError(t, err, "Generating the KMS key should succeed")

	csrPath := filepath.Join(t.TempDir(), "key.csr")
	_, err = cli.runCommand(ctx, "kms", "key", "csr", keyID, "--out", csrPath)
	require.NoError(t, err, "Creating the KMS key's CSR should succeed")

	csrPEM, err := os.ReadFile(csrPath)
	require.NoError(t, err)
	return csrPEM
}

// localCSR returns a PEM CSR named commonName for a freshly generated key.
func localCSR(t *testing.T, commonName string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}}, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
}

// parseCertificatePEM decodes a single PEM certificate.
func parseCertificatePEM(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block, "Certificate PEM should decode")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

// =============================================================================
// Certificate Get Tests
// =============================================================================

func testGetCertificate(t *testing.T, ctx context.Context, cmd CACommands, prefix string) {
	testCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	// First issue a certificate to retrieve
	cn := fmt.Sprintf("%s-get.example.com", prefix)
	issueOpts := IssueCertificateOptions{
		CommonName: cn,
		StoreType:  "pkcs8",
		Algorithm:  "ECDSA-P256",
		ValidDays:  365,
	}

	issueResult, err := cmd.IssueCertificate(testCtx, issueOpts)
	surface.RequireImplemented(t, err)
	require.NoError(t, err, "Issue certificate should succeed")
	require.True(t, issueResult.Success, "Issue should be successful")
	require.NotNil(t, issueResult.Certificate, "Certificate should be present")

	t.Run("GetBySerial", func(t *testing.T) {
		opts := GetCertificateOptions{
			Serial:     issueResult.Certificate.Serial,
			IncludePEM: true,
		}

		result, err := cmd.GetCertificate(testCtx, opts)
		surface.RequireImplemented(t, err)
		require.NoError(t, err, "Get certificate should succeed")
		require.NotNil(t, result, "Result should not be nil")
		require.NotNil(t, result.Certificate, "Certificate should be present")
		assert.Equal(t, issueResult.Certificate.Serial, result.Certificate.Serial, "Serial should match")
	})

	t.Run("GetByCommonName", func(t *testing.T) {
		opts := GetCertificateOptions{
			CommonName: cn,
			StoreType:  "pkcs8",
			Algorithm:  "ECDSA-P256",
			IncludePEM: true,
		}

		result, err := cmd.GetCertificate(testCtx, opts)
		require.NoError(t, err, "Get certificate by CN should succeed")
		require.NotNil(t, result, "Result should not be nil")
		require.NotNil(t, result.Certificate, "Certificate should be present")
	})

	t.Run("GetNonExistent", func(t *testing.T) {
		opts := GetCertificateOptions{
			Serial: "nonexistent-serial-12345",
		}

		_, err := cmd.GetCertificate(testCtx, opts)
		require.Error(t, err, "Get nonexistent certificate should fail")
	})
}

// =============================================================================
// Certificate List Tests
// =============================================================================

func testListCertificates(t *testing.T, ctx context.Context, cmd CACommands) {
	testCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	t.Run("ListAll", func(t *testing.T) {
		opts := ListCertificatesOptions{
			Status: "all",
		}

		result, err := cmd.ListCertificates(testCtx, opts)
		surface.RequireImplemented(t, err)
		require.NoError(t, err, "List certificates should succeed")
		require.NotNil(t, result, "Result should not be nil")

		// Should have at least the CA certificates
		assert.NotEmpty(t, result.Certificates, "Should have at least some certificates")
	})

	t.Run("ListActive", func(t *testing.T) {
		opts := ListCertificatesOptions{
			Status: "active",
		}

		result, err := cmd.ListCertificates(testCtx, opts)
		require.NoError(t, err, "List active certificates should succeed")
		require.NotNil(t, result, "Result should not be nil")

		// All returned certificates should be valid
		for _, cert := range result.Certificates {
			assert.Equal(t, CertificateStatusValid, cert.Status, "All should be valid")
		}
	})

	t.Run("ListWithLimit", func(t *testing.T) {
		opts := ListCertificatesOptions{
			Status: "all",
			Limit:  5,
		}

		result, err := cmd.ListCertificates(testCtx, opts)
		require.NoError(t, err, "List certificates with limit should succeed")
		require.NotNil(t, result, "Result should not be nil")

		assert.LessOrEqual(t, len(result.Certificates), 5, "Should respect limit")
	})

	// The certificates issued above fill more than one page of three.
	t.Run("PagesGiveEachCertificateOnce", func(t *testing.T) {
		const size = 3
		type key struct{ issuer, serial string }
		seen := map[key]bool{}
		total := int32(size + 1)
		for offset := int32(0); offset < total; offset += size {
			page, err := cmd.ListCertificates(testCtx, ListCertificatesOptions{Status: "all", Limit: size, Offset: offset})
			require.NoError(t, err)
			total = page.Total
			require.Len(t, page.Certificates, int(min(size, total-offset)), "page at offset %d", offset)
			for _, cert := range page.Certificates {
				k := key{cert.Issuer, cert.Serial}
				assert.False(t, seen[k], "certificate %s is on two pages", cert.Serial)
				seen[k] = true
			}
		}
		assert.Greater(t, total, int32(size), "the list should fill more than one page")
		assert.Len(t, seen, int(total))
	})
}

// =============================================================================
// Certificate Verify Tests
// =============================================================================

func testVerifyCertificate(t *testing.T, ctx context.Context, cmd CACommands, prefix string) {
	testCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	// First issue a certificate to verify
	cn := fmt.Sprintf("%s-verify.example.com", prefix)
	issueOpts := IssueCertificateOptions{
		CommonName: cn,
		StoreType:  "pkcs8",
		Algorithm:  "ECDSA-P256",
		ValidDays:  365,
	}

	issueResult, err := cmd.IssueCertificate(testCtx, issueOpts)
	surface.RequireImplemented(t, err)
	require.NoError(t, err, "Issue certificate should succeed")
	require.True(t, issueResult.Success, "Issue should be successful")
	require.NotNil(t, issueResult.Certificate, "Certificate should be present")

	// Retrieve the certificate with PEM data for verification tests.
	// The VerifyCertificate API across all protocols (gRPC, REST, QUIC, MCP)
	// requires the actual PEM data, not just a serial number. The CLI adapter
	// handles serial-to-PEM conversion internally, but other adapters need
	// the PEM to be provided explicitly.
	certPEM := issueResult.Certificate.PEM
	if len(certPEM) == 0 {
		// If the issue response didn't include PEM, fetch it via GetCertificate
		getResult, getErr := cmd.GetCertificate(testCtx, GetCertificateOptions{
			Serial:     issueResult.Certificate.Serial,
			IncludePEM: true,
		})
		if getErr == nil && getResult.Certificate != nil {
			certPEM = getResult.Certificate.PEM
		}
	}

	t.Run("VerifyValidCertificate", func(t *testing.T) {
		if len(certPEM) == 0 {
			t.Fatalf("Setup: no PEM from IssueCertificate or GetCertificate(IncludePEM) for serial %s; verification needs the issued certificate", issueResult.Certificate.Serial)
		}

		opts := VerifyCertificateOptions{
			Serial:          issueResult.Certificate.Serial,
			CertificatePEM:  certPEM,
			CheckCRL:        true,
			CheckExpiration: true,
		}

		result, err := cmd.VerifyCertificate(testCtx, opts)
		require.NoError(t, err, "Verify certificate should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Valid, "Certificate should be valid")
		assert.False(t, result.Expired, "Certificate should not be expired")
		assert.False(t, result.Revoked, "Certificate should not be revoked")
	})

	t.Run("VerifyWithPEM", func(t *testing.T) {
		if len(certPEM) == 0 {
			t.Fatalf("Setup: no PEM from IssueCertificate or GetCertificate(IncludePEM) for serial %s; PEM verification needs the issued certificate", issueResult.Certificate.Serial)
		}

		opts := VerifyCertificateOptions{
			CertificatePEM:  certPEM,
			CheckCRL:        true,
			CheckExpiration: true,
		}

		result, err := cmd.VerifyCertificate(testCtx, opts)
		require.NoError(t, err, "Verify certificate with PEM should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Valid, "Certificate should be valid")
	})
}

// =============================================================================
// Certificate Renew Tests
// =============================================================================

func testRenewCertificate(t *testing.T, ctx context.Context, cmd CACommands, prefix string) {
	testCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	// First issue a certificate to renew
	cn := fmt.Sprintf("%s-renew.example.com", prefix)
	issueOpts := IssueCertificateOptions{
		CommonName: cn,
		StoreType:  "pkcs8",
		Algorithm:  "ECDSA-P256",
		ValidDays:  30, // Short validity to simulate expiring soon
	}

	issueResult, err := cmd.IssueCertificate(testCtx, issueOpts)
	surface.RequireImplemented(t, err)
	require.NoError(t, err, "Issue certificate should succeed")
	require.True(t, issueResult.Success, "Issue should be successful")
	require.NotNil(t, issueResult.Certificate, "Certificate should be present")

	t.Run("RenewCertificate", func(t *testing.T) {
		opts := RenewCertificateOptions{
			Serial:       issueResult.Certificate.Serial,
			ValidDays:    365,
			PreserveSANs: true,
		}

		result, err := cmd.RenewCertificate(testCtx, opts)
		surface.RequireImplemented(t, err)
		require.NoError(t, err, "Renew certificate should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Renew should be successful")
		assert.NotNil(t, result.NewCertificate, "New certificate should be present")

		if result.NewCertificate != nil && issueResult.Certificate != nil {
			assert.NotEqual(t, issueResult.Certificate.Serial, result.NewCertificate.Serial, "New serial should be different")
		}
	})
}

// =============================================================================
// Certificate Revoke Tests
// =============================================================================

func testRevokeCertificate(t *testing.T, ctx context.Context, cmd CACommands, prefix string) {
	testCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	// First issue a certificate to revoke
	cn := fmt.Sprintf("%s-revoke.example.com", prefix)
	issueOpts := IssueCertificateOptions{
		CommonName: cn,
		StoreType:  "pkcs8",
		Algorithm:  "ECDSA-P256",
		ValidDays:  365,
	}

	issueResult, err := cmd.IssueCertificate(testCtx, issueOpts)
	surface.RequireImplemented(t, err)
	require.NoError(t, err, "Issue certificate should succeed")
	require.True(t, issueResult.Success, "Issue should be successful")
	require.NotNil(t, issueResult.Certificate, "Certificate should be present")

	// Retrieve PEM data for the revoked certificate verification test
	certPEM := issueResult.Certificate.PEM
	if len(certPEM) == 0 {
		getResult, getErr := cmd.GetCertificate(testCtx, GetCertificateOptions{
			Serial:     issueResult.Certificate.Serial,
			IncludePEM: true,
		})
		if getErr == nil && getResult.Certificate != nil {
			certPEM = getResult.Certificate.PEM
		}
	}

	t.Run("RevokeCertificate", func(t *testing.T) {
		opts := RevokeCertificateOptions{
			Serial:     issueResult.Certificate.Serial,
			Reason:     RevocationReasonSuperseded,
			DeleteKeys: true,
		}

		result, err := cmd.RevokeCertificate(testCtx, opts)
		require.NoError(t, err, "Revoke certificate should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Revoke should be successful")
		assert.Equal(t, CertificateStatusRevoked, result.Status, "Status should be revoked")
	})

	t.Run("VerifyRevokedCertificate", func(t *testing.T) {
		if len(certPEM) == 0 {
			t.Fatalf("Setup: no PEM from IssueCertificate or GetCertificate(IncludePEM) for serial %s; revocation verification needs the issued certificate", issueResult.Certificate.Serial)
		}

		opts := VerifyCertificateOptions{
			Serial:         issueResult.Certificate.Serial,
			CertificatePEM: certPEM,
			CheckCRL:       true,
		}

		result, err := cmd.VerifyCertificate(testCtx, opts)
		require.NoError(t, err, "Verify revoked certificate should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.False(t, result.Valid, "Revoked certificate should not be valid")
		assert.True(t, result.Revoked, "Certificate should be marked as revoked")
	})
}

// =============================================================================
// CRL Tests
// =============================================================================

func testCRL(t *testing.T, ctx context.Context, cmd CACommands) {
	testCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	t.Run("GetCRL", func(t *testing.T) {
		opts := GetCRLOptions{
			IncludeEntries: true,
		}

		result, err := cmd.GetCRL(testCtx, opts)
		surface.RequireImplemented(t, err)
		require.NoError(t, err, "Get CRL should succeed")
		require.NotNil(t, result, "Result should not be nil")

		// CRL should have valid timestamps
		assert.False(t, result.ThisUpdate.IsZero(), "ThisUpdate should be set")
		assert.False(t, result.NextUpdate.IsZero(), "NextUpdate should be set")
		assert.True(t, result.NextUpdate.After(result.ThisUpdate), "NextUpdate should be after ThisUpdate")
	})

	t.Run("GenerateCRL", func(t *testing.T) {
		result, err := cmd.GenerateCRL(testCtx)
		if err != nil {
			require.Fail(t, "Generate CRL failed", err.Error())
		}

		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Generate CRL should be successful")
	})
}

// =============================================================================
// Export Bundle Tests
// =============================================================================

func testExportBundle(t *testing.T, ctx context.Context, cmd CACommands) {
	testCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	t.Run("ExportCABundle", func(t *testing.T) {
		result, err := cmd.ExportBundle(testCtx, "")
		surface.RequireImplemented(t, err)
		require.NoError(t, err, "Export bundle should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Export should be successful")
		assert.Greater(t, result.CertCount, int32(0), "Should have at least one certificate")
	})

	t.Run("ExportCABundleToFile", func(t *testing.T) {
		tmpFile := fmt.Sprintf("/tmp/ca-bundle-test-%d.pem", time.Now().UnixNano())

		result, err := cmd.ExportBundle(testCtx, tmpFile)
		require.NoError(t, err, "Export bundle to file should succeed")
		require.NotNil(t, result, "Result should not be nil")
		assert.True(t, result.Success, "Export should be successful")
		assert.Equal(t, tmpFile, result.FilePath, "File path should match")
		assert.Greater(t, result.Size, int64(0), "File size should be positive")
	})
}

// =============================================================================
// CA Lifecycle Tests
// =============================================================================

// Operations of the CA lifecycle, as an adapter names one its transport has no
// surface for.
const (
	opCAInit         = "CA init"
	opTrustInstall   = "install CA certificates"
	opTrustUninstall = "uninstall CA certificates"
)

// caLifecycleGaps are the transports that carry no CA lifecycle operation, with
// the reason. Every other adapter reaches platformd as an operator: root on the
// Unix socket (Unix, CLI) or the harness admin client certificate (gRPC, REST).
var caLifecycleGaps = map[string]string{
	"QUIC": "the QUIC protocol has no opcode for CA init or trust install",
	"MCP":  "the MCP server has no tool for CA init or trust install",
}

// requireDeclaredGap requires that err is the adapter's typed declaration that
// its transport has no surface for operation.
func requireDeclaredGap(t *testing.T, cmd CACommands, operation string, err error) {
	t.Helper()

	var gap surface.ErrNoSurface
	require.ErrorAs(t, err, &gap, "%s must declare that it has no surface for %q", cmd.Name(), operation)
	assert.Equal(t, cmd.Name(), gap.Transport, "declared transport")
	assert.Equal(t, operation, gap.Operation, "declared operation")
	t.Logf("MISSING: %s %s: %s", cmd.Name(), operation, caLifecycleGaps[cmd.Name()])
}

// requireFailedPrecondition requires that err is platformd's FailedPrecondition
// refusal as cmd's transport reports it: the gRPC code, HTTP 409 on REST, and
// exit status 1 of platformctl, which prints no code.
func requireFailedPrecondition(t *testing.T, cmd CACommands, err error) {
	t.Helper()

	require.Error(t, err, "platformd must refuse the call")
	switch cmd.Name() {
	case "REST":
		var refused ErrRESTRequestFailed
		require.ErrorAs(t, err, &refused)
		require.Equal(t, http.StatusConflict, refused.StatusCode, "REST refusal: %v", err)
	case "CLI":
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit, "platformctl must run and exit with a failure")
		require.Equal(t, 1, exit.ExitCode(), "platformctl refusal: %v", err)
	default:
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "refusal: %v", err)
	}
}

// caCertificates reads the CA's root and intermediate certificate from the CA
// bundle platformd serves.
func caCertificates(t *testing.T, ctx context.Context, cmd CACommands) (root, intermediate *x509.Certificate) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "ca-bundle.pem")
	_, err := cmd.ExportBundle(ctx, path)
	require.NoError(t, err, "Export bundle should succeed")
	rest, err := os.ReadFile(path)
	require.NoError(t, err)

	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		if bytes.Equal(cert.RawSubject, cert.RawIssuer) {
			require.Nil(t, root, "The CA bundle must hold one root")
			root = cert
			continue
		}
		require.Nil(t, intermediate, "The CA bundle must hold one intermediate")
		intermediate = cert
	}
	require.NotNil(t, root, "The CA bundle must hold the root")
	require.NotNil(t, intermediate, "The CA bundle must hold the intermediate")
	return root, intermediate
}

// requireSameCA requires that the CA still serves root and intermediate.
func requireSameCA(t *testing.T, ctx context.Context, cmd CACommands, root, intermediate *x509.Certificate) {
	t.Helper()

	gotRoot, gotIntermediate := caCertificates(t, ctx, cmd)
	require.True(t, root.Equal(gotRoot), "The root certificate must not change")
	require.True(t, intermediate.Equal(gotIntermediate), "The intermediate certificate must not change")
}

// testCAInit runs init on the harness CA, which platformd initialised at
// start-up: plain init answers with the CA as it is, and force is refused.
func testCAInit(t *testing.T, ctx context.Context, cmd CACommands) {
	testCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	if _, gap := caLifecycleGaps[cmd.Name()]; gap {
		_, err := cmd.Init(testCtx, InitOptions{})
		requireDeclaredGap(t, cmd, opCAInit, err)
		return
	}

	t.Run("AnswersAlreadyInitialised", func(t *testing.T) {
		root, intermediate := caCertificates(t, testCtx, cmd)

		result, err := cmd.Init(testCtx, InitOptions{})
		require.NoError(t, err, "Init on an initialised CA should succeed")
		require.NotNil(t, result)
		assert.True(t, result.Success, "Init should be successful")
		assert.True(t, result.IsInitialized, "The answer should report an initialised CA")
		// platformctl prints the CA info only, not the status message.
		if cmd.Name() != "CLI" {
			assert.Equal(t, "CA already initialised", result.Message)
		}

		requireSameCA(t, testCtx, cmd, root, intermediate)
	})

	t.Run("RefusesForceOnAnInitialisedCA", func(t *testing.T) {
		root, intermediate := caCertificates(t, testCtx, cmd)
		before, err := cmd.Info(testCtx)
		require.NoError(t, err)
		require.NotNil(t, before.RootCertificate)

		_, err = cmd.Init(testCtx, InitOptions{Force: true})
		requireFailedPrecondition(t, cmd, err)
		require.ErrorContains(t, err, "re-initialising an existing CA is not supported")

		after, err := cmd.Info(testCtx)
		require.NoError(t, err)
		require.NotNil(t, after.RootCertificate)
		assert.Equal(t, before.RootCertificate.Serial, after.RootCertificate.Serial, "A refused init must leave the root in place")
		requireSameCA(t, testCtx, cmd, root, intermediate)
	})
}

// daemonTrustPath is where platformd installs the CA's root certificate
// (defaultCATrustInstallPath in pkg/api/daemon), and
// daemonIntermediateTrustPath where it installs the intermediate, one
// certificate per file. The suite runs as root in the daemon's container, so
// it reads both files directly.
const (
	daemonTrustPath             = "/usr/local/share/ca-certificates/trusted-platform-ca.crt"
	daemonIntermediateTrustPath = "/usr/local/share/ca-certificates/trusted-platform-ca-intermediate-1.crt"
)

// requireTrustFile requires that path holds exactly cert as one PEM block, and
// returns its file information.
func requireTrustFile(t *testing.T, path string, cert *x509.Certificate) os.FileInfo {
	t.Helper()

	got, err := os.ReadFile(path)
	require.NoError(t, err, "The daemon must have written %s", path)
	want := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	require.Equal(t, string(want), string(got), "%s must hold the certificate %q of the CA", path, cert.Subject.CommonName)
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info
}

// requireNoTrustFiles requires that neither trust file of the CA exists.
func requireNoTrustFiles(t *testing.T) {
	t.Helper()

	for _, path := range []string{daemonTrustPath, daemonIntermediateTrustPath} {
		_, err := os.Lstat(path)
		require.ErrorIs(t, err, fs.ErrNotExist, "%s must not exist", path)
	}
}

// testCATrustInstallUninstall installs the CA into the daemon's system trust
// path and removes it again, repeating each step to check it is idempotent,
// and checks the installed files against the CA's own certificates.
func testCATrustInstallUninstall(t *testing.T, ctx context.Context, cmd CACommands) {
	testCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	if _, gap := caLifecycleGaps[cmd.Name()]; gap {
		_, err := cmd.InstallCACertificates(testCtx)
		requireDeclaredGap(t, cmd, opTrustInstall, err)
		_, err = cmd.UninstallCACertificates(testCtx)
		requireDeclaredGap(t, cmd, opTrustUninstall, err)
		return
	}

	t.Cleanup(func() {
		// testCtx is already cancelled when cleanups run.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_, err := cmd.UninstallCACertificates(cleanupCtx)
		assert.NoError(t, err, "Cleanup should leave no CA certificate in the trust path")
	})

	root, intermediate := caCertificates(t, testCtx, cmd)

	// Start-up may have installed the bundle: begin with nothing installed.
	_, err := cmd.UninstallCACertificates(testCtx)
	require.NoError(t, err, "Clearing the trust path should succeed")
	requireNoTrustFiles(t)

	installed, err := cmd.InstallCACertificates(testCtx)
	require.NoError(t, err, "Install should succeed")
	require.NotNil(t, installed)
	assert.True(t, installed.Success)
	assert.Equal(t, int32(2), installed.CertificatesInstalled, "Install should report the root and the intermediate")
	assert.Equal(t, daemonTrustPath, installed.InstallPath)
	rootFile := requireTrustFile(t, daemonTrustPath, root)
	intermediateFile := requireTrustFile(t, daemonIntermediateTrustPath, intermediate)

	again, err := cmd.InstallCACertificates(testCtx)
	require.NoError(t, err, "A second install should succeed")
	require.NotNil(t, again)
	assert.Equal(t, "CA certificates already installed", again.Message)
	assert.Zero(t, again.CertificatesInstalled, "A second install should write nothing")
	assert.Equal(t, daemonTrustPath, again.InstallPath)
	assert.Equal(t, rootFile.ModTime(), requireTrustFile(t, daemonTrustPath, root).ModTime(), "A second install must not rewrite the root file")
	assert.Equal(t, intermediateFile.ModTime(), requireTrustFile(t, daemonIntermediateTrustPath, intermediate).ModTime(), "A second install must not rewrite the intermediate file")

	removed, err := cmd.UninstallCACertificates(testCtx)
	require.NoError(t, err, "Uninstall should succeed")
	require.NotNil(t, removed)
	assert.True(t, removed.Success)
	assert.Equal(t, installed.CertificatesInstalled, removed.CertificatesRemoved, "Uninstall should remove what install wrote")
	requireNoTrustFiles(t)

	nothing, err := cmd.UninstallCACertificates(testCtx)
	require.NoError(t, err, "A second uninstall should succeed")
	require.NotNil(t, nothing)
	assert.Equal(t, "nothing installed", nothing.Message)
	assert.Zero(t, nothing.CertificatesRemoved, "A second uninstall should remove nothing")

	// A file at the trust path that the CA did not write is not the daemon's
	// to remove. The intermediate alone at the root's path is such a file.
	foreign := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate.Raw})
	require.NoError(t, os.WriteFile(daemonTrustPath, foreign, 0o644))
	// Registered after the uninstall cleanup, so it runs before it.
	t.Cleanup(func() {
		if err := os.Remove(daemonTrustPath); err != nil {
			assert.ErrorIs(t, err, fs.ErrNotExist)
		}
	})
	_, err = cmd.UninstallCACertificates(testCtx)
	requireFailedPrecondition(t, cmd, err)
	kept, err := os.ReadFile(daemonTrustPath)
	require.NoError(t, err, "A refused uninstall must leave the file")
	assert.Equal(t, string(foreign), string(kept), "A refused uninstall must leave the file as it was")
}
