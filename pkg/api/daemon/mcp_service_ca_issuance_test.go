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
	"encoding/hex"
	"errors"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// =============================================================================
// CAIssue Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CAIssue_SuccessCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	req := &mcp.CAIssueRequest{
		CommonName:   "test.example.com",
		Organization: "Test Org",
		Country:      "US",
		ValidDays:    365,
		Algorithm:    "ECDSA-P256",
		StoreType:    "software",
	}

	result, err := provider.CAIssue(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.IssueCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.IssueCertificateResponse, got %T", result)
	}

	if resp.Status == nil || !resp.Status.Success {
		t.Error("expected successful status")
	}

	if resp.Certificate == nil {
		t.Error("expected certificate in response")
	}

	// Verify the certificate was stored in the mock
	if len(mockCA.issuedCerts) != 1 {
		t.Errorf("expected 1 issued cert, got %d", len(mockCA.issuedCerts))
	}
}

func TestMCPServiceProvider_CAIssue_WithSANsCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	req := &mcp.CAIssueRequest{
		CommonName:     "test.example.com",
		DNSNames:       []string{"www.example.com", "api.example.com"},
		IPAddresses:    []string{"192.0.2.1"},
		EmailAddresses: []string{"admin@example.com"},
		URIs:           []string{"spiffe://cluster.local/ns/default/sa/myservice"},
		ValidDays:      365,
	}

	result, err := provider.CAIssue(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.IssueCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.IssueCertificateResponse, got %T", result)
	}

	if resp.Status == nil || !resp.Status.Success {
		t.Error("expected successful status")
	}
}

func TestMCPServiceProvider_CAIssue_CACertificateCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	req := &mcp.CAIssueRequest{
		CommonName:   "Intermediate CA",
		Organization: "Test Org",
		IsCA:         true,
		MaxPathLen:   1,
		KeyUsage:     []string{"certSign", "crlSign"},
		ValidDays:    3650,
	}

	result, err := provider.CAIssue(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.IssueCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.IssueCertificateResponse, got %T", result)
	}

	if resp.Status == nil || !resp.Status.Success {
		t.Error("expected successful status")
	}
}

func TestMCPServiceProvider_CAIssue_ErrorCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	mockCA.issueCertErr = errors.New("failed to issue certificate")
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	req := &mcp.CAIssueRequest{
		CommonName: "test.example.com",
		ValidDays:  365,
	}

	_, err := provider.CAIssue(ctx, req)
	if err == nil {
		t.Fatal("expected error from CA service")
	}
}

// A key algorithm the CA does not issue is refused before the CA is asked,
// as the gRPC service refuses an unknown enum; it is never issued as the
// default (#691).
func TestMCPServiceProvider_CAIssue_RefusesAnUnknownKeyAlgorithm(t *testing.T) {
	mockCA := newMockCAForMCPCoverage()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: createCAGRPCServiceForMCPCoverage(mockCA),
		Logger:    slog.Default(),
	})

	_, err := provider.CAIssue(context.Background(), &mcp.CAIssueRequest{
		CommonName: "test.example.com",
		Algorithm:  "DSA",
	})

	var invalid ErrCAInvalidKeyAlgorithm
	if !errors.As(err, &invalid) || invalid.Algorithm != "DSA" {
		t.Fatalf("CAIssue() error = %v, want ErrCAInvalidKeyAlgorithm{DSA}", err)
	}
	if len(mockCA.issuedCerts) != 0 {
		t.Fatalf("CA issued %d certificates, want 0", len(mockCA.issuedCerts))
	}
}

// An empty algorithm leaves the CA's default, as an unset enum does on gRPC.
func TestParsePlatformKeyAlgorithm_EmptyLeavesTheDefault(t *testing.T) {
	got, err := parsePlatformKeyAlgorithm("")
	if err != nil || got != platformv1.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED {
		t.Fatalf("parsePlatformKeyAlgorithm(\"\") = %v, %v; want UNSPECIFIED, nil", got, err)
	}
	got, err = parsePlatformKeyAlgorithm("ECDSA-P384")
	if err != nil || got != platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P384 {
		t.Fatalf("parsePlatformKeyAlgorithm(ECDSA-P384) = %v, %v; want ECDSA_P384, nil", got, err)
	}
}

// =============================================================================
// CARevoke Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CARevoke_SuccessCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()

	// Issue and store a certificate to revoke
	cert := generateTestCertificateForMCPCoverage("revoke.example.com", false, mockCA.intermCert, mockCA.privateKey)
	mockCA.certStore.StoreCertificate(cert)

	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(cert.SerialNumber.Bytes())

	result, err := provider.CARevoke(ctx, serial, 1, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.RevokeCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.RevokeCertificateResponse, got %T", result)
	}

	if resp.Status == nil || !resp.Status.Success {
		t.Error("expected successful status")
	}

	if resp.CertificateStatus != platformv1.CertificateStatus_CERTIFICATE_STATUS_REVOKED {
		t.Errorf("expected REVOKED status, got %v", resp.CertificateStatus)
	}

	// Verify the certificate was revoked in the mock
	if len(mockCA.revokedCerts) != 1 {
		t.Errorf("expected 1 revoked cert, got %d", len(mockCA.revokedCerts))
	}
}

func TestMCPServiceProvider_CARevoke_WithDeleteKeysCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()

	cert := generateTestCertificateForMCPCoverage("revoke-with-keys.example.com", false, mockCA.intermCert, mockCA.privateKey)
	mockCA.certStore.StoreCertificate(cert)

	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(cert.SerialNumber.Bytes())

	result, err := provider.CARevoke(ctx, serial, 2, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.RevokeCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.RevokeCertificateResponse, got %T", result)
	}

	if resp.Status == nil || !resp.Status.Success {
		t.Error("expected successful status")
	}
}

func TestMCPServiceProvider_CARevoke_ErrorCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	mockCA.revokeErr = errors.New("revocation failed")

	cert := generateTestCertificateForMCPCoverage("revoke-error.example.com", false, mockCA.intermCert, mockCA.privateKey)
	mockCA.certStore.StoreCertificate(cert)

	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(cert.SerialNumber.Bytes())

	_, err := provider.CARevoke(ctx, serial, 1, false)
	if err == nil {
		t.Fatal("expected error from CA service")
	}
}

func TestMCPServiceProvider_CARevoke_NotFoundCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	_, err := provider.CARevoke(ctx, "nonexistent-serial", 1, false)
	if err == nil {
		t.Fatal("expected error for nonexistent certificate")
	}
}

// =============================================================================
// CARenew Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CARenew_SuccessCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()

	// Issue and store a certificate to renew
	cert := generateTestCertificateForMCPCoverage("renew.example.com", false, mockCA.intermCert, mockCA.privateKey)
	mockCA.certStore.StoreCertificate(cert)

	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(cert.SerialNumber.Bytes())

	result, err := provider.CARenew(ctx, serial, 365, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.RenewCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.RenewCertificateResponse, got %T", result)
	}

	if resp.Status == nil || !resp.Status.Success {
		t.Error("expected successful status")
	}

	if resp.NewCertificate == nil {
		t.Error("expected new certificate in response")
	}
}

func TestMCPServiceProvider_CARenew_NotFoundCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	_, err := provider.CARenew(ctx, "nonexistent-serial", 365, true)
	if err == nil {
		t.Fatal("expected error for nonexistent certificate")
	}
}

func TestMCPServiceProvider_CARenew_ErrorCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	mockCA.issueCertErr = errors.New("failed to renew certificate")

	cert := generateTestCertificateForMCPCoverage("renew-error.example.com", false, mockCA.intermCert, mockCA.privateKey)
	mockCA.certStore.StoreCertificate(cert)

	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(cert.SerialNumber.Bytes())

	_, err := provider.CARenew(ctx, serial, 365, false)
	if err == nil {
		t.Fatal("expected error from CA service")
	}
}

// =============================================================================
// Edge Case Tests
// =============================================================================

func TestMCPServiceProvider_CAIssue_AllAlgorithmsCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	algorithms := []string{
		"RSA",
		"RSA2048",
		"RSA-2048",
		"RSA3072",
		"RSA-3072",
		"RSA4096",
		"RSA-4096",
		"ECDSA",
		"EC",
		"ECDSA-P256",
		"P256",
		"ECDSA-P384",
		"P384",
		"ECDSA-P521",
		"P521",
		"ED25519",
	}

	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			req := &mcp.CAIssueRequest{
				CommonName: "test-" + alg + ".example.com",
				Algorithm:  alg,
				ValidDays:  365,
			}

			result, err := provider.CAIssue(ctx, req)
			if err != nil {
				t.Fatalf("unexpected error for algorithm %s: %v", alg, err)
			}

			resp, ok := result.(*platformv1.IssueCertificateResponse)
			if !ok {
				t.Fatalf("expected *platformv1.IssueCertificateResponse, got %T", result)
			}

			if resp.Status == nil || !resp.Status.Success {
				t.Errorf("expected successful status for algorithm %s", alg)
			}
		})
	}
}

func TestMCPServiceProvider_CARevoke_MultipleReasonsCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	reasons := []int{0, 1, 2, 3, 4, 5, 6}

	for _, reason := range reasons {
		t.Run("reason_"+string(rune('0'+reason)), func(t *testing.T) {
			// Create a new certificate for each test
			cert := generateTestCertificateForMCPCoverage("revoke-reason.example.com", false, mockCA.intermCert, mockCA.privateKey)
			mockCA.certStore.StoreCertificate(cert)
			serial := hex.EncodeToString(cert.SerialNumber.Bytes())

			result, err := provider.CARevoke(ctx, serial, reason, false)
			if err != nil {
				t.Fatalf("unexpected error for reason %d: %v", reason, err)
			}

			resp, ok := result.(*platformv1.RevokeCertificateResponse)
			if !ok {
				t.Fatalf("expected *platformv1.RevokeCertificateResponse, got %T", result)
			}

			if resp.Status == nil || !resp.Status.Success {
				t.Errorf("expected successful status for reason %d", reason)
			}
		})
	}
}

func TestMCPServiceProvider_CARenew_VariousValidityPeriodsCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	validityDays := []int{30, 90, 180, 365, 730, 1095}

	for _, days := range validityDays {
		t.Run("days_"+string(rune('0'+days/100))+string(rune('0'+(days%100)/10))+string(rune('0'+days%10)), func(t *testing.T) {
			// Create a new certificate for each test
			cert := generateTestCertificateForMCPCoverage("renew-validity.example.com", false, mockCA.intermCert, mockCA.privateKey)
			mockCA.certStore.StoreCertificate(cert)
			serial := hex.EncodeToString(cert.SerialNumber.Bytes())

			result, err := provider.CARenew(ctx, serial, days, true)
			if err != nil {
				t.Fatalf("unexpected error for %d days: %v", days, err)
			}

			resp, ok := result.(*platformv1.RenewCertificateResponse)
			if !ok {
				t.Fatalf("expected *platformv1.RenewCertificateResponse, got %T", result)
			}

			if resp.Status == nil || !resp.Status.Success {
				t.Errorf("expected successful status for %d days", days)
			}
		})
	}
}
