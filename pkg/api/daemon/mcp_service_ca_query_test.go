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
// CAInfo Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CAInfo_SuccessCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CAInfo(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.GetCAInfoResponse)
	if !ok {
		t.Fatalf("expected *platformv1.GetCAInfoResponse, got %T", result)
	}

	if resp.CaInfo == nil {
		t.Fatal("expected non-nil CaInfo")
	}

	if !resp.CaInfo.IsInitialized {
		t.Error("expected IsInitialized to be true")
	}

	if resp.CaInfo.CommonName != "Test CA" {
		t.Errorf("expected CommonName 'Test CA', got %q", resp.CaInfo.CommonName)
	}
}

func TestMCPServiceProvider_CAInfo_UninitializedCACoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	mockCA.initialized = false
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CAInfo(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.GetCAInfoResponse)
	if !ok {
		t.Fatalf("expected *platformv1.GetCAInfoResponse, got %T", result)
	}

	if resp.CaInfo.IsInitialized {
		t.Error("expected IsInitialized to be false")
	}
}

// =============================================================================
// CAGet Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CAGet_SuccessRootCertCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(mockCA.rootCert.SerialNumber.Bytes())

	result, err := provider.CAGet(ctx, serial, true, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.GetCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.GetCertificateResponse, got %T", result)
	}

	if resp.Certificate == nil {
		t.Error("expected certificate in response")
	}
}

func TestMCPServiceProvider_CAGet_SuccessIntermediateCertCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(mockCA.intermCert.SerialNumber.Bytes())

	result, err := provider.CAGet(ctx, serial, false, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.GetCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.GetCertificateResponse, got %T", result)
	}

	if resp.Certificate == nil {
		t.Error("expected certificate in response")
	}
}

func TestMCPServiceProvider_CAGet_SuccessStoredCertCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()

	// Issue and store a certificate
	cert := generateTestCertificateForMCPCoverage("stored.example.com", false, mockCA.intermCert, mockCA.privateKey)
	mockCA.certStore.StoreCertificate(cert)

	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	serial := hex.EncodeToString(cert.SerialNumber.Bytes())

	result, err := provider.CAGet(ctx, serial, true, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.GetCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.GetCertificateResponse, got %T", result)
	}

	if resp.Certificate == nil {
		t.Error("expected certificate in response")
	}
}

func TestMCPServiceProvider_CAGet_NotFoundCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	_, err := provider.CAGet(ctx, "nonexistent-serial", true, false)
	if err == nil {
		t.Fatal("expected error for nonexistent certificate")
	}
}

// =============================================================================
// CAList Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CAList_SuccessCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CAList(ctx, &platformv1.ListCertificatesRequest{Pagination: &platformv1.PaginationRequest{PageSize: 50}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.ListCertificatesResponse)
	if !ok {
		t.Fatalf("expected *platformv1.ListCertificatesResponse, got %T", result)
	}

	// Should include root and intermediate certificates
	if len(resp.Certificates) < 2 {
		t.Errorf("expected at least 2 certificates (root + intermediate), got %d", len(resp.Certificates))
	}

	if resp.Pagination == nil {
		t.Error("expected pagination info")
	}
}

func TestMCPServiceProvider_CAList_WithDefaultPageSizeCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CAList(ctx, &platformv1.ListCertificatesRequest{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.ListCertificatesResponse)
	if !ok {
		t.Fatalf("expected *platformv1.ListCertificatesResponse, got %T", result)
	}

	if resp.Pagination.PageSize != 50 {
		t.Errorf("expected default page size 50, got %d", resp.Pagination.PageSize)
	}
}

func TestMCPServiceProvider_CAList_WithCustomPageSizeCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CAList(ctx, &platformv1.ListCertificatesRequest{Pagination: &platformv1.PaginationRequest{PageSize: 10}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.ListCertificatesResponse)
	if !ok {
		t.Fatalf("expected *platformv1.ListCertificatesResponse, got %T", result)
	}

	if resp.Pagination.PageSize != 10 {
		t.Errorf("expected page size 10, got %d", resp.Pagination.PageSize)
	}
}

// =============================================================================
// CAVerify Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CAVerify_SuccessDERCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	// Create a certificate to verify
	cert := generateTestCertificateForMCPCoverage("verify.example.com", false, mockCA.rootCert, mockCA.privateKey)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CAVerify(ctx, "", cert.Raw, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.VerifyCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.VerifyCertificateResponse, got %T", result)
	}

	if !resp.Valid {
		t.Error("expected valid certificate")
	}
}

func TestMCPServiceProvider_CAVerify_WithRevocationCheckCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	cert := generateTestCertificateForMCPCoverage("verify-revocation.example.com", false, mockCA.rootCert, mockCA.privateKey)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CAVerify(ctx, "", cert.Raw, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.VerifyCertificateResponse)
	if !ok {
		t.Fatalf("expected *platformv1.VerifyCertificateResponse, got %T", result)
	}

	_ = resp // Response structure validation
}

// =============================================================================
// CACRL Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CACRL_SuccessCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CACRL(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.GetCRLResponse)
	if !ok {
		t.Fatalf("expected *platformv1.GetCRLResponse, got %T", result)
	}

	if resp.Crl == nil || len(resp.Crl.Data) == 0 {
		t.Error("expected CRL data in response")
	}
}

func TestMCPServiceProvider_CACRL_ErrorCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	mockCA.generateCRLErr = errors.New("CRL generation failed")
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	_, err := provider.CACRL(ctx)
	if err == nil {
		t.Fatal("expected error from CA service")
	}
}

// =============================================================================
// CABundle Tests - Success Paths
// =============================================================================

func TestMCPServiceProvider_CABundle_SuccessCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	result, err := provider.CABundle(ctx, "software", "RSA")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	resp, ok := result.(*platformv1.GetCABundleResponse)
	if !ok {
		t.Fatalf("expected *platformv1.GetCABundleResponse, got %T", result)
	}

	if resp.Bundle == nil || len(resp.Bundle.Pem) == 0 {
		t.Error("expected bundle PEM in response")
	}
}

func TestMCPServiceProvider_CABundle_ErrorCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	mockCA.bundleErr = errors.New("bundle error")
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	_, err := provider.CABundle(ctx, "software", "RSA")
	if err == nil {
		t.Fatal("expected error from CA service")
	}
}

func TestMCPServiceProvider_CABundle_VariousStoreTypesCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	storeTypes := []string{"software", "tpm", "hsm", "pkcs11", ""}
	algorithms := []string{"RSA", "ECC", "ED25519", ""}

	for _, storeType := range storeTypes {
		for _, algorithm := range algorithms {
			t.Run(storeType+"_"+algorithm, func(t *testing.T) {
				result, err := provider.CABundle(ctx, storeType, algorithm)
				if err != nil {
					t.Fatalf("unexpected error for storeType=%q algorithm=%q: %v", storeType, algorithm, err)
				}

				resp, ok := result.(*platformv1.GetCABundleResponse)
				if !ok {
					t.Fatalf("expected *platformv1.GetCABundleResponse, got %T", result)
				}

				if resp.Bundle == nil || len(resp.Bundle.Pem) == 0 {
					t.Error("expected bundle PEM in response")
				}
			})
		}
	}
}

// =============================================================================
// Nil Service Tests (ensure error paths still work)
// =============================================================================

func TestMCPServiceProvider_CA_NilServiceCoverage(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		Logger: slog.Default(),
	})

	tests := []struct {
		name string
		fn   func() error
	}{
		{"CAInfo", func() error {
			_, err := provider.CAInfo(ctx)
			return err
		}},
		{"CAIssue", func() error {
			_, err := provider.CAIssue(ctx, &mcp.CAIssueRequest{CommonName: "test"})
			return err
		}},
		{"CAGet", func() error {
			_, err := provider.CAGet(ctx, "serial", true, false)
			return err
		}},
		{"CAList", func() error {
			_, err := provider.CAList(ctx, &platformv1.ListCertificatesRequest{Pagination: &platformv1.PaginationRequest{PageSize: 10}})
			return err
		}},
		{"CARevoke", func() error {
			_, err := provider.CARevoke(ctx, "serial", 1, false)
			return err
		}},
		{"CARenew", func() error {
			_, err := provider.CARenew(ctx, "serial", 365, true)
			return err
		}},
		{"CAVerify", func() error {
			_, err := provider.CAVerify(ctx, "pem", nil, false)
			return err
		}},
		{"CACRL", func() error {
			_, err := provider.CACRL(ctx)
			return err
		}},
		{"CABundle", func() error {
			_, err := provider.CABundle(ctx, "software", "RSA")
			return err
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.fn()
			if err == nil {
				t.Fatalf("%s: expected error for nil CA service", tt.name)
			}

			svcErr, ok := err.(ErrServiceNotAvailable)
			if !ok {
				t.Fatalf("%s: expected ErrServiceNotAvailable, got %T: %v", tt.name, err, err)
			}
			if svcErr.Service != "ca" {
				t.Errorf("%s: expected service='ca', got %q", tt.name, svcErr.Service)
			}
		})
	}
}

// =============================================================================
// Timestamp Verification Tests
// =============================================================================

func TestMCPServiceProvider_CA_TimestampsPresentCoverage(t *testing.T) {
	ctx := context.Background()
	mockCA := newMockCAForMCPCoverage()
	caService := createCAGRPCServiceForMCPCoverage(mockCA)

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: caService,
		Logger:    slog.Default(),
	})

	// Test CAInfo timestamp
	t.Run("CAInfo", func(t *testing.T) {
		result, err := provider.CAInfo(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		resp := result.(*platformv1.GetCAInfoResponse)
		if resp.Timestamp == nil {
			t.Error("expected timestamp in CAInfo response")
		}
	})

	// Test CAIssue timestamp
	t.Run("CAIssue", func(t *testing.T) {
		result, err := provider.CAIssue(ctx, &mcp.CAIssueRequest{
			CommonName: "timestamp-test.example.com",
			ValidDays:  365,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		resp := result.(*platformv1.IssueCertificateResponse)
		if resp.Timestamp == nil {
			t.Error("expected timestamp in CAIssue response")
		}
	})

	// Test CAList timestamp
	t.Run("CAList", func(t *testing.T) {
		result, err := provider.CAList(ctx, &platformv1.ListCertificatesRequest{Pagination: &platformv1.PaginationRequest{PageSize: 10}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		resp := result.(*platformv1.ListCertificatesResponse)
		if resp.Timestamp == nil {
			t.Error("expected timestamp in CAList response")
		}
	})

	// Test CACRL timestamp
	t.Run("CACRL", func(t *testing.T) {
		result, err := provider.CACRL(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		resp := result.(*platformv1.GetCRLResponse)
		if resp.Timestamp == nil {
			t.Error("expected timestamp in CACRL response")
		}
	})

	// Test CABundle timestamp
	t.Run("CABundle", func(t *testing.T) {
		result, err := provider.CABundle(ctx, "software", "RSA")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		resp := result.(*platformv1.GetCABundleResponse)
		if resp.Timestamp == nil {
			t.Error("expected timestamp in CABundle response")
		}
	})
}
