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

package v1

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"log/slog"
	"math/big"
	"testing"
	"time"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
)

func TestNewSDNEnrollmentHookAdapter_CreatesValidAdapter(t *testing.T) {
	logger := slog.Default()

	// Create a minimal SDN enrollment hook
	// We can't easily instantiate it without full dependencies, but we can verify
	// the adapter function is created successfully
	var sdnHook *policy.SDNEnrollmentHook

	// This should not panic even with a nil hook
	adapter := NewSDNEnrollmentHookAdapter(sdnHook, logger)

	// Verify it returns a function
	if adapter == nil {
		t.Fatal("expected adapter to be non-nil")
	}
}

func TestEnrollmentHookProfileService_GetBySerial_NilHook(t *testing.T) {
	// Create a service with a nil hook
	service := NewEnrollmentHookProfileService(nil)

	ctx := context.Background()
	_, err := service.GetBySerial(ctx, "NON-EXISTENT")
	if err != device.ErrProfileServiceNotInitialized {
		t.Errorf("expected ErrProfileServiceNotInitialized, got %v", err)
	}
}

func TestEnrollmentHookProfileService_GetBySerial_EmptyHook(t *testing.T) {
	// Create an empty hook (with nil pendingActivations map)
	// The zero-value SDNEnrollmentHook has nil internal sync.Map which
	// will return false for any Load operation
	hook := &policy.SDNEnrollmentHook{}

	service := NewEnrollmentHookProfileService(hook)

	// With an empty hook, GetBySerial should return not found
	ctx := context.Background()
	_, err := service.GetBySerial(ctx, "TEST-SERIAL")
	if err != device.ErrProfileNotFoundBySerial {
		t.Errorf("expected ErrProfileNotFoundBySerial, got %v", err)
	}
}

func TestNewEnrollmentHookProfileService_ReturnsService(t *testing.T) {
	// Test that the constructor returns a valid service
	service := NewEnrollmentHookProfileService(nil)
	if service == nil {
		t.Fatal("expected service to be non-nil")
	}

	// Test with a zero-value hook
	hook := &policy.SDNEnrollmentHook{}
	service = NewEnrollmentHookProfileService(hook)
	if service == nil {
		t.Fatal("expected service to be non-nil with hook")
	}
}

// mockTLSARegistrar is a mock implementation of TLSARegistrar for testing.
type mockTLSARegistrar struct {
	addedRecords []*dnsentities.TLSARecord
	addedZones   []string
	addedCtxs    []context.Context
	shouldError  bool
}

func (m *mockTLSARegistrar) AddTLSARecord(ctx context.Context, zoneName string, record *dnsentities.TLSARecord) error {
	if m.shouldError {
		return errors.New("mock error: failed to add TLSA record")
	}
	m.addedRecords = append(m.addedRecords, record)
	m.addedZones = append(m.addedZones, zoneName)
	m.addedCtxs = append(m.addedCtxs, ctx)
	return nil
}

// createTestCertificate creates a test X.509 certificate for testing.
func createTestCertificate(commonName string, dnsNames []string) (*x509.Certificate, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}

	return x509.ParseCertificate(certDER)
}

func TestNewTLSAGenerationHook_CreatesValidHook(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{}
	daneConfig := &dns.DANEConfig{
		Enabled:             true,
		AutoGenerate:        true,
		DefaultPort:         443,
		DefaultTTL:          3600,
		DefaultUsage:        3,
		DefaultSelector:     1,
		DefaultMatchingType: 1,
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	if hook == nil {
		t.Fatal("expected hook to be non-nil")
	}
}

func TestNewTLSAGenerationHook_GeneratesTLSARecord(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{}
	daneConfig := &dns.DANEConfig{
		Enabled:             true,
		AutoGenerate:        true,
		DefaultPort:         443,
		DefaultTTL:          3600,
		DefaultUsage:        3,
		DefaultSelector:     1,
		DefaultMatchingType: 1,
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	// Create a test certificate
	cert, err := createTestCertificate("www.example.com", nil)
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	// Create hook context
	ctx := &trustedca.ACMEOrderFinalizeHookContext{
		Certificate: cert,
	}

	// Execute the hook
	err = hook(ctx)
	if err != nil {
		t.Fatalf("hook returned error: %v", err)
	}

	// Verify a TLSA record was added
	if len(dnsService.addedRecords) != 1 {
		t.Fatalf("expected 1 TLSA record, got %d", len(dnsService.addedRecords))
	}

	record := dnsService.addedRecords[0]

	// Verify record name
	expectedName := "_443._tcp.www.example.com."
	if record.Name != expectedName {
		t.Errorf("expected record name %s, got %s", expectedName, record.Name)
	}

	// Verify TLSA parameters
	if record.Usage != 3 {
		t.Errorf("expected usage 3, got %d", record.Usage)
	}
	if record.Selector != 1 {
		t.Errorf("expected selector 1, got %d", record.Selector)
	}
	if record.MatchingType != 1 {
		t.Errorf("expected matchingType 1, got %d", record.MatchingType)
	}
	if record.TTL != 3600 {
		t.Errorf("expected TTL 3600, got %d", record.TTL)
	}

	// Verify the hash is a valid hex-encoded SHA-256 hash (64 characters)
	if len(record.Data) != 64 {
		t.Errorf("expected hash length 64, got %d", len(record.Data))
	}

	// Verify zone name
	if len(dnsService.addedZones) != 1 || dnsService.addedZones[0] != zoneName {
		t.Errorf("expected zone %s, got %v", zoneName, dnsService.addedZones)
	}
}

func TestNewTLSAGenerationHook_UsesDNSNameAsFallback(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{}
	daneConfig := &dns.DANEConfig{
		Enabled:             true,
		AutoGenerate:        true,
		DefaultPort:         8443,
		DefaultTTL:          7200,
		DefaultUsage:        3,
		DefaultSelector:     1,
		DefaultMatchingType: 1,
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	// Create a test certificate with empty CN but with DNS SANs
	cert, err := createTestCertificate("", []string{"api.example.com", "www.example.com"})
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	ctx := &trustedca.ACMEOrderFinalizeHookContext{
		Certificate: cert,
	}

	err = hook(ctx)
	if err != nil {
		t.Fatalf("hook returned error: %v", err)
	}

	if len(dnsService.addedRecords) != 1 {
		t.Fatalf("expected 1 TLSA record, got %d", len(dnsService.addedRecords))
	}

	record := dnsService.addedRecords[0]

	// Should use the first DNS SAN
	expectedName := "_8443._tcp.api.example.com."
	if record.Name != expectedName {
		t.Errorf("expected record name %s, got %s", expectedName, record.Name)
	}

	// Verify custom port and TTL
	if record.TTL != 7200 {
		t.Errorf("expected TTL 7200, got %d", record.TTL)
	}
}

func TestNewTLSAGenerationHook_SkipsNilCertificate(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{}
	daneConfig := &dns.DANEConfig{
		Enabled:      true,
		AutoGenerate: true,
		DefaultPort:  443,
		DefaultTTL:   3600,
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	ctx := &trustedca.ACMEOrderFinalizeHookContext{
		Certificate: nil,
	}

	err := hook(ctx)
	if err != nil {
		t.Fatalf("hook returned error: %v", err)
	}

	// No records should be added
	if len(dnsService.addedRecords) != 0 {
		t.Errorf("expected 0 TLSA records, got %d", len(dnsService.addedRecords))
	}
}

func TestNewTLSAGenerationHook_SkipsNoHostname(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{}
	daneConfig := &dns.DANEConfig{
		Enabled:      true,
		AutoGenerate: true,
		DefaultPort:  443,
		DefaultTTL:   3600,
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	// Create a certificate with neither CN nor DNS SANs
	cert, err := createTestCertificate("", nil)
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	ctx := &trustedca.ACMEOrderFinalizeHookContext{
		Certificate: cert,
	}

	err = hook(ctx)
	if err != nil {
		t.Fatalf("hook returned error: %v", err)
	}

	// No records should be added
	if len(dnsService.addedRecords) != 0 {
		t.Errorf("expected 0 TLSA records, got %d", len(dnsService.addedRecords))
	}
}

func TestNewTLSAGenerationHook_HandlesAddError(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{shouldError: true}
	daneConfig := &dns.DANEConfig{
		Enabled:      true,
		AutoGenerate: true,
		DefaultPort:  443,
		DefaultTTL:   3600,
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	cert, err := createTestCertificate("www.example.com", nil)
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	ctx := &trustedca.ACMEOrderFinalizeHookContext{
		Certificate: cert,
	}

	// Hook should not return an error (it logs but doesn't fail certificate issuance)
	err = hook(ctx)
	if err != nil {
		t.Fatalf("hook should not return error even when AddTLSARecord fails: %v", err)
	}
}

func TestNewTLSAGenerationHook_UsesDefaultValues(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{}
	// Create config with zero values to test defaults
	daneConfig := &dns.DANEConfig{
		Enabled:      true,
		AutoGenerate: true,
		// DefaultPort, DefaultTTL, DefaultUsage, DefaultSelector, DefaultMatchingType are all 0
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	cert, err := createTestCertificate("www.example.com", nil)
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	ctx := &trustedca.ACMEOrderFinalizeHookContext{
		Certificate: cert,
	}

	err = hook(ctx)
	if err != nil {
		t.Fatalf("hook returned error: %v", err)
	}

	if len(dnsService.addedRecords) != 1 {
		t.Fatalf("expected 1 TLSA record, got %d", len(dnsService.addedRecords))
	}

	record := dnsService.addedRecords[0]

	// Verify defaults are applied
	expectedName := "_443._tcp.www.example.com." // default port 443
	if record.Name != expectedName {
		t.Errorf("expected record name %s, got %s", expectedName, record.Name)
	}
	if record.Usage != 3 { // default DANE-EE
		t.Errorf("expected usage 3, got %d", record.Usage)
	}
	if record.Selector != 1 { // default SPKI
		t.Errorf("expected selector 1, got %d", record.Selector)
	}
	if record.MatchingType != 1 { // default SHA-256
		t.Errorf("expected matchingType 1, got %d", record.MatchingType)
	}
	if record.TTL != 3600 { // default TTL
		t.Errorf("expected TTL 3600, got %d", record.TTL)
	}
}

func TestNewTLSAGenerationHook_CorrectSPKIHash(t *testing.T) {
	logger := slog.Default()
	dnsService := &mockTLSARegistrar{}
	daneConfig := &dns.DANEConfig{
		Enabled:             true,
		AutoGenerate:        true,
		DefaultPort:         443,
		DefaultTTL:          3600,
		DefaultUsage:        3,
		DefaultSelector:     1,
		DefaultMatchingType: 1,
	}
	zoneName := "example.com."

	hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{zoneName}, logger)

	cert, err := createTestCertificate("www.example.com", nil)
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	ctx := &trustedca.ACMEOrderFinalizeHookContext{
		Certificate: cert,
	}

	err = hook(ctx)
	if err != nil {
		t.Fatalf("hook returned error: %v", err)
	}

	if len(dnsService.addedRecords) != 1 {
		t.Fatalf("expected 1 TLSA record, got %d", len(dnsService.addedRecords))
	}

	record := dnsService.addedRecords[0]

	// Independently compute the expected SPKI hash
	spkiDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal SPKI: %v", err)
	}
	expectedHash := sha256.Sum256(spkiDER)
	expectedHashHex := hex.EncodeToString(expectedHash[:])

	if record.Data != expectedHashHex {
		t.Errorf("expected hash %s, got %s", expectedHashHex, record.Data)
	}
}

// expectedTLSAData computes RFC 6698 association data independently of the
// code under test: selector 0 is the whole certificate, 1 the SPKI; matching
// type 0 is the bytes themselves, 1 SHA-256, 2 SHA-512.
func expectedTLSAData(t *testing.T, cert *x509.Certificate, selector, matchingType uint8) string {
	t.Helper()
	var content []byte
	switch selector {
	case 0:
		content = cert.Raw
	case 1:
		content = cert.RawSubjectPublicKeyInfo
	default:
		t.Fatalf("unexpected selector %d", selector)
	}
	switch matchingType {
	case 0:
		return hex.EncodeToString(content)
	case 1:
		sum := sha256.Sum256(content)
		return hex.EncodeToString(sum[:])
	case 2:
		sum := sha512.Sum512(content)
		return hex.EncodeToString(sum[:])
	}
	t.Fatalf("unexpected matching type %d", matchingType)
	return ""
}

// TestNewTLSAGenerationHook_DataFollowsSelectorAndMatchingType proves the
// published record matches the certificate under the parameters it carries:
// a record that says SHA-512 holds a SHA-512 digest. Zero in the
// configuration means "unset" and takes the hook's default (selector 1,
// matching type 1), as before.
func TestNewTLSAGenerationHook_DataFollowsSelectorAndMatchingType(t *testing.T) {
	cert, err := createTestCertificate("www.example.com", nil)
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}
	for _, selector := range []uint8{0, 1} {
		for _, matchingType := range []uint8{0, 1, 2} {
			dnsService := &mockTLSARegistrar{}
			daneConfig := &dns.DANEConfig{
				Enabled:             true,
				AutoGenerate:        true,
				DefaultSelector:     selector,
				DefaultMatchingType: matchingType,
			}
			hook := NewTLSAGenerationHook(dnsService, daneConfig, []string{"example.com."}, slog.Default())
			if err := hook(&trustedca.ACMEOrderFinalizeHookContext{Certificate: cert}); err != nil {
				t.Fatalf("selector %d matching %d: hook returned error: %v", selector, matchingType, err)
			}
			if len(dnsService.addedRecords) != 1 {
				t.Fatalf("selector %d matching %d: expected 1 record, got %d",
					selector, matchingType, len(dnsService.addedRecords))
			}
			record := dnsService.addedRecords[0]
			wantSelector, wantMatching := selector, matchingType
			if wantSelector == 0 {
				wantSelector = 1
			}
			if wantMatching == 0 {
				wantMatching = 1
			}
			if record.Selector != wantSelector || record.MatchingType != wantMatching {
				t.Fatalf("selector %d matching %d: record carries %d/%d, want %d/%d",
					selector, matchingType, record.Selector, record.MatchingType, wantSelector, wantMatching)
			}
			want := expectedTLSAData(t, cert, record.Selector, record.MatchingType)
			if record.Data != want {
				t.Errorf("selector %d matching %d: data %s does not match the certificate (want %s)",
					selector, matchingType, record.Data, want)
			}
		}
	}
}

// TestNewTLSAGenerationHook_ZoneFollowsHostname proves the record goes to the
// configured zone the hostname falls under, not always the first zone, and
// that the hook passes the finalize request's context to the DNS service.
func TestNewTLSAGenerationHook_ZoneFollowsHostname(t *testing.T) {
	zones := []string{"internal.example.", "example.com."}
	cases := []struct {
		hostname string
		wantZone string
	}{
		{"www.example.com", "example.com."},
		{"node1.internal.example", "internal.example."},
		{"example.com", "example.com."},
	}
	type ctxKey struct{}
	for _, tc := range cases {
		dnsService := &mockTLSARegistrar{}
		hook := NewTLSAGenerationHook(dnsService, &dns.DANEConfig{Enabled: true, AutoGenerate: true}, zones, slog.Default())
		cert, err := createTestCertificate(tc.hostname, nil)
		if err != nil {
			t.Fatalf("failed to create test certificate: %v", err)
		}
		reqCtx := context.WithValue(context.Background(), ctxKey{}, tc.hostname)
		if err := hook(&trustedca.ACMEOrderFinalizeHookContext{Context: reqCtx, Certificate: cert}); err != nil {
			t.Fatalf("%s: hook returned error: %v", tc.hostname, err)
		}
		if len(dnsService.addedZones) != 1 || dnsService.addedZones[0] != tc.wantZone {
			t.Fatalf("%s: expected zone %s, got %v", tc.hostname, tc.wantZone, dnsService.addedZones)
		}
		if got := dnsService.addedCtxs[0].Value(ctxKey{}); got != tc.hostname {
			t.Errorf("%s: AddTLSARecord did not receive the hook's request context", tc.hostname)
		}
	}
}

// TestNewTLSAGenerationHook_NoZoneForHostname proves a hostname under no
// configured zone publishes nothing, and issuance still succeeds.
func TestNewTLSAGenerationHook_NoZoneForHostname(t *testing.T) {
	dnsService := &mockTLSARegistrar{}
	hook := NewTLSAGenerationHook(dnsService, &dns.DANEConfig{Enabled: true, AutoGenerate: true},
		[]string{"internal.example.", "example.com."}, slog.Default())
	cert, err := createTestCertificate("www.other.org", nil)
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}
	if err := hook(&trustedca.ACMEOrderFinalizeHookContext{Certificate: cert}); err != nil {
		t.Fatalf("hook returned error: %v", err)
	}
	if len(dnsService.addedRecords) != 0 {
		t.Errorf("expected no record for a hostname under no zone, got %v in %v",
			dnsService.addedRecords, dnsService.addedZones)
	}
}

func TestTLSARegistrar_InterfaceCompliance(t *testing.T) {
	// Verify mockTLSARegistrar satisfies TLSARegistrar interface
	var _ TLSARegistrar = (*mockTLSARegistrar)(nil)
}
