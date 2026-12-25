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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"
)

// VMVerifier provides TPM quote verification capabilities.
type VMVerifier interface {
	// Initialize sets up the verifier with the given configuration.
	Initialize(ctx context.Context, config *VerifierConfig) error

	// VerifyQuote verifies a TPM quote and returns the verification result. The
	// status is never verified until the host binding can be appraised; the
	// result's fields say which checks passed.
	VerifyQuote(ctx context.Context, request *VerifyRequest) (*VerificationResult, error)

	// VerifyAttestation verifies a complete VM attestation.
	VerifyAttestation(ctx context.Context, attestation *VMAttestation, expectedPCRs map[int][]byte, expectedNonce []byte) (*VerificationResult, error)

	// VerifyEKCertificate verifies the EK certificate chain.
	VerifyEKCertificate(ctx context.Context, identity *VMIdentity) error

	// Close releases resources held by the verifier.
	Close() error
}

// vmVerifier is the concrete implementation of VMVerifier.
type vmVerifier struct {
	initialized atomic.Bool
	closed      atomic.Bool
	config      *VerifierConfig
	certPool    *x509.CertPool
	logger      *slog.Logger
}

// VMVerifierOption configures a VM verifier.
type VMVerifierOption func(*vmVerifier)

// WithVerifierLogger sets the logger for the verifier.
func WithVerifierLogger(logger *slog.Logger) VMVerifierOption {
	return func(v *vmVerifier) {
		v.logger = logger
	}
}

// NewVMVerifier creates a new VM verifier with the given options.
func NewVMVerifier(opts ...VMVerifierOption) VMVerifier {
	v := &vmVerifier{}

	for _, opt := range opts {
		opt(v)
	}

	if v.logger == nil {
		v.logger = slog.Default()
	}

	return v
}

// Initialize sets up the verifier with the given configuration.
func (v *vmVerifier) Initialize(ctx context.Context, config *VerifierConfig) error {
	select {
	case <-ctx.Done():
		return ErrContextCanceled{Operation: "Initialize"}
	default:
	}

	if v.initialized.Load() {
		return ErrInvalidConfig{Reason: "verifier already initialized"}
	}

	if config == nil {
		return ErrInvalidConfig{Reason: "configuration cannot be nil"}
	}

	if err := config.Validate(); err != nil {
		return err
	}

	// Build certificate pool for chain validation
	certPool := x509.NewCertPool()
	certPool.AddCert(config.PlatformCACert)
	for _, cert := range config.TrustedRoots {
		certPool.AddCert(cert)
	}

	v.config = config
	v.certPool = certPool
	v.initialized.Store(true)

	v.logger.Info("VM verifier initialized",
		"max_quote_age", config.MaxQuoteAge,
	)

	return nil
}

// VerifyQuote verifies a TPM quote and returns the verification result.
func (v *vmVerifier) VerifyQuote(ctx context.Context, request *VerifyRequest) (*VerificationResult, error) {
	select {
	case <-ctx.Done():
		return nil, ErrContextCanceled{Operation: "VerifyQuote"}
	default:
	}

	if !v.initialized.Load() {
		return nil, ErrVerifierNotInitialized{}
	}

	if v.closed.Load() {
		return nil, ErrVerifierNotInitialized{}
	}

	if request == nil {
		return nil, ErrInvalidConfig{Reason: "verify request cannot be nil"}
	}

	if err := request.Validate(); err != nil {
		return nil, err
	}

	result := &VerificationResult{
		Status:     VerificationStatusPending,
		VerifiedAt: time.Now().UTC(),
	}

	// Verify quote signature
	sigValid, sigErr := v.verifySignature(ctx, request.Quote)
	result.SignatureValid = sigValid
	if !sigValid {
		result.AddError("signature verification failed: " + sigErr.Error())
	}

	// Verify certificate chain
	chainValid, chainErr := v.verifyCertificateChain(ctx, request.Identity)
	result.CertificateChainValid = chainValid
	if !chainValid && chainErr != nil {
		result.AddError("certificate chain verification failed: " + chainErr.Error())
	}

	// Verify that the claimed VM owns the keys behind the evidence
	identityErr := v.verifyIdentity(ctx, request)
	result.IdentityValid = identityErr == nil
	if identityErr != nil {
		result.AddError(identityErr.Error())
	}

	// Verify that the VM runs beside the host that relays its quote
	hostErr := v.verifyHostBinding()
	result.HostBindingValid = hostErr == nil
	if hostErr != nil {
		result.AddError(hostErr.Error())
	}

	// Verify nonce
	nonceValid := bytes.Equal(request.Quote.Nonce, request.ExpectedNonce)
	result.NonceValid = nonceValid
	if !nonceValid {
		result.AddError("nonce mismatch")
	}

	// Verify PCR values
	pcrsValid, pcrMismatches := v.verifyPCRs(request.Quote.PCRs, request.ExpectedPCRs)
	result.PCRsValid = pcrsValid
	result.PCRMismatches = pcrMismatches
	if !pcrsValid {
		for _, mismatch := range pcrMismatches {
			result.AddError("PCR " + string(rune('0'+mismatch.Index)) + " mismatch")
		}
	}

	// Verify timestamp if max age is configured
	if request.MaxQuoteAge > 0 {
		age := time.Since(request.Quote.Timestamp).Seconds()
		timestampValid := int64(age) <= request.MaxQuoteAge
		result.TimestampValid = timestampValid
		if !timestampValid {
			result.AddError("quote expired")
		}
	} else {
		result.TimestampValid = true
	}

	// Determine overall status
	if result.SignatureValid && result.CertificateChainValid && result.IdentityValid &&
		result.HostBindingValid && result.NonceValid && result.PCRsValid && result.TimestampValid {
		result.Status = VerificationStatusVerified
	} else {
		result.Status = VerificationStatusFailed
	}

	v.logger.Info("quote appraised",
		"status", result.Status,
		"signature_valid", result.SignatureValid,
		"chain_valid", result.CertificateChainValid,
		"identity_valid", result.IdentityValid,
		"host_binding_valid", result.HostBindingValid,
		"nonce_valid", result.NonceValid,
		"pcrs_valid", result.PCRsValid,
		"timestamp_valid", result.TimestampValid,
	)

	return result, nil
}

// VerifyAttestation verifies a complete VM attestation.
func (v *vmVerifier) VerifyAttestation(ctx context.Context, attestation *VMAttestation, expectedPCRs map[int][]byte, expectedNonce []byte) (*VerificationResult, error) {
	select {
	case <-ctx.Done():
		return nil, ErrContextCanceled{Operation: "VerifyAttestation"}
	default:
	}

	if !v.initialized.Load() {
		return nil, ErrVerifierNotInitialized{}
	}

	if attestation == nil {
		return nil, ErrInvalidConfig{Reason: "attestation cannot be nil"}
	}

	if err := attestation.Validate(); err != nil {
		return nil, err
	}

	// Build verify request from attestation
	request := &VerifyRequest{
		Quote:          attestation.Quote,
		Identity:       attestation.Identity,
		ExpectedNonce:  expectedNonce,
		ExpectedPCRs:   expectedPCRs,
		PlatformCACert: v.config.PlatformCACert,
		MaxQuoteAge:    v.config.MaxQuoteAge,
	}

	// Verify the quote
	result, err := v.VerifyQuote(ctx, request)
	if err != nil {
		return nil, err
	}

	// Update attestation with verification result
	attestation.VerificationResult = result

	// A VM ID is logged as verified only when the evidence was; otherwise it is
	// what the attesting side claimed.
	if result.Status == VerificationStatusVerified {
		v.logger.Info("attestation verified", "vm_id", attestation.Identity.VMID)
	} else {
		v.logger.Warn("attestation refused",
			"claimed_vm_id", attestation.Identity.VMID,
			"status", result.Status,
			"errors", result.Errors,
		)
	}

	return result, nil
}

// VerifyEKCertificate verifies the EK certificate chain.
func (v *vmVerifier) VerifyEKCertificate(ctx context.Context, identity *VMIdentity) error {
	select {
	case <-ctx.Done():
		return ErrContextCanceled{Operation: "VerifyEKCertificate"}
	default:
	}

	if !v.initialized.Load() {
		return ErrVerifierNotInitialized{}
	}

	if identity == nil {
		return ErrInvalidVMIdentity{Reason: "identity cannot be nil"}
	}

	if identity.EKCertificate == nil {
		return ErrEKCertificateInvalid{Reason: "EK certificate is nil"}
	}

	valid, err := v.verifyCertificateChain(ctx, identity)
	if !valid {
		if err != nil {
			return err
		}
		return ErrCertificateChainInvalid{Reason: "certificate chain validation failed"}
	}

	return nil
}

// Close releases resources held by the verifier.
func (v *vmVerifier) Close() error {
	if v.closed.Swap(true) {
		return nil
	}

	v.logger.Info("VM verifier closed")
	return nil
}

// verifySignature verifies the TPM quote signature under the scheme the quote
// declares in SignatureAlgorithm, never one inferred from the AIK key type.
func (v *vmVerifier) verifySignature(ctx context.Context, quote *VMQuote) (bool, error) {
	err := VerifyQuoteSignatureWithAlgorithm(quote.AIKPublicKey, quote.QuoteData, quote.Signature, quote.SignatureAlgorithm)
	if err != nil {
		return false, err
	}
	return true, nil
}

// verifyHostBinding refuses every quote: a VM quote says nothing about the host
// the VM runs beside, and the appraiser of the host's binding quote is not
// available yet (row #3074).
func (v *vmVerifier) verifyHostBinding() error {
	return ErrHostBindingUnavailable{}
}

// verifyIdentity checks that the quote's AIK and the EK certificate's key are
// the ones enrolled for the claimed VM ID. It covers both keys because an EK
// certificate is public: one copied from another VM proves nothing about the
// vTPM that signed the quote.
func (v *vmVerifier) verifyIdentity(ctx context.Context, request *VerifyRequest) error {
	vmID := request.Identity.VMID
	if v.config.LookupEnrollment == nil {
		return ErrVMIdentityUnverified{VMID: vmID, Reason: "no enrollment lookup is configured"}
	}

	enrollment, err := v.config.LookupEnrollment(ctx, vmID)
	if err != nil {
		return ErrVMIdentityUnverified{VMID: vmID, Reason: "enrollment lookup failed", Cause: err}
	}
	if enrollment == nil {
		return ErrVMIdentityUnverified{VMID: vmID, Reason: "the VM is not enrolled"}
	}

	quoteAIK, err := parsePublicKey(request.Quote.AIKPublicKey)
	if err != nil {
		return ErrVMIdentityUnverified{VMID: vmID, Reason: "quote AIK", Cause: err}
	}
	if err := matchEnrolledKey(enrollment.AIKPublicKey, quoteAIK); err != nil {
		return ErrVMIdentityUnverified{VMID: vmID, Reason: "enrolled AIK", Cause: err}
	}

	if request.Identity.EKCertificate == nil {
		return ErrVMIdentityUnverified{VMID: vmID, Reason: "EK certificate is nil"}
	}
	if err := matchEnrolledKey(enrollment.EKPublicKey, request.Identity.EKCertificate.PublicKey); err != nil {
		return ErrVMIdentityUnverified{VMID: vmID, Reason: "enrolled EK", Cause: err}
	}

	return nil
}

// errEnrolledKeyMismatch reports evidence made with a key other than the
// enrolled one.
var errEnrolledKeyMismatch = errors.New("the presented key is not the enrolled key")

// matchEnrolledKey compares a presented key with an enrolled one, given in DER
// or PEM.
func matchEnrolledKey(enrolled []byte, presented crypto.PublicKey) error {
	key, err := parsePublicKey(enrolled)
	if err != nil {
		return err
	}
	enrolledKey, ok := key.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !enrolledKey.Equal(presented) {
		return errEnrolledKeyMismatch
	}
	return nil
}

// verifyCertificateChain verifies that the EK certificate chains to a trusted
// root and is an EK certificate. Its subject takes no part in the decision.
func (v *vmVerifier) verifyCertificateChain(ctx context.Context, identity *VMIdentity) (bool, error) {
	if identity.EKCertificate == nil {
		return false, ErrEKCertificateInvalid{Reason: "EK certificate is nil"}
	}

	// Build intermediate certificate pool if available
	intermediatePool := x509.NewCertPool()
	for _, cert := range identity.EKCertificateChain {
		intermediatePool.AddCert(cert)
	}

	// Verify the certificate chain
	opts := x509.VerifyOptions{
		Roots:         v.certPool,
		Intermediates: intermediatePool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	_, err := identity.EKCertificate.Verify(opts)
	if err != nil {
		return false, ErrCertificateChainInvalid{
			Reason: "certificate chain verification failed",
			Cause:  err,
		}
	}

	if err := checkEKProfile(identity.EKCertificate); err != nil {
		return false, err
	}

	return true, nil
}

// oidEKCertificate is tcg-kp-EKCertificate (TCG EK Credential Profile), which
// marks a certificate as one for an endorsement key.
var oidEKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 1}

// checkEKProfile refuses a certificate that was not issued for an endorsement
// key, such as a TLS certificate of the same CA. The profile carries
// tcg-kp-EKCertificate as an extended key usage; the platform CA writes it as
// an extension of its own, so either form is accepted. The subject is not read.
func checkEKProfile(cert *x509.Certificate) error {
	if cert.IsCA {
		return ErrEKCertificateInvalid{Reason: "certificate is a CA certificate"}
	}

	marked := slices.ContainsFunc(cert.UnknownExtKeyUsage, oidEKCertificate.Equal) ||
		slices.ContainsFunc(cert.Extensions, func(ext pkix.Extension) bool {
			return ext.Id.Equal(oidEKCertificate)
		})
	if !marked {
		return ErrEKCertificateInvalid{Reason: "certificate does not carry tcg-kp-EKCertificate"}
	}

	// An endorsement key only decrypts: RSA by key encipherment, ECC by key
	// agreement.
	if cert.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement) == 0 {
		return ErrEKCertificateInvalid{Reason: "key usage allows neither key encipherment nor key agreement"}
	}

	return nil
}

// verifyPCRs verifies PCR values match expected values.
func (v *vmVerifier) verifyPCRs(actualPCRs []PCRValue, expectedPCRs map[int][]byte) (bool, []PCRMismatchDetail) {
	if len(expectedPCRs) == 0 {
		// No expected PCRs specified, skip verification
		return true, nil
	}

	var mismatches []PCRMismatchDetail

	for _, pcr := range actualPCRs {
		expected, ok := expectedPCRs[pcr.Index]
		if !ok {
			// This PCR is not in the expected list, skip it
			continue
		}

		if !bytes.Equal(pcr.Value, expected) {
			mismatches = append(mismatches, PCRMismatchDetail{
				Index:    pcr.Index,
				Expected: expected,
				Actual:   pcr.Value,
			})
		}
	}

	return len(mismatches) == 0, mismatches
}

// parsePublicKey parses a public key from DER or PEM encoded data.
func parsePublicKey(data []byte) (crypto.PublicKey, error) {
	// Try DER format first
	pubKey, err := x509.ParsePKIXPublicKey(data)
	if err == nil {
		return pubKey, nil
	}

	// Try PEM format
	block, _ := pem.Decode(data)
	if block != nil {
		pubKey, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err == nil {
			return pubKey, nil
		}
	}

	// Try parsing as RSA public key directly
	rsaPubKey, err := x509.ParsePKCS1PublicKey(data)
	if err == nil {
		return rsaPubKey, nil
	}

	return nil, ErrSignatureInvalid{Reason: "failed to parse public key"}
}

// parseEKCertificate parses an EK certificate from DER or PEM encoded data.
func parseEKCertificate(data []byte) (*x509.Certificate, error) {
	// Try DER format first
	cert, err := x509.ParseCertificate(data)
	if err == nil {
		return cert, nil
	}

	// Try PEM format
	block, _ := pem.Decode(data)
	if block != nil && block.Type == "CERTIFICATE" {
		cert, err = x509.ParseCertificate(block.Bytes)
		if err == nil {
			return cert, nil
		}
	}

	return nil, ErrEKCertificateInvalid{
		Reason: "failed to parse EK certificate",
		Cause:  err,
	}
}
