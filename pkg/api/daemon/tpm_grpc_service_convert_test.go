package daemon

import (
	"crypto/x509"
	"io"
	"log/slog"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestBoost_TPMGRPCService_MapError_NilError(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewTPMGRPCService(logger)

	result := svc.mapError(nil)
	if result != nil {
		t.Fatal("expected nil for nil error")
	}
}

// untypedTPMError carries no gRPC status, so mapError classifies it by
// its message.
type untypedTPMError string

func (e untypedTPMError) Error() string { return string(e) }

func TestBoost_TPMGRPCService_MapError_Patterns(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewTPMGRPCService(logger)

	tests := []struct {
		name     string
		errMsg   string
		expected codes.Code
	}{
		{"not-found", "key not found", codes.NotFound},
		{"does-not-exist", "handle does not exist", codes.NotFound},
		{"no-such", "no such entry", codes.NotFound},
		{"already-exists", "key already exists", codes.AlreadyExists},
		{"duplicate", "duplicate handle", codes.AlreadyExists},
		{"invalid", "invalid parameter", codes.InvalidArgument},
		{"required", "field required", codes.InvalidArgument},
		{"must-be", "value must be positive", codes.InvalidArgument},
		{"cannot-be", "value cannot be zero", codes.InvalidArgument},
		{"permission", "permission denied", codes.PermissionDenied},
		{"denied", "access denied", codes.PermissionDenied},
		{"unauthorized", "unauthorized", codes.PermissionDenied},
		{"forbidden", "forbidden", codes.PermissionDenied},
		{"authorization", "authorization failed", codes.PermissionDenied},
		{"tpm-upper", "TPM error occurred", codes.FailedPrecondition},
		{"tpm-lower", "tpm device busy", codes.FailedPrecondition},
		{"handle", "handle not available", codes.FailedPrecondition},
		{"default", "some random error", codes.Internal},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.mapError(untypedTPMError(tc.errMsg))
			if err == nil {
				t.Fatal("expected non-nil error")
			}
			if status.Code(err) != tc.expected {
				t.Fatalf("expected %v, got %v", tc.expected, status.Code(err))
			}
		})
	}
}

func TestBoost_HashAlgToProtoPCRBank(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected platformv1.PCRBank
	}{
		{"sha1-lower", "sha1", platformv1.PCRBank_PCR_BANK_SHA1},
		{"sha1-dash", "SHA-1", platformv1.PCRBank_PCR_BANK_SHA1},
		{"sha1-upper", "SHA1", platformv1.PCRBank_PCR_BANK_SHA1},
		{"sha256-lower", "sha256", platformv1.PCRBank_PCR_BANK_SHA256},
		{"sha256-dash", "SHA-256", platformv1.PCRBank_PCR_BANK_SHA256},
		{"sha256-upper", "SHA256", platformv1.PCRBank_PCR_BANK_SHA256},
		{"sha384-lower", "sha384", platformv1.PCRBank_PCR_BANK_SHA384},
		{"sha384-dash", "SHA-384", platformv1.PCRBank_PCR_BANK_SHA384},
		{"sha384-upper", "SHA384", platformv1.PCRBank_PCR_BANK_SHA384},
		{"sha512-lower", "sha512", platformv1.PCRBank_PCR_BANK_SHA512},
		{"sha512-dash", "SHA-512", platformv1.PCRBank_PCR_BANK_SHA512},
		{"sha512-upper", "SHA512", platformv1.PCRBank_PCR_BANK_SHA512},
		{"sm3-lower", "sm3", platformv1.PCRBank_PCR_BANK_SM3_256},
		{"sm3-upper", "SM3-256", platformv1.PCRBank_PCR_BANK_SM3_256},
		{"default", "unknown", platformv1.PCRBank_PCR_BANK_SHA256},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := hashAlgToProtoPCRBank(tc.input)
			if got != tc.expected {
				t.Fatalf("expected %v, got %v", tc.expected, got)
			}
		})
	}
}

func TestBoost_KeyAlgorithmToProto(t *testing.T) {
	tests := []struct {
		name     string
		input    x509.PublicKeyAlgorithm
		expected platformv1.KeyAlgorithm
	}{
		{"RSA", x509.RSA, platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_2048},
		{"ECDSA", x509.ECDSA, platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256},
		{"Ed25519", x509.Ed25519, platformv1.KeyAlgorithm_KEY_ALGORITHM_ED25519},
		{"Unknown", x509.UnknownPublicKeyAlgorithm, platformv1.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := keyAlgorithmToProto(tc.input)
			if got != tc.expected {
				t.Fatalf("expected %v, got %v", tc.expected, got)
			}
		})
	}
}
