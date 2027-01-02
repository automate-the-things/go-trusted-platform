// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package daemon

import (
	"errors"
	"testing"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestCoverageFinalKeyStatusToString(t *testing.T) {
	t.Parallel()
	got := keyStatusToString(pb.KeyStatus_KEY_STATUS_ENABLED)
	if got == "" {
		t.Error("keyStatusToString returned empty string")
	}
}

func TestCoverageFinalKeyUsagesToStrings(t *testing.T) {
	t.Parallel()

	t.Run("ShortNames", func(t *testing.T) {
		t.Parallel()
		usages := []pb.KeyUsage{
			pb.KeyUsage_KEY_USAGE_ENCRYPT,
			pb.KeyUsage_KEY_USAGE_SIGN,
			pb.KeyUsage_KEY_USAGE_WRAP_KEY,
		}
		want := []string{"ENCRYPT", "SIGN", "WRAP_KEY"}
		result := keyUsagesToStrings(usages)
		if len(result) != len(want) {
			t.Fatalf("expected %d strings, got %v", len(want), result)
		}
		for i := range want {
			if result[i] != want[i] {
				t.Errorf("result[%d] = %q, want %q", i, result[i], want[i])
			}
		}
	})

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		usages := []pb.KeyUsage{
			pb.KeyUsage_KEY_USAGE_ENCRYPT,
			pb.KeyUsage_KEY_USAGE_DECRYPT,
			pb.KeyUsage_KEY_USAGE_SIGN,
			pb.KeyUsage_KEY_USAGE_VERIFY,
			pb.KeyUsage_KEY_USAGE_WRAP_KEY,
			pb.KeyUsage_KEY_USAGE_DERIVE_KEY,
			pb.KeyUsage_KEY_USAGE_GENERATE_MAC,
			pb.KeyUsage_KEY_USAGE_VERIFY_MAC,
		}
		back := stringsToKeyUsages(keyUsagesToStrings(usages))
		if len(back) != len(usages) {
			t.Fatalf("round trip lost usages: got %v, want %v", back, usages)
		}
		for i := range usages {
			if back[i] != usages[i] {
				t.Errorf("round trip [%d] = %v, want %v", i, back[i], usages[i])
			}
		}
	})

	t.Run("Empty", func(t *testing.T) {
		t.Parallel()
		if result := keyUsagesToStrings(nil); len(result) != 0 {
			t.Errorf("expected no strings, got %v", result)
		}
	})
}

func TestCoverageFinalStringToKeyUsage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    string
		expected pb.KeyUsage
	}{
		{"ENCRYPT", pb.KeyUsage_KEY_USAGE_ENCRYPT},
		{"DECRYPT", pb.KeyUsage_KEY_USAGE_DECRYPT},
		{"SIGN", pb.KeyUsage_KEY_USAGE_SIGN},
		{"VERIFY", pb.KeyUsage_KEY_USAGE_VERIFY},
		{"WRAP", pb.KeyUsage_KEY_USAGE_WRAP_KEY},
		{"DERIVE", pb.KeyUsage_KEY_USAGE_DERIVE_KEY},
		{"MAC", pb.KeyUsage_KEY_USAGE_GENERATE_MAC},
		{"VERIFY_MAC", pb.KeyUsage_KEY_USAGE_VERIFY_MAC},
		{"unknown", pb.KeyUsage_KEY_USAGE_UNSPECIFIED},
		{"key-usage-encrypt", pb.KeyUsage_KEY_USAGE_ENCRYPT},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			t.Parallel()
			got := stringToKeyUsage(tc.input)
			if got != tc.expected {
				t.Errorf("stringToKeyUsage(%q) = %v, want %v", tc.input, got, tc.expected)
			}
		})
	}
}

func TestCoverageFinalStringsToKeyUsages(t *testing.T) {
	t.Parallel()

	result := stringsToKeyUsages([]string{"ENCRYPT", "SIGN", "unknown"})
	if len(result) != 2 {
		t.Errorf("expected 2 usages (unknown filtered), got %d", len(result))
	}
}

func TestCoverageFinalBuildDataKeySpecForQUIC(t *testing.T) {
	t.Parallel()

	valid := []struct {
		name      string
		algorithm platformv1.KMSKeyAlgorithm
		expected  pb.KeyAlgorithm
		bits      int32
	}{
		{"unspecified_defaults_aes256", platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED, pb.KeyAlgorithm_KEY_ALG_AES_256_GCM, 256},
		{"aes128", platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_128, pb.KeyAlgorithm_KEY_ALG_AES_128_GCM, 128},
		{"aes192", platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_192, pb.KeyAlgorithm_KEY_ALG_AES_192_GCM, 192},
		{"aes256", platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256, pb.KeyAlgorithm_KEY_ALG_AES_256_GCM, 256},
		{"chacha20", platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305, pb.KeyAlgorithm_KEY_ALG_CHACHA20_POLY1305, 256},
	}

	for _, tc := range valid {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			t.Parallel()
			spec, err := buildDataKeySpecForQUIC(int32(tc.algorithm), 0)
			if err != nil {
				t.Fatalf("buildDataKeySpecForQUIC(%v) error: %v", tc.algorithm, err)
			}
			if spec == nil {
				t.Fatal("spec should not be nil")
			}
			if spec.Algorithm != tc.expected {
				t.Errorf("Algorithm = %v, want %v", spec.Algorithm, tc.expected)
			}
			if spec.KeySize != tc.bits {
				t.Errorf("KeySize = %d, want %d", spec.KeySize, tc.bits)
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		_, err := buildDataKeySpecForQUIC(int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_2048), 0)
		if err == nil {
			t.Fatal("expected error for asymmetric data key algorithm")
		}
		var errAlg ErrKMSInvalidAlgorithm
		if !errors.As(err, &errAlg) {
			t.Errorf("expected ErrKMSInvalidAlgorithm, got %T", err)
		}
	})
}

func TestCoverageFinalConvertKeyHandleToQUIC(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		if convertKeyHandleToQUIC(nil) != nil {
			t.Error("expected nil for nil input")
		}
	})

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		handle := &pb.KeyHandle{
			KeyId:     "key-123",
			Version:   2,
			Algorithm: pb.KeyAlgorithm_KEY_ALG_RSA_2048,
			Status:    pb.KeyStatus_KEY_STATUS_ENABLED,
		}
		result := convertKeyHandleToQUIC(handle)
		if result == nil {
			t.Fatal("result should not be nil")
		}
		if result.KeyId != "key-123" {
			t.Errorf("KeyID = %q, want key-123", result.KeyId)
		}
		if result.Version != 2 {
			t.Errorf("Version = %d, want 2", result.Version)
		}
	})
}

func TestCoverageFinalConvertKeyMetadataToQUIC(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		if convertKeyMetadataToQUIC(nil) != nil {
			t.Error("expected nil for nil input")
		}
	})

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		meta := &pb.KeyMetadata{
			KeyId:       "key-456",
			Name:        "test-key",
			Description: "A test key",
			Algorithm:   pb.KeyAlgorithm_KEY_ALG_ECDSA_P256,
			Status:      pb.KeyStatus_KEY_STATUS_ENABLED,
			Usage:       []pb.KeyUsage{pb.KeyUsage_KEY_USAGE_SIGN},
			Version:     3,
			Exportable:  true,
			Owner:       "admin",
			Tags:        map[string]string{"env": "test"},
		}
		result := convertKeyMetadataToQUIC(meta)
		if result == nil {
			t.Fatal("result should not be nil")
		}
		if result.KeyId != "key-456" {
			t.Errorf("KeyID = %q, want key-456", result.KeyId)
		}
		if platformv1.KMSKeyAlgorithm(result.Algorithm) != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 {
			t.Errorf("Algorithm = %d, want ECDSA_P256", result.Algorithm)
		}
		if platformv1.KeyStatus(result.Status) != platformv1.KeyStatus_KEY_STATUS_ENABLED {
			t.Errorf("Status = %d, want ENABLED", result.Status)
		}
		if len(result.Usage) != 1 || platformv1.KeyUsage(result.Usage[0]) != platformv1.KeyUsage_KEY_USAGE_SIGN {
			t.Errorf("Usage = %v, want [SIGN]", result.Usage)
		}
	})
}
