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

package kms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	kmssvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/kms"
)

func TestParseKeyUsage(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		expected  kmssvc.KeyUsage
		expectErr bool
	}{
		{"encrypt", "encrypt", kmssvc.KeyUsageEncrypt, false},
		{"decrypt", "decrypt", kmssvc.KeyUsageDecrypt, false},
		{"sign", "sign", kmssvc.KeyUsageSign, false},
		{"verify", "verify", kmssvc.KeyUsageVerify, false},
		{"wrap", "wrap", kmssvc.KeyUsageWrap, false},
		{"wrap-key", "wrap-key", kmssvc.KeyUsageWrap, false},
		{"unwrap", "unwrap", kmssvc.KeyUsageUnwrap, false},
		{"unwrap-key", "unwrap-key", kmssvc.KeyUsageUnwrap, false},
		{"derive", "derive", kmssvc.KeyUsageDerive, false},
		{"derive-key", "derive-key", kmssvc.KeyUsageDerive, false},
		{"hmac", "hmac", kmssvc.KeyUsageHMAC, false},
		{"generate-mac", "generate-mac", kmssvc.KeyUsageHMAC, false},
		{"mac", "mac", kmssvc.KeyUsageHMAC, false},
		{"uppercase ENCRYPT", "ENCRYPT", kmssvc.KeyUsageEncrypt, false},
		{"underscore wrap_key", "wrap_key", kmssvc.KeyUsageWrap, false},
		{"invalid", "invalid", kmssvc.KeyUsageUnspecified, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := kmssvc.ParseKeyUsage(tt.input)
			if tt.expectErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, result)
			}
		})
	}
}

func TestParseKeyUsages(t *testing.T) {
	t.Run("empty string", func(t *testing.T) {
		result, err := kmssvc.ParseKeyUsages("")
		require.NoError(t, err)
		assert.Nil(t, result)
	})

	t.Run("single usage", func(t *testing.T) {
		result, err := kmssvc.ParseKeyUsages("encrypt")
		require.NoError(t, err)
		assert.Equal(t, []kmssvc.KeyUsage{kmssvc.KeyUsageEncrypt}, result)
	})

	t.Run("multiple usages", func(t *testing.T) {
		result, err := kmssvc.ParseKeyUsages("encrypt,decrypt,sign")
		require.NoError(t, err)
		assert.Len(t, result, 3)
		assert.Equal(t, kmssvc.KeyUsageEncrypt, result[0])
		assert.Equal(t, kmssvc.KeyUsageDecrypt, result[1])
		assert.Equal(t, kmssvc.KeyUsageSign, result[2])
	})

	t.Run("with spaces", func(t *testing.T) {
		result, err := kmssvc.ParseKeyUsages("encrypt , decrypt")
		require.NoError(t, err)
		assert.Len(t, result, 2)
	})

	t.Run("invalid usage in list", func(t *testing.T) {
		_, err := kmssvc.ParseKeyUsages("encrypt,invalid,sign")
		require.Error(t, err)
	})
}
