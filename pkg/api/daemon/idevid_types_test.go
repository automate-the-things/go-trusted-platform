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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIDevIDTypes_NormalizeKeyAlgorithm(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"ecdsa-p256", "ECDSA-P256"},
		{"ECDSA-P256", "ECDSA-P256"},
		{"p256", "ECDSA-P256"},
		{"ec-p256", "ECDSA-P256"},
		{"ecp256", "ECDSA-P256"},
		{"ecdsa-p384", "ECDSA-P384"},
		{"p384", "ECDSA-P384"},
		{"ec-p384", "ECDSA-P384"},
		{"ecp384", "ECDSA-P384"},
		{"rsa-2048", "RSA-2048"},
		{"rsa2048", "RSA-2048"},
		{"rsa-3072", "RSA-3072"},
		{"rsa3072", "RSA-3072"},
		{"", "ECDSA-P256"},
		{"unknown", "ECDSA-P256"},
		{"  p256  ", "ECDSA-P256"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			result := normalizeKeyAlgorithm(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}
