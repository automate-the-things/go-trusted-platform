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

package tpm

import (
	"testing"

	"github.com/stretchr/testify/assert"

	tpmsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tpm"
)

func TestKeyAlgorithmStringValues(t *testing.T) {
	tests := []struct {
		alg      tpmsvc.KeyAlgorithm
		expected string
	}{
		{tpmsvc.KeyAlgorithmRSA2048, "RSA-2048"},
		{tpmsvc.KeyAlgorithmRSA3072, "RSA-3072"},
		{tpmsvc.KeyAlgorithmRSA4096, "RSA-4096"},
		{tpmsvc.KeyAlgorithmECDSAP256, "ECDSA-P256"},
		{tpmsvc.KeyAlgorithmECDSAP384, "ECDSA-P384"},
		{tpmsvc.KeyAlgorithmECDSAP521, "ECDSA-P521"},
		{tpmsvc.KeyAlgorithmUnspecified, "UNSPECIFIED"},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.expected, string(tc.alg))
	}
}
