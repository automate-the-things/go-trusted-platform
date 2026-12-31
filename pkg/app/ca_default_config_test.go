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

package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDefaultCAConfig_HasIdentities verifies the default CA config has identities.
func TestDefaultCAConfig_HasIdentities(t *testing.T) {
	cfg := defaultCAConfig()
	require.NotNil(t, cfg)
	assert.NotEmpty(t, cfg.Identity)
}

// TestDefaultCAConfig_KeyAlgorithmStrSet verifies KeyAlgorithmStr is set.
func TestDefaultCAConfig_KeyAlgorithmStrSet(t *testing.T) {
	cfg := defaultCAConfig()
	for i, identity := range cfg.Identity {
		if len(identity.Keys) == 0 || identity.Keys[0] == nil {
			continue
		}
		assert.NotEmpty(t, identity.Keys[0].KeyAlgorithm,
			"identity[%d] should have a primary key algorithm configured", i)
	}
}
