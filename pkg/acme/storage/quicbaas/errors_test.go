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

package quicbaas

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The tests of this file check the text and the wrapped cause of the tenant errors.

// =============================================================================
// Error Type Tests
// =============================================================================

// TestInvalidTenantIDError verifies the error message.
func TestInvalidTenantIDError(t *testing.T) {
	err := InvalidTenantIDError{}
	assert.Equal(t, "quicbaas: tenant ID must not be empty", err.Error())
}

// TestTenantDEKProvisionError verifies the error message and unwrap.
func TestTenantDEKProvisionError(t *testing.T) {
	cause := errors.New("connection refused")
	err := TenantDEKProvisionError{TenantID: "t1", Cause: cause}
	assert.Contains(t, err.Error(), "t1")
	assert.Contains(t, err.Error(), "connection refused")
	assert.Equal(t, cause, errors.Unwrap(err))
}

// TestTenantDEKDeprovisionError verifies the error message and unwrap.
func TestTenantDEKDeprovisionError(t *testing.T) {
	cause := errors.New("timeout")
	err := TenantDEKDeprovisionError{TenantID: "t2", Cause: cause}
	assert.Contains(t, err.Error(), "t2")
	assert.Contains(t, err.Error(), "timeout")
	assert.Equal(t, cause, errors.Unwrap(err))
}
