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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// Error Type Tests
// =============================================================================

func TestErrTPM2ServiceNotAvailable_ErrorCoverage(t *testing.T) {
	err := ErrTPM2ServiceNotAvailable{}
	assert.Equal(t, "TPM2 service not available", err.Error())
}

func TestErrTPM2OperationFailed_ErrorCoverage(t *testing.T) {
	cause := errors.New("underlying error")
	err := ErrTPM2OperationFailed{Operation: "test op", Cause: cause}
	assert.Contains(t, err.Error(), "test op")
	assert.Contains(t, err.Error(), "underlying error")
	assert.Equal(t, cause, err.Unwrap())
}

func TestErrIDevIDCertificateNotFound_ErrorCoverage(t *testing.T) {
	err := ErrIDevIDCertificateNotFound{}
	assert.Equal(t, "IDevID certificate not installed", err.Error())
}

func TestErrIAKCertificateNotFound_ErrorCoverage(t *testing.T) {
	err := ErrIAKCertificateNotFound{}
	assert.Equal(t, "IAK certificate not installed", err.Error())
}

func TestErrInvalidCertificatePEM_ErrorCoverage(t *testing.T) {
	err := ErrInvalidCertificatePEM{}
	assert.Equal(t, "invalid PEM-encoded certificate", err.Error())
}

func TestErrIDevIDNotFound_ErrorCoverage(t *testing.T) {
	err := ErrIDevIDNotFound{}
	assert.Equal(t, "IDevID not found in TPM", err.Error())
}

func TestErrIAKNotFound_ErrorCoverage(t *testing.T) {
	err := ErrIAKNotFound{}
	assert.Equal(t, "IAK not found in TPM", err.Error())
}

// =============================================================================
// KMS Data Key Generation Error Tests
// =============================================================================

func TestErrorTypes_KMSDataKeyErrors(t *testing.T) {
	t.Run("ErrKMSDataKeyGenerationFailed", func(t *testing.T) {
		cause := assert.AnError
		err := ErrKMSDataKeyGenerationFailed{KeyID: "test-key-123", Cause: cause}
		errMsg := err.Error()
		assert.Contains(t, errMsg, "KMS data key generation failed")
		assert.Contains(t, errMsg, "test-key-123")
		assert.Equal(t, cause, err.Unwrap())
	})
}
