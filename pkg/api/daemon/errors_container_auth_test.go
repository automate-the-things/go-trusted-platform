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

//go:build iam && codec_msgpack && codec_cbor && codec_json && local && objstore

package daemon

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainerErrorTypes_ErrorMethods(t *testing.T) {
	t.Run("ErrContainerLogsNotSupported", func(t *testing.T) {
		err := ErrContainerLogsNotSupported{}
		assert.Equal(t, "container logs not supported via orchestrator", err.Error())
	})

	t.Run("ErrContainerAttestNotSupported", func(t *testing.T) {
		err := ErrContainerAttestNotSupported{}
		assert.Equal(t, "container attestation not implemented", err.Error())
	})

	t.Run("ErrContainerInvalidParameter", func(t *testing.T) {
		err := ErrContainerInvalidParameter{Parameter: "image", Reason: "cannot be empty"}
		assert.Contains(t, err.Error(), "invalid container parameter image")
		assert.Contains(t, err.Error(), "cannot be empty")
	})
}

func TestAuthenticationErrorTypes(t *testing.T) {
	t.Run("ErrQuicBaaSServiceUnavailable", func(t *testing.T) {
		err := ErrQuicBaaSServiceUnavailable{}
		assert.Equal(t, "QuicBaaS service not available for authentication", err.Error())
	})

	t.Run("ErrTokenValidationFailed_WithCause", func(t *testing.T) {
		cause := errors.New("token expired")
		err := ErrTokenValidationFailed{Cause: cause}
		assert.Contains(t, err.Error(), "token validation failed")
		assert.Contains(t, err.Error(), "token expired")
		assert.Equal(t, cause, err.Unwrap())
	})

	t.Run("ErrTokenValidationFailed_NilCause", func(t *testing.T) {
		err := ErrTokenValidationFailed{}
		assert.Equal(t, "token validation failed", err.Error())
		assert.Nil(t, err.Unwrap())
	})
}
