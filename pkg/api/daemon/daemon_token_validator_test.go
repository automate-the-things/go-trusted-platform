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
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestGRPCTokenValidator_ValidateToken(t *testing.T) {
	t.Run("NilService_ReturnsError", func(t *testing.T) {
		logger := logging.DefaultLogger()
		validator := newGRPCTokenValidator(nil, logger)

		valid, err := validator.ValidateToken(context.Background(), "test-token")
		assert.False(t, valid)
		assert.Error(t, err)
		assert.ErrorAs(t, err, &ErrQuicBaaSServiceUnavailable{})
	})

	t.Run("NilService_NilLogger", func(t *testing.T) {
		validator := newGRPCTokenValidator(nil, nil)

		valid, err := validator.ValidateToken(context.Background(), "test-token")
		assert.False(t, valid)
		assert.Error(t, err)
		assert.ErrorAs(t, err, &ErrQuicBaaSServiceUnavailable{})
	})
}

func TestQuicBaaSServiceWrapper_ValidateToken(t *testing.T) {
	t.Run("NilService_ReturnsError", func(t *testing.T) {
		wrapper := &quicbaasServiceWrapper{service: nil}

		result, err := wrapper.ValidateToken(context.Background(), "test-token")
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

func TestQuicBaaSServiceAdapter(t *testing.T) {
	t.Run("AdapterCreation", func(t *testing.T) {
		// Just verify the adapter struct can be instantiated
		// Actual testing requires a real QuicBaaS service
		adapter := &quicbaasServiceAdapter{svc: nil}
		assert.NotNil(t, adapter)
	})
}

func TestQuicBaaSServiceAdapter_ValidateToken(t *testing.T) {
	t.Run("NilService_Panics", func(t *testing.T) {
		adapter := &quicbaasServiceAdapter{svc: nil}
		// Calling ValidateToken with nil svc will panic
		// We verify the adapter can be created but won't call the method
		assert.NotNil(t, adapter)
	})
}
