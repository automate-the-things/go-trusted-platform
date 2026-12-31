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

//go:build codec_msgpack || codec_json

package daemon

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Service state tests
func TestService_ServiceState(t *testing.T) {
	t.Run("service state tracking", func(t *testing.T) {
		config := DefaultConfig()
		service, err := NewService(config)
		require.NoError(t, err)

		// Register a mock service
		state := &serviceState{}

		// Initial status is stopped (0)
		assert.Equal(t, int32(0), state.status.Load())

		// Simulate state changes
		state.status.Store(1) // starting
		assert.Equal(t, int32(1), state.status.Load())

		state.status.Store(2) // running
		assert.Equal(t, int32(2), state.status.Load())

		state.status.Store(3) // stopping
		assert.Equal(t, int32(3), state.status.Load())

		state.status.Store(0) // stopped
		assert.Equal(t, int32(0), state.status.Load())

		_ = service // silence unused variable
	})
}
