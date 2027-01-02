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

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// QUIC IAM Request/Response encoding tests
func TestQUICIAM_RequestResponse_Encoding(t *testing.T) {
	t.Run("AuthenticateRequest roundtrip", func(t *testing.T) {
		original := &AuthenticateRequest{
			TenantID: "tenant-123",
			Username: "test@example.com",
			Password: "securepassword",
		}

		encoded, err := quicwire.EncodePayload(original)
		require.NoError(t, err)

		var decoded AuthenticateRequest
		err = quicwire.DecodePayload(encoded, &decoded)
		require.NoError(t, err)

		assert.Equal(t, original.TenantID, decoded.TenantID)
		assert.Equal(t, original.Username, decoded.Username)
	})
}
