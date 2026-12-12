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

//go:build integration

package ca

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestRESTVerifyResponseDecodesProtoWire decodes the REST verify verdict as
// the server writes it (protojson of platformv1.VerifyCertificateResponse,
// EmitUnpopulated, as pkg/api/rest's writeProto) into the adapter's type:
// the timestamp is an RFC 3339 string and success/message sit under status.
func TestRESTVerifyResponseDecodesProtoWire(t *testing.T) {
	marshal := protojson.MarshalOptions{EmitUnpopulated: true}

	t.Run("valid", func(t *testing.T) {
		payload, err := marshal.Marshal(&platformv1.VerifyCertificateResponse{
			Status:    &platformv1.Status{Success: true, Message: "certificate verification successful"},
			Valid:     true,
			Chain:     []string{"0a", "01"},
			Timestamp: timestamppb.Now(),
		})
		require.NoError(t, err)

		var resp restCAVerifyCertificateResponse
		require.NoError(t, json.Unmarshal(payload, &resp))
		assert.True(t, resp.Valid)
		assert.True(t, resp.Status.Success)
		assert.Equal(t, "certificate verification successful", resp.Status.Message)
		assert.Equal(t, []string{"0a", "01"}, resp.Chain)
		assert.NotEmpty(t, resp.Timestamp)
	})

	t.Run("revoked", func(t *testing.T) {
		payload, err := marshal.Marshal(&platformv1.VerifyCertificateResponse{
			Status:    &platformv1.Status{Success: false, Message: "certificate verification failed: certificate is revoked"},
			Revoked:   true,
			Errors:    []string{"certificate is revoked"},
			Timestamp: timestamppb.Now(),
		})
		require.NoError(t, err)

		var resp restCAVerifyCertificateResponse
		require.NoError(t, json.Unmarshal(payload, &resp))
		assert.False(t, resp.Valid)
		assert.True(t, resp.Revoked)
		assert.False(t, resp.Status.Success)
		assert.Equal(t, "certificate verification failed: certificate is revoked", resp.Status.Message)
		assert.Equal(t, []string{"certificate is revoked"}, resp.Errors)
	})
}
