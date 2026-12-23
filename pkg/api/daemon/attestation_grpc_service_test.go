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

package daemon

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestAttestationServiceServer_ListManifests_UnconfiguredIsFailedPrecondition
// pins that a server built without an attestation backend refuses to list
// rather than reporting an empty inventory (Codex P1 on #1704).
func TestAttestationServiceServer_ListManifests_UnconfiguredIsFailedPrecondition(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewAttestationServiceServer(nil, logger)

	resp, err := srv.ListManifests(context.Background(), &platformv1.ListManifestsRequest{})

	require.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "not configured")
}

// A manifest of a format version this build does not read is the caller's
// error: InvalidArgument, naming the version, not Internal.
func TestAttestationServiceServer_UnsupportedManifestVersionIsInvalidArgument(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewAttestationServiceServer(nil, logger)

	err := srv.mapError(fmt.Errorf("verify: %w", manifest.ErrUnsupportedManifestVersion{Found: "99", Want: manifest.HostManifestVersion}))

	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), `"99"`)
}
