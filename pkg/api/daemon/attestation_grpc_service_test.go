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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	apiquic "github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	restattestation "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/attestation"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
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

// unsupportedManifestService answers every manifest read and verification
// with an unsupported manifest version.
type unsupportedManifestService struct{ *memoryManifestService }

func (unsupportedManifestService) err() error {
	return fmt.Errorf("manifest m-1: %w", manifest.ErrUnsupportedManifestVersion{Found: "99", Want: manifest.HostManifestVersion})
}

func (s unsupportedManifestService) GetManifest(context.Context, string) (*manifest.HostManifest, error) {
	return nil, s.err()
}

func (s unsupportedManifestService) ListManifests(context.Context, *ListManifestsFilter) ([]*manifest.HostManifest, int, error) {
	return nil, 0, s.err()
}

func (s unsupportedManifestService) VerifyManifest(context.Context, *manifest.HostManifest, *manifest.VerifierConfig, []byte, []byte, map[int][]byte) (*manifest.VerificationResult, error) {
	return nil, s.err()
}

// A stored manifest of an unsupported version is the state of the store, so
// reading it is FailedPrecondition; a manifest the caller sent for
// verification is the caller's error, so it is InvalidArgument. QUIC and REST
// answer the class of the same servicer.
func TestAttestationServiceServer_UnsupportedVersionStoredOrSupplied(t *testing.T) {
	ctx := context.Background()
	svc := unsupportedManifestService{newMemoryManifestService()}
	srv := NewAttestationServiceServer(svc, slog.New(slog.NewTextHandler(io.Discard, nil)))

	t.Run("grpc", func(t *testing.T) {
		_, err := srv.GetManifest(ctx, &platformv1.GetManifestRequest{Id: "m-1"})
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), "GetManifest: %v", err)
		assert.ErrorContains(t, err, `"99"`)
		_, err = srv.ListManifests(ctx, &platformv1.ListManifestsRequest{})
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), "ListManifests: %v", err)
		assert.ErrorContains(t, err, `"99"`)
		_, err = srv.VerifyManifest(ctx, &platformv1.VerifyManifestRequest{Manifest: &platformv1.HostManifest{Id: "m-1"}})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "VerifyManifest: %v", err)
	})

	t.Run("quic", func(t *testing.T) {
		h := quicAttestationHandler(svc)
		for name, tc := range map[string]struct {
			opcode byte
			msg    any
			want   byte
		}{
			"get":    {quicwire.OpAttestGetManifest, &apiquic.GetManifestRequest{ID: "m-1"}, quicwire.StatusInvalidRequest},
			"list":   {quicwire.OpAttestListManifests, &apiquic.ListManifestsRequest{}, quicwire.StatusInvalidRequest},
			"verify": {quicwire.OpAttestVerifyManifest, &apiquic.VerifyManifestRequest{Manifest: &apiquic.ManifestData{ID: "m-1"}}, quicwire.StatusInvalidArgument},
		} {
			resp := callAttestation(t, ctx, h, tc.opcode, tc.msg)
			assert.Equal(t, tc.want, resp.Status, "%s: %s", name, resp.Payload)
		}
	})

	t.Run("rest", func(t *testing.T) {
		logger := logging.DefaultLogger()
		root := mux.NewRouter()
		restattestation.NewAttestationServerRouter(logger, srv, response.NewResponseWriter(logger, nil)).RegisterRoutes(root)
		for path, want := range map[string]int{
			"/attestation/manifests/m-1": http.StatusConflict,
			"/attestation/manifests":     http.StatusConflict,
		} {
			rec := httptest.NewRecorder()
			root.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			assert.Equal(t, want, rec.Code, "%s: %s", path, rec.Body)
		}
	})
}
