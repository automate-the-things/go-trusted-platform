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

package kms

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// The data-key routes answer key material, and the response writer logs
// every response body at debug level: a reader of the debug log must not
// recover the plaintext data key, nor its wrapped copy (#2057, Codex review
// on #2516).
func TestDataKeyRoutes_DebugLogCarriesNoKeyMaterial(t *testing.T) {
	cases := []struct {
		name    string
		route   func(h *Handlers) http.HandlerFunc
		target  string
		body    string
		secrets []string
	}{
		{
			name:    "data key",
			route:   func(h *Handlers) http.HandlerFunc { return h.GenerateDataKey },
			target:  "/api/v1/kms/data-keys",
			body:    `{"key_id":"kek","key_size":256}`,
			secrets: []string{b64("plaintext-dek"), b64("wrapped-dek")},
		},
		{
			name:    "wrapped data key",
			route:   func(h *Handlers) http.HandlerFunc { return h.GenerateWrappedDataKey },
			target:  "/api/v1/kms/data-keys/wrapped",
			body:    `{"wrapping_key_id":"kek","key_size":256}`,
			secrets: []string{b64("wrapped-dek")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logged bytes.Buffer
			logger := logging.NewLogger(slog.LevelDebug, &logged)
			h := NewHandlers(logger, nil, &fakeDataKeyCrypto{}, nil, nil, response.NewResponseWriter(logger, nil))

			w := serveDataKey(tc.route(h), tc.target, tc.body)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
			}
			for _, secret := range tc.secrets {
				if !strings.Contains(w.Body.String(), secret) {
					t.Fatalf("reply lacks %q: %s", secret, w.Body.String())
				}
				if strings.Contains(logged.String(), secret) {
					t.Fatalf("debug log carries key material %q: %s", secret, logged.String())
				}
			}
			if !strings.Contains(logged.String(), "status: 200") {
				t.Fatalf("debug log lost the response line: %s", logged.String())
			}
		})
	}
}

// randomDrawCrypto answers GenerateRandom with a fixed, recognisable draw.
type randomDrawCrypto struct {
	fakeDataKeyCrypto
}

func (randomDrawCrypto) GenerateRandom(_ context.Context, _ *cryptoclient.GenerateRandomRequest) (*cryptoclient.GenerateRandomResponse, error) {
	return &cryptoclient.GenerateRandomResponse{RandomBytes: []byte("random-draw-bytes")}, nil
}

// The random-bytes route returns the draw to the client but keeps it out of
// the debug log: a token or key made from it must not be recoverable there.
func TestGenerateRandom_DebugLogCarriesNoRandomBytes(t *testing.T) {
	var logged bytes.Buffer
	logger := logging.NewLogger(slog.LevelDebug, &logged)
	h := NewHandlers(logger, nil, &randomDrawCrypto{}, nil, nil, response.NewResponseWriter(logger, nil))

	w := serveDataKey(h.GenerateRandom, "/api/v1/kms/random", `{"num_bytes":17}`)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	secret := b64("random-draw-bytes")
	if !strings.Contains(w.Body.String(), secret) {
		t.Fatalf("reply lacks %q: %s", secret, w.Body.String())
	}
	if strings.Contains(logged.String(), secret) {
		t.Fatalf("debug log carries the random draw %q: %s", secret, logged.String())
	}
	if !strings.Contains(logged.String(), "status: 200") {
		t.Fatalf("debug log lost the response line: %s", logged.String())
	}
}
