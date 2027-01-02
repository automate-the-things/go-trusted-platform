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

package helpers

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
)

// serveGate serves handler on a Unix socket and returns the socket's path.
func serveGate(t *testing.T, handler http.Handler) string {
	t.Helper()
	// Not t.TempDir: its path can be too long for a Unix socket's.
	dir, err := os.MkdirTemp("", "gate-")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "gate.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(handler)
	require.NoError(t, server.Listener.Close())
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return socket
}

// gateIn answers as a gate in state, and records the secret of each route.
func gateIn(t *testing.T, state rest.PlatformState, unsealStatus int, secrets map[string]string) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		assert.NoError(t, json.NewEncoder(w).Encode(rest.BarrierHealthResponse{State: state}))
	})
	mux.HandleFunc("POST /init", func(w http.ResponseWriter, r *http.Request) {
		var req rest.BarrierInitRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		secrets["/init"] = req.UserPIN
		assert.NoError(t, json.NewEncoder(w).Encode(rest.BarrierInitResponse{}))
	})
	mux.HandleFunc("POST /unseal", func(w http.ResponseWriter, r *http.Request) {
		var req rest.BarrierUnsealRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		secrets["/unseal"] = req.Secret
		w.WriteHeader(unsealStatus)
	})
	return mux
}

func TestAnswerGateSendsTheSecretTheStateAsksFor(t *testing.T) {
	for name, tc := range map[string]struct {
		state rest.PlatformState
		want  map[string]string
	}{
		"a new data directory": {rest.PlatformStateUninitialized, map[string]string{"/init": "s3"}},
		"a later start":        {rest.PlatformStateSealed, map[string]string{"/unseal": "s3"}},
		"an open node":         {rest.PlatformStateUnsealed, map[string]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			secrets := map[string]string{}
			answered, err := AnswerGate(t.Context(), serveGate(t, gateIn(t, tc.state, http.StatusOK, secrets)), "s3")
			require.NoError(t, err)
			assert.Equal(t, len(tc.want) > 0, answered)
			assert.Equal(t, tc.want, secrets)
		})
	}
}

func TestAnswerGateReportsARefusedSecret(t *testing.T) {
	socket := serveGate(t, gateIn(t, rest.PlatformStateSealed, http.StatusForbidden, map[string]string{}))
	answered, err := AnswerGate(t.Context(), socket, "s3")
	assert.False(t, answered)
	var refused *GateRefusedError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusForbidden, refused.Status)
}

func TestAnswerGateWaitsForNoGate(t *testing.T) {
	answered, err := AnswerGate(t.Context(), filepath.Join(t.TempDir(), "absent.sock"), "s3")
	require.NoError(t, err)
	assert.False(t, answered)
}
