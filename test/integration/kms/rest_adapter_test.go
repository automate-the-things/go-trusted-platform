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

package kms

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requestRecorder keeps the request bodies a test server received. The
// server's goroutines add to it while the test reads it.
type requestRecorder struct {
	mu     sync.Mutex
	bodies []map[string]interface{}
}

func (r *requestRecorder) add(body map[string]interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, body)
}

// snapshot returns the bodies received so far, in order. A recorded body is
// never changed, so the copy is safe to read while the server records more.
func (r *requestRecorder) snapshot() []map[string]interface{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.bodies)
}

// recordingREST returns an adapter on a server that answers every request
// with status and body, and the recorder of the requests it received.
func recordingREST(t *testing.T, status int, body string) (*RESTAdapter, *requestRecorder) {
	t.Helper()
	recorder := &requestRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("%s %s: decode body: %v", r.Method, r.URL.Path, err)
		}
		recorder.add(req)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return &RESTAdapter{baseURL: server.URL, httpClient: server.Client()}, recorder
}

// TestRequestRecorder_ConcurrentRequests reads the recorder while the server
// records, which the race detector fails when the two are not synchronized.
func TestRequestRecorder_ConcurrentRequests(t *testing.T) {
	adapter, recorder := recordingREST(t, http.StatusCreated,
		`{"code":201,"success":true,"payload":{"key_id":"k","version":1}}`)

	const requests = 8
	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() {
			_, err := adapter.KeyGenerate(context.Background(), KeyGenerateOptions{KeyID: "k", Algorithm: "AES-256-GCM"})
			assert.NoError(t, err)
			for _, body := range recorder.snapshot() {
				assert.Equal(t, "k", body["name"])
			}
		})
	}
	wg.Wait()
	assert.Len(t, recorder.snapshot(), requests)
}

func TestRESTAdapter_GenerateSendsTheRequestedMetadata(t *testing.T) {
	adapter, recorder := recordingREST(t, http.StatusCreated,
		`{"code":201,"success":true,"payload":{"key_id":"k","version":1}}`)

	_, err := adapter.KeyGenerate(context.Background(), KeyGenerateOptions{
		KeyID: "k", Algorithm: "AES-256-GCM", Purpose: "encrypt",
		Description: "a description", Tags: map[string]string{"team": "security"}, Owner: "an-owner",
	})
	require.NoError(t, err)

	got := recorder.snapshot()
	require.Len(t, got, 1, "the metadata travels in the generate request, never in a second one")
	assert.Equal(t, "a description", got[0]["description"])
	assert.Equal(t, map[string]interface{}{"team": "security"}, got[0]["tags"])
	assert.Equal(t, "an-owner", got[0]["owner"])
}

func TestRESTAdapter_GenerateReturnsTheRouteRefusal(t *testing.T) {
	adapter, recorder := recordingREST(t, http.StatusBadRequest,
		`{"code":400,"success":false,"error":"owner refused"}`)

	_, err := adapter.KeyGenerate(context.Background(), KeyGenerateOptions{
		KeyID: "k", Algorithm: "AES-256-GCM", Purpose: "encrypt", Name: "display", Owner: "an-owner",
	})

	var apiErr ErrRESTAPIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Len(t, recorder.snapshot(), 1, "no metadata update follows a refused generate")
}

func TestIsRESTStatus_OnlyA404ProvesAMissingKey(t *testing.T) {
	for _, tt := range []struct {
		status int
		want   bool
	}{
		{http.StatusNotFound, true},
		{http.StatusOK, false},
		{http.StatusForbidden, false},
		{http.StatusInternalServerError, false},
		{http.StatusGatewayTimeout, false},
	} {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(`{"error":"answer"}`))
			}))
			t.Cleanup(server.Close)
			adapter := &RESTAdapter{baseURL: server.URL, httpClient: server.Client()}

			_, err := adapter.KeyGet(context.Background(), "k", 0)
			assert.Equal(t, tt.want, isRESTStatus(err, http.StatusNotFound))
		})
	}

	t.Run("a request that ended before an answer", func(t *testing.T) {
		adapter, _ := recordingREST(t, http.StatusNotFound, `{}`)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := adapter.KeyGet(ctx, "k", 0)
		require.Error(t, err)
		assert.False(t, isRESTStatus(err, http.StatusNotFound))
	})
}
