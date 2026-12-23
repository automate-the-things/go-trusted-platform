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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingREST returns an adapter on a server that answers every request
// with status and body, and the requests it received, in order.
func recordingREST(t *testing.T, status int, body string) (*RESTAdapter, *[]map[string]interface{}) {
	t.Helper()
	var got []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("%s %s: decode body: %v", r.Method, r.URL.Path, err)
		}
		got = append(got, req)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return &RESTAdapter{baseURL: server.URL, httpClient: server.Client()}, &got
}

func TestRESTAdapter_GenerateSendsTheRequestedMetadata(t *testing.T) {
	adapter, got := recordingREST(t, http.StatusCreated,
		`{"code":201,"success":true,"payload":{"key_id":"k","version":1}}`)

	_, err := adapter.KeyGenerate(context.Background(), KeyGenerateOptions{
		KeyID: "k", Algorithm: "AES-256-GCM", Purpose: "encrypt",
		Description: "a description", Tags: map[string]string{"team": "security"}, Owner: "an-owner",
	})
	require.NoError(t, err)

	require.Len(t, *got, 1, "the metadata travels in the generate request, never in a second one")
	assert.Equal(t, "a description", (*got)[0]["description"])
	assert.Equal(t, map[string]interface{}{"team": "security"}, (*got)[0]["tags"])
	assert.Equal(t, "an-owner", (*got)[0]["owner"])
}

func TestRESTAdapter_GenerateReturnsTheRouteRefusal(t *testing.T) {
	adapter, got := recordingREST(t, http.StatusBadRequest,
		`{"code":400,"success":false,"error":"owner refused"}`)

	_, err := adapter.KeyGenerate(context.Background(), KeyGenerateOptions{
		KeyID: "k", Algorithm: "AES-256-GCM", Purpose: "encrypt", Name: "display", Owner: "an-owner",
	})

	var apiErr ErrRESTAPIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Len(t, *got, 1, "no metadata update follows a refused generate")
}
