// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	sdkcapabilities "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/capabilities"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// The Go SDK returns the entries the endpoint serves, field by field and in
// the endpoint's order, with a disabled operation and its reason among them.
func TestCapabilities_SDKReturnsTheEndpointsEntries(t *testing.T) {
	router := capabilitiesFixture(t)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/capabilities", nil))
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	var envelope struct {
		Payload struct {
			Capabilities []json.RawMessage `json:"capabilities"`
			Total        int               `json:"total"`
			Enabled      int               `json:"enabled"`
		} `json:"payload"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&envelope))
	raw := envelope.Payload

	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	adapter, err := sdkrest.NewWithRoundTripper(server.URL, server.Client().Transport, "")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, adapter.Close()) })
	client, err := sdkcapabilities.NewClient(adapter)
	require.NoError(t, err)

	list, err := client.List(context.Background())
	require.NoError(t, err)
	require.Equal(t, raw.Total, list.Total)
	require.Equal(t, raw.Enabled, list.Enabled)
	require.Len(t, list.Capabilities, len(raw.Capabilities))

	enabled, disabled := 0, 0
	for i, got := range list.Capabilities {
		// The entry is compared as JSON, so a field the SDK type lacks or
		// names differently shows as a difference.
		encoded, err := json.Marshal(got)
		require.NoError(t, err)
		require.JSONEqf(t, string(raw.Capabilities[i]), string(encoded), "entry %d", i)
		switch {
		case got.Enabled:
			enabled++
		case got.Reason != "":
			disabled++
		}
	}
	require.NotZero(t, enabled, "the fixture lists no enabled entry")
	require.NotZero(t, disabled, "the fixture lists no disabled entry with a reason")
}

// The SDK's names for kinds and reasons are the server's.
func TestCapabilities_SDKConstantsMatchTheServer(t *testing.T) {
	require.Equal(t, CapabilityKindService, sdkcapabilities.KindService)
	require.Equal(t, CapabilityKindRoute, sdkcapabilities.KindRoute)
	require.Equal(t, CapabilityReasonNotConfigured, sdkcapabilities.ReasonNotConfigured)
	require.Equal(t, CapabilityReasonUnimplemented, sdkcapabilities.ReasonUnimplemented)
	require.Equal(t, CapabilityReasonBlockedIntegration, sdkcapabilities.ReasonBlockedIntegration)
}
