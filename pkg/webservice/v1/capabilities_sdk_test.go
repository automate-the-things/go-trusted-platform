// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// The Go SDK returns exactly the entries the endpoint serves, the disabled
// ones included with their reason (#2050).
func TestCapabilities_GoSDKReturnsTheEndpointsEntries(t *testing.T) {
	router := capabilitiesFixture(t)
	router.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).Methods(http.MethodGet)
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)

	resp, err := server.Client().Get(server.URL + "/api/v1/capabilities")
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var served struct {
		Payload struct {
			Capabilities []json.RawMessage `json:"capabilities"`
		} `json:"payload"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&served))

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := platform.NewClient(context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolREST),
		platform.WithRESTAddr(server.URL),
		platform.WithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })

	got, err := client.Capabilities(context.Background())
	require.NoError(t, err)
	require.Len(t, got, len(served.Payload.Capabilities))
	for i, entry := range got {
		// Compared as JSON, so a field the SDK type lacks fails here.
		encoded, err := json.Marshal(entry)
		require.NoError(t, err)
		require.JSONEq(t, string(served.Payload.Capabilities[i]), string(encoded))
	}
	require.Contains(t, got, platform.Capability{
		Op: "dns", Kind: platform.CapabilityKindService, Service: "dns",
		Reason: CapabilityReasonNotConfigured + "dns",
	})
	require.Contains(t, got, platform.Capability{
		Op: "GET /api/v1/quicbaas/kv", Kind: platform.CapabilityKindRoute,
		Reason: CapabilityReasonBlockedIntegration,
	})
}
