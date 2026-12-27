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

// registry_listener_tls13_test.go: the listener that serves the image
// registry's /v2/ speaks TLS 1.3 only, whatever floor the CA hands it (#3471).

package webservice

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/mux"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/health"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restattestation "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/attestation"
	restregistry "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/registry"
)

// ociRegistry supplies what the root routes mount: a registry backend, and no
// authentication, so the registry's own gate answers every /v2/ request with a
// denial and none reaches the backend.
type ociRegistry struct{ v1.RestHandlerRegistry }

type stubOCIBackend struct{ restregistry.OCIDistBackend }

func (ociRegistry) OCIDistBackend() restregistry.OCIDistBackend { return stubOCIBackend{} }

func (ociRegistry) HealthRegistry() health.Registry { return nil }

func (ociRegistry) AttestationReporting() *restattestation.Reporting { return nil }

func (ociRegistry) PlatformTokenMiddleware() middleware.AuthMiddleware { return nil }

func (ociRegistry) JSONWebTokenHandler() jwt.TokenHandler { return nil }

func TestStartHTTPS_RegistryRefusesATLS12Client(t *testing.T) {
	for name, tc := range map[string]struct {
		floor       uint16
		crossSigned bool
		perClient   bool
	}{
		"CA sets no floor":                      {},
		"CA sets a TLS 1.2 floor":               {floor: tls.VersionTLS12},
		"cross-signed, CA sets no floor":        {crossSigned: true},
		"cross-signed, CA sets a TLS 1.2 floor": {floor: tls.VersionTLS12, crossSigned: true},
		"CA selects a configuration per client": {floor: tls.VersionTLS12, perClient: true},
		"cross-signed, CA selects per client":   {floor: tls.VersionTLS12, crossSigned: true, perClient: true},
	} {
		t.Run(name, func(t *testing.T) {
			cert := newCert964(t, "registry-tls13")
			fromCA := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tc.floor}
			if tc.perClient {
				selected := fromCA.Clone()
				fromCA.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return selected, nil }
			}
			ca := &fakeTLSCA964{config: fromCA}
			server := newListenerServer964(t, ca)
			if tc.crossSigned {
				server.config.Certificate.ACME = &v1.ACMEIdentityConfig{
					CrossSign: &trustedca.ACMECrossSignConfig{DirectoryURL: "https://acme.example.com/directory"},
				}
			}
			server.restServiceRegistry = ociRegistry{}
			root := mux.NewRouter()
			writer := response.NewResponseWriter(server.logger, nil)
			require.NoError(t, v1.NewRouter(server.logger, nil, nil, nil, ociRegistry{}, writer).RegisterRootRoutes(root))
			server.httpServer.Handler = root
			addrs := announceListener964(server.httpServer)
			go server.startHTTPS()
			addr := <-addrs
			t.Cleanup(server.Shutdown)

			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			require.NoError(t, err)
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			get := func(path string, maxVersion uint16) (*http.Response, error) {
				transport := &http.Transport{TLSClientConfig: &tls.Config{
					RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: maxVersion,
				}}
				defer transport.CloseIdleConnections()
				client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
				resp, err := client.Get("https://" + addr + path)
				if err == nil {
					require.NoError(t, resp.Body.Close())
				}
				return resp, err
			}

			_, err = get("/v2/", tls.VersionTLS12)
			require.ErrorContains(t, err, "protocol version")

			resp, err := get("/v2/", tls.VersionTLS13)
			require.NoError(t, err)
			require.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
			require.NotEqual(t, http.StatusNotFound, resp.StatusCode, "the listener does not serve /v2/")
			resp, err = get("/no-such-route", tls.VersionTLS13)
			require.NoError(t, err)
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
		})
	}
}

// TestWithTLS13Floor_KeepsAStricterFloor: the floor is only ever raised, the
// CA's own value is not changed, and an absent configuration stays absent.
func TestWithTLS13Floor_KeepsAStricterFloor(t *testing.T) {
	const stricter = tls.VersionTLS13 + 1
	require.Equal(t, uint16(stricter), withTLS13Floor(&tls.Config{MinVersion: stricter}).MinVersion)
	fromCA := &tls.Config{MinVersion: tls.VersionTLS12}
	require.Equal(t, uint16(tls.VersionTLS13), withTLS13Floor(fromCA).MinVersion)
	require.Equal(t, uint16(tls.VersionTLS12), fromCA.MinVersion)
	require.Nil(t, withTLS13Floor(nil))
}

// TestWithTLS13Floor_CoversAPerClientConfiguration: what the CA selects for a
// client gets the floor on a clone; its refusal, or its choice of nothing, is
// passed on.
func TestWithTLS13Floor_CoversAPerClientConfiguration(t *testing.T) {
	var selected *tls.Config
	var refusal error
	cfg := withTLS13Floor(&tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return selected, refusal },
	})

	got, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.Nil(t, got)

	selected = &tls.Config{MinVersion: tls.VersionTLS12}
	got, err = cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.Equal(t, uint16(tls.VersionTLS13), got.MinVersion)
	require.Equal(t, uint16(tls.VersionTLS12), selected.MinVersion, "the CA's configuration was changed")

	refusal = errors.New("no configuration for this client")
	_, err = cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	require.ErrorIs(t, err, refusal)
}
