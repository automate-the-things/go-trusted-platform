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

package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
)

// storingTPM is a simulated TPM with a certificate store for the IDevID.
type storingTPM struct{ *anchorTPM }

func (s *storingTPM) ProvisionIDevIDCert(cert *x509.Certificate) error {
	s.idevid = cert
	return nil
}

// storingCA resolves the platform root and accepts what enrollment issued.
type storingCA struct{ *anchorCA }

func (*storingCA) ImportCertificate(context.Context, *x509.Certificate) error { return nil }

// configurationServer is a control plane that records the requests a device
// makes after enrollment, each with the common name of its certificate.
type configurationServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
}

func newConfigurationServer(t *testing.T, issuer *testIssuer, configurationStatus int) *configurationServer {
	t.Helper()
	server := &configurationServer{}
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			server.mu.Lock()
			server.requests = append(server.requests,
				r.Method+" "+r.URL.Path+" "+r.TLS.PeerCertificates[0].Subject.CommonName)
			server.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	routes := http.NewServeMux()
	routes.HandleFunc(provisioning.ConfigurationPath, answer(configurationStatus,
		`{"serialNumber":"`+activationSerial+`","config":{"platform":{"hostname":"node-1"}}}`))
	routes.HandleFunc("/api/v1/device/profile", answer(http.StatusOK,
		`{"serialNumber":"`+activationSerial+`","admittedNetwork":{"vlan":200}}`))
	routes.HandleFunc("/api/v1/device/activate", answer(http.StatusOK,
		`{"status":"activated","vlan":200}`))

	server.Server = httptest.NewUnstartedServer(routes)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{issuer.issueServer(t)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    issuer.pool(),
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func (s *configurationServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// TestEnrollIdentity_FetchesTheConfigurationBeforeActivation proves that a
// machine asks for its configuration with the IDevID enrollment just issued,
// before it activates, and that a machine without one still activates.
func TestEnrollIdentity_FetchesTheConfigurationBeforeActivation(t *testing.T) {
	idevid := newSimulatedIDevID(t)
	pub, err := idevid.TPM.IDevID()
	require.NoError(t, err)
	issuer := newTestIssuer(t)
	cert := issuer.issueClient(t, activationSerial, pub, activationTenant)

	for name, status := range map[string]int{
		"a device with a configuration": http.StatusOK,
		"a device bound to no profile":  http.StatusNotFound,
		"a server fault":                http.StatusInternalServerError,
	} {
		t.Run(name, func(t *testing.T) {
			server := newConfigurationServer(t, issuer, status)
			app := newIDevIDApp(t, idevid)
			require.NoError(t, config.DecodeYAML([]byte(
				"acme:\n  client:\n    enrollment:\n      challenge: enroll-01\n"), app))
			app.ACMEConfig.Client.DirectoryURL = server.URL + "/acme/directory"
			app.Hostname = "node-1.example"
			app.TPM = &storingTPM{&anchorTPM{TrustedPlatformModule: idevid.TPM}}
			app.CA = &storingCA{&anchorCA{roots: []*x509.Certificate{issuer.cert}}}
			app.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
				return &enrolledIdentity{chain: []*x509.Certificate{issuer.cert}, idevid: cert}, nil
			}

			got, err := app.EnrollIdentity(context.Background())

			require.NoError(t, err)
			assert.Same(t, cert, got)
			assert.Equal(t, []string{
				"GET /api/v1/device/configuration " + activationSerial,
				"GET /api/v1/device/profile " + activationSerial,
				"POST /api/v1/device/activate " + activationSerial,
			}, server.seen())
		})
	}
}

func TestFetchConfiguration_NeedsACertificateAndAServer(t *testing.T) {
	_, err := (&App{}).FetchConfiguration(context.Background(), nil)
	require.ErrorIs(t, err, provisioning.ErrMissingCertificate)

	configuration, err := (&App{}).FetchConfiguration(context.Background(), &x509.Certificate{})
	require.NoError(t, err)
	assert.Nil(t, configuration)
}
