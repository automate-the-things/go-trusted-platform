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

package provisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestCertificate creates a self-signed certificate for testing
func generateTestCertificate(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert, privateKey
}

// startTLSTestServer creates an httptest TLS server configured with a test
// TLS bundle and returns the server along with the CA pool that clients
// should use to verify the server certificate.
func startTLSTestServer(t *testing.T, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()

	bundle := testutil.GenerateTestTLSBundle(t)

	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{bundle.ServerCert},
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	return server, bundle.CAPool
}

func TestNewClient_NilConfig(t *testing.T) {
	logger := logging.DefaultLogger()
	client, err := NewClient(nil, logger)
	assert.ErrorIs(t, err, ErrInvalidResponse)
	assert.Nil(t, client)
}

func TestNewClient_MissingCertificate(t *testing.T) {
	caPool := x509.NewCertPool()

	config := &ClientConfig{
		ServerURL:  "https://server.example.com:8443",
		CACertPool: caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	assert.ErrorIs(t, err, ErrMissingCertificate)
	assert.Nil(t, client)
}

func TestNewClient_MissingPrivateKey(t *testing.T) {
	cert, _ := generateTestCertificate(t, "test-device")
	caPool := x509.NewCertPool()
	caPool.AddCert(cert)

	config := &ClientConfig{
		ServerURL:   "https://server.example.com:8443",
		Certificate: cert,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	assert.ErrorIs(t, err, ErrMissingPrivateKey)
	assert.Nil(t, client)
}

func TestNewClient_MissingCABundle(t *testing.T) {
	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   "https://server.example.com:8443",
		Certificate: cert,
		PrivateKey:  key,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	assert.ErrorIs(t, err, ErrMissingCABundle)
	assert.Nil(t, client)
}

func TestFetchProfile_Success(t *testing.T) {
	// Create test server
	expectedProfile := ProfileResponse{
		SerialNumber: "TEST-SERIAL-001",
		AdmittedNetwork: NetworkConfig{
			VLAN:    100,
			UseDHCP: true,
			Gateway: "192.0.2.1",
			DNS:     []string{"8.8.8.8"},
		},
		ACLs: []ACLConfig{
			{
				Name:     "allow-https",
				Priority: 100,
				Match:    map[string]string{"tcp_dst": "443"},
				Action:   "allow",
			},
		},
	}

	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/device/profile", r.URL.Path)
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Accept"))

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(expectedProfile); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))

	// Create client with test server's CA
	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
		Timeout:     5 * time.Second,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	profile, err := client.FetchProfile(ctx)
	require.NoError(t, err)
	assert.Equal(t, expectedProfile.SerialNumber, profile.SerialNumber)
	assert.Equal(t, expectedProfile.AdmittedNetwork.VLAN, profile.AdmittedNetwork.VLAN)
	assert.Equal(t, expectedProfile.AdmittedNetwork.UseDHCP, profile.AdmittedNetwork.UseDHCP)
}

func TestFetchProfile_ServerError(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error": "profile not found"}`))
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	profile, err := client.FetchProfile(ctx)
	assert.ErrorIs(t, err, ErrServerError)
	assert.Nil(t, profile)
}

func TestFetchProfile_InvalidJSON(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{invalid json}`))
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	profile, err := client.FetchProfile(ctx)
	assert.ErrorIs(t, err, ErrInvalidResponse)
	assert.Nil(t, profile)
}

func TestActivate_Success(t *testing.T) {
	expectedResponse := ActivateResponse{
		Status:         "activated",
		VLAN:           100,
		TransitionedAt: time.Now().UTC(),
	}

	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/device/activate", r.URL.Path)
		assert.Equal(t, http.MethodPost, r.Method)

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(expectedResponse); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	resp, err := client.Activate(ctx)
	require.NoError(t, err)
	assert.Equal(t, "activated", resp.Status)
	assert.Equal(t, uint16(100), resp.VLAN)
}

func TestActivate_ServerError(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		if _, err := w.Write([]byte(`{"error": "internal error"}`)); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	resp, err := client.Activate(ctx)
	assert.ErrorIs(t, err, ErrServerError)
	assert.Nil(t, resp)
}

func TestActivate_InvalidJSON(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(`{bad json response}`)); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	resp, err := client.Activate(ctx)
	assert.ErrorIs(t, err, ErrInvalidResponse)
	assert.Nil(t, resp)
}

func TestFetchProfileAndActivate_Success(t *testing.T) {
	callCount := 0

	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/api/v1/device/profile":
			assert.Equal(t, http.MethodGet, r.Method)
			if err := json.NewEncoder(w).Encode(ProfileResponse{
				SerialNumber: "TEST-001",
				AdmittedNetwork: NetworkConfig{
					VLAN:     200,
					UseDHCP:  false,
					StaticIP: "203.0.113.10/24",
					Gateway:  "203.0.113.1",
				},
			}); err != nil {
				t.Errorf("encode profile response: %v", err)
			}
		case "/api/v1/device/activate":
			assert.Equal(t, http.MethodPost, r.Method)
			if err := json.NewEncoder(w).Encode(ActivateResponse{
				Status:         "activated",
				VLAN:           200,
				TransitionedAt: time.Now().UTC(),
			}); err != nil {
				t.Errorf("encode activate response: %v", err)
			}
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	profile, activateResp, err := client.FetchProfileAndActivate(ctx)
	require.NoError(t, err)

	assert.Equal(t, 2, callCount, "should call both profile and activate endpoints")
	assert.Equal(t, "TEST-001", profile.SerialNumber)
	assert.Equal(t, uint16(200), profile.AdmittedNetwork.VLAN)
	assert.Equal(t, "activated", activateResp.Status)
}

func TestFetchProfileAndActivate_ProfileFetchFails(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	profile, activateResp, err := client.FetchProfileAndActivate(ctx)
	assert.Error(t, err)
	assert.Nil(t, profile)
	assert.Nil(t, activateResp)
}

func TestFetchProfileAndActivate_ActivationFails(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/api/v1/device/profile":
			if err := json.NewEncoder(w).Encode(ProfileResponse{
				SerialNumber: "TEST-001",
				AdmittedNetwork: NetworkConfig{
					VLAN: 100,
				},
			}); err != nil {
				t.Errorf("encode profile response: %v", err)
			}
		case "/api/v1/device/activate":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	profile, activateResp, err := client.FetchProfileAndActivate(ctx)
	assert.Error(t, err)
	assert.NotNil(t, profile, "profile should be returned even if activation fails")
	assert.Nil(t, activateResp)
}

func TestClient_ContextCancellation(t *testing.T) {
	requestArrived := make(chan struct{}, 1)
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestArrived <- struct{}{}
		// A server that never answers: only the client giving up ends this request.
		<-r.Context().Done()
	}))

	cert, key := generateTestCertificate(t, "test-device")

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
		Timeout:     5 * time.Second,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	// Cancel once the server holds the request, rather than waiting out a deadline.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-requestArrived:
			cancel()
		case <-ctx.Done():
		}
	}()

	profile, err := client.FetchProfile(ctx)
	assert.Error(t, err)
	assert.Nil(t, profile)
}

func TestClient_Close(t *testing.T) {
	cert, key := generateTestCertificate(t, "test-device")
	caPool := x509.NewCertPool()
	caPool.AddCert(cert)

	config := &ClientConfig{
		ServerURL:   "https://server.example.com:8443",
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	err = client.Close()
	assert.NoError(t, err)
}

// TestMTLSVerification tests that the client properly presents the IDevID certificate
func TestMTLSVerification(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)

	// Create server with client cert verification
	clientCert, clientKey := generateTestCertificate(t, "test-device-idevid")

	clientCAPool := x509.NewCertPool()
	clientCAPool.AddCert(clientCert) // Trust client cert

	var receivedCert *x509.Certificate

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			receivedCert = r.TLS.PeerCertificates[0]
		}
		if err := json.NewEncoder(w).Encode(ProfileResponse{
			SerialNumber: "TEST-001",
		}); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))

	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{bundle.ServerCert},
		ClientAuth:   tls.RequestClientCert,
		ClientCAs:    clientCAPool,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	config := &ClientConfig{
		ServerURL:   server.URL,
		Certificate: clientCert,
		PrivateKey:  clientKey,
		CACertPool:  bundle.CAPool,
	}

	logger := logging.DefaultLogger()
	client, err := NewClient(config, logger)
	require.NoError(t, err)

	ctx := context.Background()
	_, err = client.FetchProfile(ctx)
	require.NoError(t, err)

	// Verify the server received our client certificate
	require.NotNil(t, receivedCert, "server should have received client certificate")
	assert.Equal(t, "test-device-idevid", receivedCert.Subject.CommonName)
}

func TestDefaultClientConfig(t *testing.T) {
	config := DefaultClientConfig()
	assert.NotNil(t, config)
	assert.Equal(t, 30*time.Second, config.Timeout)
	assert.Equal(t, "", config.ServerURL)
	assert.Nil(t, config.Certificate)
	assert.Nil(t, config.PrivateKey)
	assert.Nil(t, config.CACertPool)
}

// TestClient_FetchConfiguration proves the client asks with its certificate
// alone, returns the delivered document, and types every other answer.
func TestClient_FetchConfiguration(t *testing.T) {
	const delivered = `{"serialNumber":"CFG-1","config":{"hostname":"only-for-cfg-1"}}`
	cases := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"delivered", http.StatusOK, delivered, nil},
		{"none bound", http.StatusNotFound, `{}`, ErrConfigurationNotBound},
		{"refused", http.StatusForbidden, `{"error":"body-not-for-the-log"}`, ErrServerError},
		{"not JSON", http.StatusOK, `body-not-for-the-log`, ErrInvalidResponse},
		{"null configuration", http.StatusOK, `{"serialNumber":"CFG-1","config":null}`, ErrInvalidResponse},
		{"oversized", http.StatusOK, delivered + strings.Repeat(" ", MaxConfigurationResponse), ErrInvalidResponse},
		{"no configuration", http.StatusOK, `{"serialNumber":"CFG-1"}`, ErrInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := generateTestCertificate(t, "cfg-device")
			server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/api/v1/device/configuration", r.URL.Path)
				assert.Empty(t, r.URL.RawQuery)
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.Empty(t, body)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			var log bytes.Buffer
			client, err := NewClient(&ClientConfig{
				ServerURL:   server.URL,
				Certificate: cert,
				PrivateKey:  key,
				CACertPool:  caPool,
			}, logging.NewLogger(slog.LevelDebug, &log))
			require.NoError(t, err)

			got, err := client.FetchConfiguration(context.Background())
			assert.NotContains(t, log.String(), "only-for-cfg-1")
			assert.NotContains(t, log.String(), "body-not-for-the-log")
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				assert.NotContains(t, err.Error(), "body-not-for-the-log")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "CFG-1", got.SerialNumber)
			assert.JSONEq(t, `{"hostname":"only-for-cfg-1"}`, string(got.Config))
		})
	}
}

// TestClient_FetchConfiguration_TruncatedBody proves that the status decides a
// refusal whose body is cut, and that a cut configuration is never delivered,
// even when what arrived decodes.
func TestClient_FetchConfiguration_TruncatedBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		want   error
	}{
		{"none bound", http.StatusNotFound, ErrConfigurationNotBound},
		{"refused", http.StatusForbidden, ErrServerError},
		{"delivered", http.StatusOK, ErrConnectionFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := generateTestCertificate(t, "cfg-device")
			server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "4096")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"serialNumber":"CFG-1","config":{"hostname":"cut"}}`))
			}))
			client, err := NewClient(&ClientConfig{
				ServerURL:   server.URL,
				Certificate: cert,
				PrivateKey:  key,
				CACertPool:  caPool,
			}, logging.NewLogger(slog.LevelDebug, io.Discard))
			require.NoError(t, err)

			got, err := client.FetchConfiguration(context.Background())
			require.ErrorIs(t, err, tc.want)
			assert.Nil(t, got)
		})
	}
}

// TestGetConfiguration_HTTPSOriginOnly proves that nothing is sent to, or
// accepted from, a peer that is not the configured https origin.
func TestGetConfiguration_HTTPSOriginOnly(t *testing.T) {
	const delivered = `{"serialNumber":"CFG-1","config":{}}`
	var strayCalls atomic.Int32
	stray := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		strayCalls.Add(1)
		_, _ = w.Write([]byte(delivered))
	})
	plain := httptest.NewServer(stray)
	defer plain.Close()
	// The client trusts this server's certificate: the origin alone refuses it.
	other := httptest.NewTLSServer(stray)
	defer other.Close()

	for name, serverURL := range map[string]string{
		"plaintext URL": plain.URL,
		"no scheme":     strings.TrimPrefix(plain.URL, "http:"),
		"no host":       "https://",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := GetConfiguration(context.Background(), other.Client(), serverURL)
			require.ErrorIs(t, err, ErrConfigurationOrigin)
		})
	}

	redirecting := func(target string) *httptest.Server {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/moved" {
				_, _ = w.Write([]byte(delivered))
				return
			}
			http.Redirect(w, r, target, http.StatusFound)
		}))
		t.Cleanup(server.Close)
		return server
	}
	for name, target := range map[string]string{
		"redirect to plaintext":          plain.URL,
		"redirect to another https port": other.URL,
	} {
		t.Run(name, func(t *testing.T) {
			server := redirecting(target)
			_, _, err := GetConfiguration(context.Background(), server.Client(), server.URL)
			require.ErrorIs(t, err, ErrConfigurationOrigin)
		})
	}
	assert.Zero(t, strayCalls.Load(), "no request reaches another origin")

	t.Run("redirect within the origin", func(t *testing.T) {
		server := redirecting("/moved")
		status, body, err := GetConfiguration(context.Background(), server.Client(), server.URL+"/")
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, delivered, string(body))
	})
	t.Run("redirect loop", func(t *testing.T) {
		server := redirecting(ConfigurationPath)
		_, _, err := GetConfiguration(context.Background(), server.Client(), server.URL)
		require.ErrorIs(t, err, ErrConnectionFailed)
	})
}

func TestSameHTTPSOrigin(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://cp.example", "https://CP.example:443/x", true},
		{"https://cp.example:8443", "https://cp.example:8443", true},
		{"https://cp.example", "https://cp.example:8443", false},
		{"https://cp.example", "https://cp.example.evil", false},
		{"https://cp.example", "http://cp.example:443", false},
		// EqualFold calls the final and the medial sigma equal; IDNA gives
		// them two ASCII names.
		{"https://βόλος.example", "https://βόλοσ.example", false},
		{"https://βόλος.example", "https://ΒΌΛΟς.example:443/x", true},
		{"https://βόλος.example", "https://xn--nxasmm1c.example", true},
		{"https://βόλος.example", "https://xn--nxasmq6b.example", false},
		{"https://bücher.example", "https://BÜCHER.example", true},
		{"https://bücher.example", "https://XN--bcher-kva.example", true},
		// A joiner outside its context has no ASCII form, on either side.
		{"https://a\u200db.example", "https://a\u200db.example", false},
		{"https://[2001:DB8::1]", "https://[2001:db8::1]:443", true},
		{"https://cp_1.example", "https://CP_1.example", true},
	} {
		a, err := url.Parse(tc.a)
		require.NoError(t, err)
		b, err := url.Parse(tc.b)
		require.NoError(t, err)
		assert.Equal(t, tc.want, sameHTTPSOrigin(a, b), "%s and %s", tc.a, tc.b)
	}
}

// TestGetConfiguration_Bounded proves the response limit at its edge. The
// padding is valid JSON, so only the bound can refuse it.
func TestGetConfiguration_Bounded(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status, size int
		want         error
	}{
		{"at the limit", http.StatusOK, MaxConfigurationResponse, nil},
		{"above the limit", http.StatusOK, MaxConfigurationResponse + 1, ErrInvalidResponse},
		{"a refusal is cut", http.StatusForbidden, MaxConfigurationResponse + 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write(append([]byte("{}"), bytes.Repeat([]byte(" "), tc.size-2)...))
			}))
			defer server.Close()
			status, body, err := GetConfiguration(context.Background(), server.Client(), server.URL)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				assert.Nil(t, body)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.status, status)
			assert.Len(t, body, MaxConfigurationResponse)
		})
	}
}

func TestHeartbeat_Success(t *testing.T) {
	expected := HeartbeatResponse{
		DeviceID:   970392025956353,
		Serial:     "HB-DEVICE-1",
		ReceivedAt: time.Now().UTC().Truncate(time.Second),
	}

	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/device/heartbeat", r.URL.Path)
		assert.Equal(t, http.MethodPost, r.Method)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(expected); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))

	cert, key := generateTestCertificate(t, "hb-device")
	client, err := NewClient(&ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}, logging.DefaultLogger())
	require.NoError(t, err)

	resp, err := client.Heartbeat(context.Background())
	require.NoError(t, err)
	assert.Equal(t, expected.DeviceID, resp.DeviceID)
	assert.Equal(t, expected.Serial, resp.Serial)
	assert.Equal(t, expected.ReceivedAt, resp.ReceivedAt.Truncate(time.Second))
}

func TestHeartbeat_ServerError(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "device not found", http.StatusNotFound)
	}))

	cert, key := generateTestCertificate(t, "hb-device")
	client, err := NewClient(&ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}, logging.DefaultLogger())
	require.NoError(t, err)

	_, err = client.Heartbeat(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrServerError)
}

func TestHeartbeat_InvalidResponse(t *testing.T) {
	server, caPool := startTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("not-json"))
	}))

	cert, key := generateTestCertificate(t, "hb-device")
	client, err := NewClient(&ClientConfig{
		ServerURL:   server.URL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}, logging.DefaultLogger())
	require.NoError(t, err)

	_, err = client.Heartbeat(context.Background())
	assert.ErrorIs(t, err, ErrInvalidResponse)
}

// TestHeartbeat_IntermediateChainPresented proves the client presents
// the FULL configured chain: the server trusts only the root, the
// client leaf is signed by an intermediate, and mTLS succeeds only
// because the intermediate travels with the leaf via TLSCertificate.
func TestHeartbeat_IntermediateChainPresented(t *testing.T) {
	// Root CA.
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "chain-root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	// Intermediate CA.
	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "chain-intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	require.NoError(t, err)
	intCert, err := x509.ParseCertificate(intDER)
	require.NoError(t, err)

	// Leaf signed by the intermediate.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "chain-device-1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &leafKey.PublicKey, intKey)
	require.NoError(t, err)
	leafCert, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	// Server trusts ONLY the root for client auth.
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(rootCert)

	bundle := testutil.GenerateTestTLSBundle(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NotEmpty(t, r.TLS.VerifiedChains)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(HeartbeatResponse{Serial: "chain-device-1", ReceivedAt: time.Now()})
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{bundle.ServerCert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	chain := tls.Certificate{
		Certificate: [][]byte{leafDER, intDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	client, err := NewClient(&ClientConfig{
		ServerURL:      server.URL,
		Certificate:    leafCert,
		PrivateKey:     leafKey,
		CACertPool:     bundle.CAPool,
		TLSCertificate: &chain,
	}, logging.DefaultLogger())
	require.NoError(t, err)

	resp, err := client.Heartbeat(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "chain-device-1", resp.Serial)
}
