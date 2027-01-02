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

package webservice

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMutualTLSClientGet_Success(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)

	// Create a test server
	expectedBody := "test response body"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(expectedBody))
	}))
	defer server.Close()

	// Create client without custom transport (for testing plain HTTP)
	client := MutualTLSClient{
		logger: logger,
		http:   *http.DefaultClient,
	}

	body, err := client.Get(server.URL)

	require.NoError(t, err)
	assert.Equal(t, expectedBody, string(body))
}

func TestMutualTLSClientGet_ServerErrorResponse(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("server error"))
	}))
	defer server.Close()

	client := MutualTLSClient{
		logger: logger,
		http:   *http.DefaultClient,
	}

	body, err := client.Get(server.URL)

	// HTTP errors don't cause an error return from Get
	require.NoError(t, err)
	assert.Equal(t, "server error", string(body))
}

func TestMutualTLSClientGet_InvalidURL(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)

	client := MutualTLSClient{
		logger: logger,
		http:   *http.DefaultClient,
	}

	body, err := client.Get("://invalid-url")

	assert.Error(t, err)
	assert.Nil(t, body)
}

func TestNewMutalTLSClient_WithRootCAsPool(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	pool := x509.NewCertPool()

	// Construct with a non-nil pool; verify the TLS transport carries it.
	client := NewMutalTLSClient(context.Background(), logger, nil, nil, pool)

	tr, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.http.Transport)
	}
	if tr.TLSClientConfig == nil {
		t.Fatal("TLSClientConfig must not be nil when RootCAs pool is provided")
	}
	assert.Equal(t, pool, tr.TLSClientConfig.RootCAs, "RootCAs must match the provided pool")
	// GetClientCertificate must be wired even when ca is nil (it will error at handshake time,
	// but the function pointer must be non-nil so the transport uses it).
	assert.NotNil(t, tr.TLSClientConfig.GetClientCertificate)
}

func TestNewMutalTLSClient_NilRootCAsUsesSystemRoots(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)

	// Construct with a nil pool; verify RootCAs remains nil (system roots).
	client := NewMutalTLSClient(context.Background(), logger, nil, nil, nil)

	tr, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.http.Transport)
	}
	if tr.TLSClientConfig == nil {
		t.Fatal("TLSClientConfig must not be nil")
	}
	// A nil RootCAs means the OS trust store is used.
	assert.Nil(t, tr.TLSClientConfig.RootCAs, "RootCAs must be nil when no pool is provided")
	// Links between the platform's own parts speak TLS 1.3 only.
	assert.Equal(t, uint16(tls.VersionTLS13), tr.TLSClientConfig.MinVersion, "MinVersion must be TLS 1.3")
}

// NewMutalTLSClient test

func TestNewMutalTLSClient_CreatesClient(t *testing.T) {
	logger := newTestLogger()

	attrs := &xkmssdk.KeyAttributes{
		CN: "test-client",
	}

	client := NewMutalTLSClient(context.Background(), logger, nil, attrs, nil)

	assert.NotNil(t, client.logger)
	assert.Nil(t, client.ca)
}

// certificate method test

func TestCertificate_Success(t *testing.T) {
	logger := logging.DefaultLogger()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client-cert"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	client := MutualTLSClient{
		logger: logger,
		ca: &mockCAForCert{
			cert: cert,
		},
	}

	attrs := &xkmssdk.KeyAttributes{CN: "client-cert"}
	tlsCert, err := client.certificate(context.Background(), attrs)
	require.NoError(t, err)
	require.NotNil(t, tlsCert)
	assert.Equal(t, cert.Raw, tlsCert.Certificate[0])
}

func TestCertificate_Error(t *testing.T) {
	logger := logging.DefaultLogger()

	client := MutualTLSClient{
		logger: logger,
		ca: &mockCAForCert{
			certErr: errors.New("certificate not found"),
		},
	}

	attrs := &xkmssdk.KeyAttributes{CN: "nonexistent"}
	_, err := client.certificate(context.Background(), attrs)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "certificate not found")
}
