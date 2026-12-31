package quicbaaskms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage964_Stop(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("closes the client once and rejects a restart", func(t *testing.T) {
		client := newFakeClient(nil)
		adapter := startedAdapter(t, client)

		require.NoError(t, adapter.Stop(ctx))
		assert.True(t, client.closed)
		assert.True(t, adapter.IsClosed())
		assert.Nil(t, adapter.Client())

		client.closed = false
		require.NoError(t, adapter.Stop(ctx))
		assert.False(t, client.closed, "a second Stop must not close the client again")

		assert.Equal(t, ErrAdapterClosed, adapter.Start(ctx, nil))
	})

	t.Run("returns the client close error", func(t *testing.T) {
		client := newFakeClient(nil)
		client.closeErr = errFakeBackend
		adapter := startedAdapter(t, client)

		assert.ErrorIs(t, adapter.Stop(ctx), errFakeBackend)
		assert.True(t, adapter.IsClosed())
	})

	t.Run("tolerates a nil client", func(t *testing.T) {
		adapter := startedAdapter(t, nil)
		require.NoError(t, adapter.Stop(ctx))
		assert.True(t, adapter.IsClosed())
	})
}

func TestCoverage964_StartWhenAlreadyStarted(t *testing.T) {
	t.Parallel()

	client := newFakeClient(nil)
	adapter := startedAdapter(t, client)

	// The embedded service is nil, so a second createClient would fail;
	// Start must return before reaching it and keep the existing client.
	require.NoError(t, adapter.Start(context.Background(), nil))
	assert.Same(t, client, adapter.Client())
}

func TestCoverage964_CreateClientRejectsMissingEndpoint(t *testing.T) {
	t.Parallel()

	logger := logging.NewLogger(slog.LevelDebug, nil)
	tests := []struct {
		transport Transport
		want      error
	}{
		{TransportUnix, ErrMissingUnixSocket},
		{TransportGRPC, ErrMissingAddress},
		{TransportREST, ErrMissingAddress},
		{TransportQUIC, ErrMissingAddress},
		{TransportMCP, ErrMissingAddress},
		{Transport("carrier-pigeon"), ErrUnsupportedTransport{Transport: "carrier-pigeon"}},
	}

	for _, tt := range tests {
		t.Run(tt.transport.String(), func(t *testing.T) {
			adapter, err := NewAdapter(DefaultConfig(), logger)
			require.NoError(t, err)
			// Bypass Validate to reach the createClient guards directly.
			adapter.config = &Config{Transport: tt.transport}

			assert.Equal(t, tt.want, adapter.Start(context.Background(), nil))
			assert.False(t, adapter.IsStarted())
		})
	}
}

// writeTestCA writes a self-signed CA certificate to a temp file and returns
// its path, so the SDK's TLS loader has a real PEM to parse.
func writeTestCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "coverage-964 test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return path
}

func TestCoverage964_StartRemoteTransports(t *testing.T) {
	t.Parallel()

	logger := logging.NewLogger(slog.LevelDebug, nil)
	caPath := writeTestCA(t)
	socket := filepath.Join(shortSocketDir(t), "quicbaas.sock")
	tests := []struct {
		name string
		cfg  *Config
	}{
		{"unix with tls", &Config{
			Transport:      TransportUnix,
			UnixSocket:     socket,
			RequestTimeout: time.Second,
			TLS:            &TLSConfig{CACert: caPath},
		}},
		{"grpc with tls and pool", &Config{
			Transport:      TransportGRPC,
			Address:        "127.0.0.1:1",
			RequestTimeout: time.Second,
			TLS:            &TLSConfig{CACert: caPath},
			Pool:           &PoolConfig{MinConnections: 1, MaxConnections: 2, MaxIdleTime: time.Minute},
		}},
		{"rest", &Config{Transport: TransportREST, Address: "http://127.0.0.1:1", RequestTimeout: time.Second}},
		{"quic", &Config{Transport: TransportQUIC, Address: "127.0.0.1:1", RequestTimeout: time.Second}},
		{"mcp", &Config{Transport: TransportMCP, Address: "http://127.0.0.1:1", RequestTimeout: time.Second}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adapter, err := NewAdapter(DefaultConfig(), logger)
			require.NoError(t, err)
			adapter.config = tt.cfg

			require.NoError(t, adapter.Start(context.Background(), nil))
			assert.True(t, adapter.IsStarted())
			assert.NotNil(t, adapter.Client())
			require.NoError(t, adapter.Stop(context.Background()))
			assert.Nil(t, adapter.Client())
		})
	}
}

func TestCoverage964_StartRemoteFailsWithoutUsableTLS(t *testing.T) {
	t.Parallel()

	logger := logging.NewLogger(slog.LevelDebug, nil)
	missing := filepath.Join(t.TempDir(), "absent-ca.pem")
	tests := []struct {
		name string
		cfg  *Config
	}{
		// gRPC-based transports refuse to dial without TLS at all.
		{"unix without tls", &Config{Transport: TransportUnix, UnixSocket: filepath.Join(shortSocketDir(t), "s.sock")}},
		{"grpc without tls", &Config{Transport: TransportGRPC, Address: "127.0.0.1:1", TLS: &TLSConfig{}}},
		// Every transport fails when the configured CA file cannot be read.
		{"grpc missing ca", &Config{Transport: TransportGRPC, Address: "127.0.0.1:1", TLS: &TLSConfig{CACert: missing}}},
		{"rest missing ca", &Config{Transport: TransportREST, Address: "127.0.0.1:1", TLS: &TLSConfig{CACert: missing}}},
		{"quic missing ca", &Config{Transport: TransportQUIC, Address: "127.0.0.1:1", TLS: &TLSConfig{CACert: missing}}},
		{"mcp missing ca", &Config{Transport: TransportMCP, Address: "127.0.0.1:1", TLS: &TLSConfig{CACert: missing}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adapter, err := NewAdapter(DefaultConfig(), logger)
			require.NoError(t, err)
			adapter.config = tt.cfg

			require.Error(t, adapter.Start(context.Background(), nil))
			assert.False(t, adapter.IsStarted())
			assert.Nil(t, adapter.Client())
		})
	}
}
