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

// transport_auth_tls13_test.go: the server configuration REST, gRPC and MCP
// share speaks TLS 1.3 only (#3471).

package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewServerTLSConfig_RefusesATLS12Client(t *testing.T) {
	for _, transport := range []string{transportREST, transportGRPCTCP, transportMCP} {
		t.Run(transport, func(t *testing.T) {
			cfg, err := newServerTLSConfig(DefaultConfig(), transport, testServerTLSCertificate(t))
			require.NoError(t, err)
			err = handshakeAsTLS12Client(t, cfg)
			require.Error(t, err)
			require.Contains(t, err.Error(), "unsupported versions")
		})
	}
}

// TestHandshakeAsTLS12Client_SucceedsAgainstATLS12Floor proves the TLS 1.2
// client is refused above only for its version: put the server's floor back
// to TLS 1.2 and the same client completes the handshake.
func TestHandshakeAsTLS12Client_SucceedsAgainstATLS12Floor(t *testing.T) {
	cfg, err := newServerTLSConfig(DefaultConfig(), transportREST, testServerTLSCertificate(t))
	require.NoError(t, err)
	cfg.MinVersion = tls.VersionTLS12
	require.NoError(t, handshakeAsTLS12Client(t, cfg))
}

// handshakeAsTLS12Client runs the server side of cfg against a client that
// speaks TLS 1.2 at most, over an in-memory pipe, and returns the server's
// handshake error.
func handshakeAsTLS12Client(t *testing.T, cfg *tls.Config) error {
	t.Helper()
	// The client trusts the server's own certificate and names the host in
	// it, so the protocol version is the only thing that can fail.
	leaf, err := x509.ParseCertificate(testServerTLSCertificate(t).Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	go func() {
		_ = tls.Client(client, &tls.Config{
			ServerName: "localhost",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		}).Handshake()
		_ = client.Close()
	}()
	return tls.Server(server, cfg).Handshake()
}
