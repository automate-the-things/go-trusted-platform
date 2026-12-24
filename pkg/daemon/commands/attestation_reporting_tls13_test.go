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

// attestation_reporting_tls13_test.go: the collector's node dialer speaks TLS 1.3 only (#3471).

package commands

import (
	"context"
	"crypto/tls"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/reporting"
)

func TestCollectorTLSDialer_RefusesATLS12Server(t *testing.T) {
	dial, err := collectorTLSDialer(collectorApp(t, nil), nil, quietLogger())
	require.NoError(t, err)
	cfg, err := dial(context.Background(), reporting.Endpoint{Address: "192.0.2.5:9443", ServerName: "host-05.example.internal"})
	require.NoError(t, err)
	requireRefusesTLS12Server(t, cfg)
}

// handshakeWithTLS12Server runs the client side of cfg against a server that
// speaks TLS 1.2 at most, over an in-memory pipe, and returns the client's
// handshake error. The server holds no certificate: a client that still
// offered TLS 1.2 would get past the version and fail on that instead, with
// another error.
func handshakeWithTLS12Server(t *testing.T, cfg *tls.Config) error {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	go func() {
		_ = tls.Server(server, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}).Handshake()
		_ = server.Close()
	}()
	cfg = cfg.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = "server.example.internal"
	}
	return tls.Client(client, cfg).Handshake()
}

// requireRefusesTLS12Server asserts that cfg refuses a server that speaks
// TLS 1.2 at most, on the protocol version.
func requireRefusesTLS12Server(t *testing.T, cfg *tls.Config) {
	t.Helper()
	require.NotNil(t, cfg)
	err := handshakeWithTLS12Server(t, cfg)
	require.Error(t, err)
	require.Contains(t, err.Error(), "protocol version")
}
