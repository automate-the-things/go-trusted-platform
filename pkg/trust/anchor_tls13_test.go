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

// anchor_tls13_test.go: the anchor's and the resolver's client configurations speak TLS 1.3 only (#3471).

package trust

import (
	"crypto/tls"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAnchor_TLSConfigRefusesATLS12Server(t *testing.T) {
	platform := newTestPKI(t, "platform.test")
	anchor, _ := NewAnchor(staticSource(platform.ca))
	cfg, err := anchor.TLSConfig(t.Context())
	require.NoError(t, err)
	requireRefusesTLS12Server(t, cfg)
}

func TestResolver_TLSConfigRefusesATLS12Server(t *testing.T) {
	cfg := &Config{Bootstrap: &ScopeConfig{Strategies: []Strategy{StrategyEmbedded}}}
	resolver := newTestResolver(t, cfg)
	tlsCfg, err := resolver.TLSConfig(t.Context(), ClassBootstrap, "")
	require.NoError(t, err)
	requireRefusesTLS12Server(t, tlsCfg)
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
