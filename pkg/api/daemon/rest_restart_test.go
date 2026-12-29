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

package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDaemon_RetryServesREST asserts that a daemon start that fails after the
// REST server came up can be retried: the rollback shut that server down, and
// the retry must serve REST again instead of reporting a dead listener as
// started.
func TestDaemon_RetryServesREST(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = blocker.Close() })

	cert := sharedTestTLSCertificate()
	config := DefaultConfig()
	config.SkipIAMValidation = true
	config.EnableREST = true
	config.RESTListenAddr = reservePort(t)
	config.EnableGRPCUDS = false
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = blocker.Addr().String()
	config.TLSCertificate = &cert

	d, err := New(config)
	require.NoError(t, err)
	require.Error(t, d.Start(context.Background()), "the occupied gRPC port must fail the first start")

	require.NoError(t, blocker.Close())
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Stop(ctx)
	})

	// A shut-down http.Server closes its new listener as soon as it is asked
	// to serve, so only a completed handshake shows that REST is served.
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			RootCAs:    roots,
			ServerName: "localhost",
			MinVersion: tls.VersionTLS13,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", config.RESTListenAddr)
	require.NoError(t, err, "REST must serve after the retry")
	require.NoError(t, conn.Close())
}

// TestRESTServer_StopDuringStart asserts that a Stop racing a Start never
// leaves a server behind: once a Stop succeeds, the address is free and the
// next Start serves on it.
func TestRESTServer_StopDuringStart(t *testing.T) {
	cert := sharedTestTLSCertificate()
	config := DefaultConfig()
	config.SkipIAMValidation = true
	config.EnableREST = true
	config.RESTListenAddr = reservePort(t)
	config.TLSCertificate = &cert

	d, err := New(config)
	require.NoError(t, err)
	server := d.restServer

	for range 50 {
		started := make(chan error, 1)
		go func() { started <- server.Start() }()

		require.Eventually(t, func() bool { return server.ForceStop() == nil },
			5*time.Second, 10*time.Microsecond, "the started server must stop")
		require.NoError(t, <-started, "the address must be free after a stop")
		require.False(t, server.IsRunning())

		listener, err := net.Listen("tcp", config.RESTListenAddr)
		require.NoError(t, err, "a stopped server must not hold its address")
		require.NoError(t, listener.Close())
	}
}
