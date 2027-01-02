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

package bmc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"
)

// cancelGuard fails a cancellation test whose call does not come back. A call
// that honours its context returns in milliseconds and never waits for it.
const cancelGuard = 4 * time.Second

// A cancelled read of the controller's certificate returns at once, also when
// the controller took the connection and never answers the TLS handshake.
func TestPeerCertificate_CancelledDuringHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	held := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		// The first byte of the ClientHello shows that the handshake runs.
		_, _ = conn.Read(make([]byte, 1))
		held <- conn
		cancel()
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	done := make(chan error, 1)
	go func() {
		_, err := peerCertificate(ctx, "127.0.0.1", port, &tls.Config{
			RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13,
		})
		done <- err
	}()

	select {
	case err := <-done:
		var failed ErrConnectionFailed
		if !errors.As(err, &failed) || !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want ErrConnectionFailed with context.Canceled", err)
		}
	case <-time.After(cancelGuard):
		t.Error("peerCertificate still waits for the handshake after its context was cancelled")
	}
	select {
	case conn := <-held:
		conn.Close()
	default:
	}
}
