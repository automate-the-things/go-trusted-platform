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

// webservice_cert_tls13_test.go: the read of a web service's current
// certificate speaks TLS 1.3 only (#3471).

package app

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

func TestWebServiceCertTarget_CurrentRefusesATLS12Server(t *testing.T) {
	root, pool, leaf := newTestCA(t, testServiceCN)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.HandshakeContext(context.Background())
				}
				_ = conn.Close()
			}()
		}
	}()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	app := &App{Logger: logging.DefaultLogger(), CA: &servingCA{root: root, pool: pool}}
	target, err := buildWebServiceCertTarget(context.Background(), "api",
		&v1.Config{TLSPort: port}, &xkmssdk.KeyAttributes{CN: testServiceCN}, app)
	require.NoError(t, err)
	_, err = target.Current(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "protocol version")
}
