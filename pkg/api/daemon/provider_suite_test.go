//go:build codec_msgpack

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/conformance/provider"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// freeLoopbackUDPAddr returns a "127.0.0.1:N" address whose UDP port is free.
func freeLoopbackUDPAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := conn.LocalAddr().String()
	require.NoError(t, conn.Close())
	return addr
}

// TestProviderSuite_BareNode runs the provider suite over every transport of a
// started daemon that has a certificate authority and no other backend. Only
// the checks of what this daemon lacks may fail: every other service answers,
// or says with the typed reason that it is not configured.
func TestProviderSuite_BareNode(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	// A unix socket path must fit in 108 bytes; t.TempDir can exceed it.
	dir, err := os.MkdirTemp("", "suite")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })

	config := testConfig(filepath.Join(dir, "platformd.sock"))
	config.TLSCertificate = &bundle.ServerCert
	config.EnableMTLS = true
	config.MTLSClientCAPool = bundle.CAPool
	config.CAService = lifecycleCA(t)
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = freeLoopbackAddr(t)
	config.EnableREST = true
	config.RESTListenAddr = freeLoopbackAddr(t)
	config.EnableQUIC = true
	config.QUICConfig = testQUICServerConfig(bundle.ServerCert)
	config.QUICConfig.ListenAddr = freeLoopbackUDPAddr(t)
	config.QUICConfig.TLSConfig.NextProtos = []string{quicwire.ALPNProtocol}
	config.EnableMCP = true
	config.MCPConfig = DefaultMCPConfig()
	config.MCPConfig.HTTPAddr = freeLoopbackAddr(t)

	d, err := New(config)
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { require.NoError(t, d.Stop(context.Background())) })

	clientTLS := platform.WithTLSConfig(bundle.ClientTLSConfig())
	targets := []provider.Target{
		provider.SDKTarget(platform.ProtocolGRPC, platform.WithGRPCAddr(d.GRPCListenAddr()), clientTLS),
		provider.SDKTarget(platform.ProtocolUnix, platform.WithUnixSocket(d.SocketPath())),
		provider.SDKTarget(platform.ProtocolREST, platform.WithRESTAddr("https://"+d.RESTListenAddr()), clientTLS),
		provider.SDKTarget(platform.ProtocolQUIC, platform.WithQUICAddr(d.QUICListenAddr()), clientTLS),
		provider.SDKTarget(platform.ProtocolMCP, platform.WithMCPAddr("https://"+d.MCPListenAddr()), clientTLS),
	}
	// The daemon under test has no backend for these: the suite wants each of
	// the hosted services on a node, and a node without a method fails its
	// check. node-health and SDNService depend on Open vSwitch on this host.
	absent := []string{
		"node-health", "service/SDNService",
		"service/AttestationService", "service/ComputeService", "service/InvitationService",
		"service/KeyManagementService", "service/PlatformIAMService", "service/TPMService", "service/TenantService",
	}
	// gRPC and REST register these only for a node that has them.
	unregistered := []string{"service/DeviceService", "service/RegistryService", "service/VTPMService"}
	mayFail := map[string][]string{
		"grpc": append(unregistered, absent...),
		"unix": append(unregistered, absent...),
		"rest": append(unregistered, absent...),
		"quic": absent,
		"mcp":  absent,
	}
	for _, target := range targets {
		t.Run(target.Transport, func(t *testing.T) {
			require.Contains(t, mayFail, target.Transport)
			suite := provider.NewSuite()
			require.NoError(t, suite.Add(provider.PlatformChecks()...))

			results := suite.Run(context.Background(), target).Results
			require.Len(t, results, len(provider.PlatformChecks()))
			for _, result := range results {
				if result.Status == provider.StatusFailed {
					assert.Contains(t, mayFail[target.Transport], result.Check, result.Reason)
				}
			}
		})
	}
}
