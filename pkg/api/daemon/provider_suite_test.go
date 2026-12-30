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
// started daemon that has a certificate authority and no other backend, and
// expects the exact result of each check on each transport.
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
	require.Len(t, bareNodeResults, len(provider.PlatformChecks()))
	for _, target := range targets {
		t.Run(target.Transport, func(t *testing.T) {
			suite := provider.NewSuite()
			require.NoError(t, suite.Add(provider.PlatformChecks()...))

			results := suite.Run(context.Background(), target).Results
			require.Len(t, results, len(provider.PlatformChecks()))
			for _, result := range results {
				want, ok := bareNodeResults[result.Check][target.Transport]
				if !assert.True(t, ok, "no expected result for %s", result.Check) {
					continue
				}
				assert.Contains(t, want, result.Status, "%s: %s", result.Check, result.Reason)
			}
		})
	}
}

// byTransport holds the results a check may have on each transport.
type byTransport map[string][]provider.Status

// onEach gives the one result of a check on gRPC and the Unix socket, on REST,
// on QUIC and on MCP.
func onEach(grpc, rest, quic, mcp provider.Status) byTransport {
	return byTransport{"grpc": {grpc}, "unix": {grpc}, "rest": {rest}, "quic": {quic}, "mcp": {mcp}}
}

// bareNodeResults is the result of each check on the daemon of
// TestProviderSuite_BareNode. Two results stand only where Open vSwitch on the
// host decides: SDNService, and the health of the node and its components.
var bareNodeResults = func() map[string]byTransport {
	const (
		pass = provider.StatusPassed
		fail = provider.StatusFailed
		skip = provider.StatusSkipped
	)
	host := []provider.Status{pass, fail}
	hostDecides := byTransport{"grpc": host, "unix": host, "rest": host, "quic": host, "mcp": host}

	answers := onEach(pass, pass, pass, pass)
	// A service that a hosting node must have, and this daemon has not.
	missing := onEach(fail, fail, fail, fail)
	// An optional service that says so with the typed reason, which QUIC and
	// MCP do not carry.
	notConfigured := onEach(pass, pass, skip, skip)
	// The same, for a service whose read a node does not serve over REST, or
	// that the SDK carries over gRPC only.
	notConfiguredGRPC := onEach(pass, skip, skip, skip)
	// gRPC and REST register these only for a node that has them.
	unregistered := onEach(fail, fail, skip, skip)

	return map[string]byTransport{
		provider.CheckNodeAnswers:    answers,
		provider.CheckContractNumber: answers,
		provider.CheckNodeHealth:     hostDecides,
		provider.CheckComponents:     {"grpc": host, "unix": host, "rest": {skip}, "quic": {skip}, "mcp": {skip}},

		"service/BMCService":            answers,
		"service/CAService":             answers,
		"service/ConfigDeliveryService": answers,
		"service/LUKSService":           answers,
		"service/PXEService":            answers,
		"service/PlatformDaemon":        answers,
		"service/ProxyService":          answers,

		"service/AttestationService":   missing,
		"service/ComputeService":       missing,
		"service/KeyManagementService": missing,
		"service/PlatformIAMService":   missing,
		"service/TPMService":           missing,
		"service/TenantService":        missing,
		"service/SDNService":           hostDecides,

		"service/CacheService":         notConfigured,
		"service/CeremonyService":      notConfigured,
		"service/ClusterService":       notConfigured,
		"service/DNSService":           notConfigured,
		"service/FIDO2Service":         notConfigured,
		"service/MessagingService":     notConfigured,
		"service/NTPService":           notConfigured,
		"service/ObjectStorageService": notConfigured,
		"service/PIVService":           notConfigured,
		"service/SchedulerService":     notConfigured,
		"service/SwitchService":        notConfigured,
		"service/VPNService":           notConfigured,

		"service/BarrierService": notConfiguredGRPC,
		"service/EABService":     notConfiguredGRPC,
		"service/GatewayService": notConfiguredGRPC,
		"service/IDevIDService":  notConfiguredGRPC,
		"service/OverlayService": notConfiguredGRPC,

		"service/DeviceService":   unregistered,
		"service/RegistryService": unregistered,
		"service/VTPMService":     unregistered,

		// The daemon answers Unimplemented where the platform's IAM is missing.
		"service/InvitationService": onEach(fail, skip, fail, fail),
		// The SDK has no client for it.
		"service/ProvisioningGateway": onEach(skip, skip, skip, skip),
	}
}()
