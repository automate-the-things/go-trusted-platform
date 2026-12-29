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

//go:build integration

package cli

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"

	// Register every sdk/go transport so a read can select any of them.
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/mcp"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/quic"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/unix"
)

// sdkDaemonClient connects the platform SDK to the daemon over protocol
// alone and returns its PlatformDaemon client.
func sdkDaemonClient(t *testing.T, ctx context.Context, protocol platform.Protocol) platformv1.PlatformDaemonClient {
	t.Helper()
	endpoints := GetServiceEndpoints()
	opts := []platform.Option{platform.WithOnlyProtocol(protocol)}
	switch protocol {
	case platform.ProtocolGRPC:
		opts = append(opts, platform.WithGRPCAddr(endpoints.PlatformGRPC), platform.WithTLSConfig(helpers.TLSConfigOrInsecure()))
	case platform.ProtocolREST:
		opts = append(opts, platform.WithRESTAddr(endpoints.PlatformREST), platform.WithTLSConfig(helpers.TLSConfigOrInsecure()))
	case platform.ProtocolQUIC:
		opts = append(opts, platform.WithQUICAddr(endpoints.PlatformQUIC), platform.WithTLSConfig(helpers.TLSConfigOrInsecure()))
	case platform.ProtocolMCP:
		opts = append(opts, platform.WithMCPAddr(endpoints.PlatformMCP), platform.WithTLSConfig(helpers.TLSConfigOrInsecure()))
	case platform.ProtocolUnix:
		opts = append(opts, platform.WithUnixSocket(endpoints.PlatformUnix))
	default:
		t.Fatalf("no SDK endpoint for protocol %v", protocol)
	}
	client, err := platform.Connect(ctx, platform.NewOptions(opts...))
	require.NoError(t, err, "SDK connect over %v", protocol)
	t.Cleanup(func() { _ = client.Close() })
	return client.Daemon()
}

// serviceReads is what the retained service reads answer.
type serviceReads struct {
	list   []*platformv1.ServiceInfo
	status *platformv1.ServiceInfo
}

// readServicesOver reads the service list and the status of serviceType
// through the SDK adapter of protocol.
func readServicesOver(t *testing.T, ctx context.Context, protocol platform.Protocol, serviceType string) serviceReads {
	t.Helper()
	callCtx, cancel := context.WithTimeout(ctx, removedVerbProbeTimeout)
	defer cancel()
	daemon := sdkDaemonClient(t, callCtx, protocol)

	list, err := daemon.ListServices(callCtx, &platformv1.ListServicesRequest{})
	require.NoError(t, err, "ListServices over the %v SDK adapter", protocol)
	services := list.GetServices()
	sort.Slice(services, func(i, j int) bool { return services[i].GetName() < services[j].GetName() })

	status, err := daemon.GetServiceStatus(callCtx, removedVerbGRPCRequest(t, serviceType))
	require.NoError(t, err, "GetServiceStatus(%s) over the %v SDK adapter", serviceType, protocol)
	return serviceReads{list: services, status: status.GetService()}
}

// assertSameService asserts that got describes the same service state as
// want. Uptime advances between reads, so it is not compared; the start
// time is compared whole, nanoseconds included (#3429).
func assertSameService(t *testing.T, protocol platform.Protocol, want, got *platformv1.ServiceInfo) {
	t.Helper()
	require.NotNil(t, got, "the %v SDK adapter answered no service", protocol)
	assert.Equal(t, want.GetName(), got.GetName(), "%v name", protocol)
	assert.Equal(t, want.GetType(), got.GetType(), "%v type of %s", protocol, want.GetName())
	assert.Equal(t, want.GetStatus(), got.GetStatus(), "%v status of %s", protocol, want.GetName())
	assert.Equal(t, want.GetHealth(), got.GetHealth(), "%v health of %s", protocol, want.GetName())
	assert.True(t, proto.Equal(want.GetStartedAt(), got.GetStartedAt()),
		"%v start time of %s: want %v, got %v", protocol, want.GetName(), want.GetStartedAt(), got.GetStartedAt())
	for _, key := range []string{"start_count", "stop_count", "last_error"} {
		assert.Equal(t, want.GetMetadata()[key], got.GetMetadata()[key], "%v %s of %s", protocol, key, want.GetName())
	}
}

// assertServiceReadsMatchUnix reads the service list and the status of
// serviceType through the SDK adapter of protocol and asserts both give the
// same answer as the Unix socket (docs/SPEC.md: every transport answers the
// same request the same way).
func assertServiceReadsMatchUnix(t *testing.T, ctx context.Context, protocol platform.Protocol, serviceType string) {
	t.Helper()
	want := readServicesOver(t, ctx, platform.ProtocolUnix, serviceType)
	got := readServicesOver(t, ctx, protocol, serviceType)

	require.NotNil(t, want.status, "the Unix socket answered no %s service", serviceType)
	assertSameService(t, protocol, want.status, got.status)
	require.Len(t, got.list, len(want.list), "%v service list", protocol)
	for i := range want.list {
		assertSameService(t, protocol, want.list[i], got.list[i])
	}
}
