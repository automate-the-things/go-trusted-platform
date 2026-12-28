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

//go:build codec_msgpack

package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkgrpc "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	sdkunix "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/unix"
)

// gRPC, the Unix socket and the embedded client reach the same service.
func TestGetNetworkTopology_Transports(t *testing.T) {
	f := &sdnPortAuthParityFixture{svc: newTopologyTestService(), tls: testutil.GenerateTestTLSBundle(t)}
	asTenant := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(context.WithValue(ctx, ContextKeyIdentity, &auth.Identity{TenantID: "tenant-a"}), req)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serveGRPCServices(t, lis, f.register,
		grpc.Creds(credentials.NewTLS(f.tls.ServerTLSConfig())), grpc.UnaryInterceptor(asTenant))
	grpcAdapter, err := sdkgrpc.Connect(context.Background(), platform.NewOptions(
		platform.WithGRPCAddr(lis.Addr().String()),
		platform.WithTLSConfig(f.tls.ClientTLSConfig()),
	))
	grpcClient := platformv1.NewSDNServiceClient(connection(t, grpcAdapter, err))

	// A unix socket path must fit in 108 bytes; t.TempDir can exceed it.
	dir, err := os.MkdirTemp("", "sdn-topology")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "platformd.sock")
	unixLis, err := net.Listen("unix", socket)
	require.NoError(t, err)
	serveGRPCServices(t, unixLis, f.register, grpc.Creds(peercred.NewUnixTransportCredentials()),
		grpc.ChainUnaryInterceptor(peercred.UnixCredentialsUnaryInterceptor()))
	unixAdapter, err := sdkunix.Connect(context.Background(), platform.NewOptions(platform.WithUnixSocket(socket)))
	unixClient := platformv1.NewSDNServiceClient(connection(t, unixAdapter, err))

	for _, tr := range []struct {
		name      string
		client    platformv1.SDNServiceClient
		ctx       context.Context
		wantLinks int
	}{
		{"gRPC, a tenant", grpcClient, context.Background(), 0},
		{"Unix socket, the daemon's user", unixClient, context.Background(), 2},
		{"embedded, the host", f.embeddedClient(t), peercred.ContextWithProcessCredentials(context.Background()), 2},
		{"embedded, a tenant", f.embeddedClient(t), tenantCallerCtx("tenant-a"), 0},
	} {
		t.Run(tr.name, func(t *testing.T) {
			resp, err := tr.client.GetNetworkTopology(tr.ctx, &platformv1.GetNetworkTopologyRequest{})
			require.NoError(t, err)
			require.Len(t, resp.GetTopology().GetHosts(), 1)
			assert.Equal(t, "7", resp.GetTopology().GetHosts()[0].GetId())
			assert.Len(t, resp.GetTopology().GetLinks(), tr.wantLinks)
		})
	}
}
