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

// The cross-transport NotFound test serves the daemon over QUIC, whose wire
// payloads need a codec: the file builds where MessagePack is compiled in,
// as the other transport parity tests do.

//go:build codec_msgpack

package daemon

import (
	"context"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkgrpc "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	sdkmcp "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/mcp"
)

// newDaemonParityFixture returns the PlatformDaemon gRPC service with a tpm
// service registered, and an MCP provider reading the same service.
func newDaemonParityFixture(t *testing.T) (*Service, *MCPServiceProvider) {
	t.Helper()
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.RegisterService(newMockService("tpm")); err != nil {
		t.Fatalf("RegisterService: %v", err)
	}
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		HealthService: svc,
		Logger:        slog.Default(),
	})
	return svc, provider
}

// TestDaemonMCPGetServiceMatchesGRPC asserts platform_daemon_get_service
// returns what gRPC GetServiceStatus returns for a registered service, and
// the same NotFound class for an unregistered one.
func TestDaemonMCPGetServiceMatchesGRPC(t *testing.T) {
	ctx := context.Background()
	svc, provider := newDaemonParityFixture(t)

	grpcResp, err := svc.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_TPM})
	if err != nil {
		t.Fatalf("gRPC GetServiceStatus: %v", err)
	}
	mcpResp, err := provider.DaemonGetService(ctx, "tpm")
	if err != nil {
		t.Fatalf("MCP DaemonGetService: %v", err)
	}
	info, ok := mcpResp.(map[string]interface{})
	if !ok {
		t.Fatalf("MCP result type = %T, want map", mcpResp)
	}
	if info["name"] != grpcResp.GetService().GetName() {
		t.Fatalf("MCP name = %v, gRPC name = %s", info["name"], grpcResp.GetService().GetName())
	}
	if info["status"] != mcpServiceStatusString(grpcResp.GetService().GetStatus()) {
		t.Fatalf("MCP status = %v, gRPC status = %v", info["status"], grpcResp.GetService().GetStatus())
	}

	_, grpcErr := svc.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_DNS})
	_, mcpErr := provider.DaemonGetService(ctx, "dns")
	if got := status.Code(grpcErr); got != codes.NotFound {
		t.Fatalf("gRPC code = %v, want NotFound", got)
	}
	if got := status.Code(mcpErr); got != codes.NotFound {
		t.Fatalf("MCP code = %v, want NotFound (err: %v)", got, mcpErr)
	}
}

// TestDaemonGetServiceUnregisteredIsNotFoundOnEveryTransport asks, through
// the SDK over gRPC, REST, MCP and QUIC, for a service the daemon knows but
// does not run (dns, with only tpm registered): each transport answers
// NotFound and the daemon's message names the service. The integration
// harness runs a daemon with every service registered, so the check lives
// here, where the daemon under test registers only tpm (#3381).
func TestDaemonGetServiceUnregisteredIsNotFoundOnEveryTransport(t *testing.T) {
	svc, provider := newDaemonParityFixture(t)
	tlsBundle := testutil.GenerateTestTLSBundle(t)

	transports := map[string]func(t *testing.T) platformv1.PlatformDaemonClient{
		"grpc": func(t *testing.T) platformv1.PlatformDaemonClient {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			serveGRPCServices(t, lis, func(srv grpc.ServiceRegistrar) { platformv1.RegisterPlatformDaemonServer(srv, svc) },
				grpc.Creds(credentials.NewTLS(tlsBundle.ServerTLSConfig())))
			adapter, err := sdkgrpc.Connect(context.Background(), platform.NewOptions(
				platform.WithGRPCAddr(lis.Addr().String()),
				platform.WithTLSConfig(tlsBundle.ClientTLSConfig()),
			))
			return platformv1.NewPlatformDaemonClient(connection(t, adapter, err))
		},
		"rest": func(t *testing.T) platformv1.PlatformDaemonClient {
			return connectServicesREST(t, &recordingManagedService{name: "tpm"})
		},
		"mcp": func(t *testing.T) platformv1.PlatformDaemonClient {
			srv := httptest.NewServer(mcpToolBridge(t, mcp.NewToolRegistry(provider, logging.DefaultLogger())))
			t.Cleanup(srv.Close)
			adapter, err := sdkmcp.Connect(context.Background(), platform.NewOptions(platform.WithMCPAddr(srv.URL)))
			return platformv1.NewPlatformDaemonClient(connection(t, adapter, err))
		},
		"quic": func(t *testing.T) platformv1.PlatformDaemonClient {
			auth := quic.NewAuthMiddleware(
				quic.WithQUICTokenValidator(scopedTokenValidator{scopes: []string{"platform:read"}}),
				quic.WithQUICRequireAuth(true),
			)
			handler, err := NewQUICServiceHandler(logging.DefaultLogger(), WithQUICAuthMiddleware(auth), WithQUICDaemonService(svc))
			require.NoError(t, err)
			return platformv1.NewPlatformDaemonClient(serveQUIC(t, tlsBundle, handler))
		},
	}
	for name, client := range transports {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			daemon := client(t)

			// The registered service answers, so a refusal below is about dns.
			if _, err := daemon.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_TPM}); err != nil {
				t.Fatalf("GetServiceStatus(tpm) over %s: %v", name, err)
			}

			resp, err := daemon.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_DNS})
			if err == nil {
				t.Fatalf("GetServiceStatus(dns) over %s succeeded (%v), want NotFound", name, resp)
			}
			st := status.Convert(err)
			if st.Code() != codes.NotFound {
				t.Fatalf("GetServiceStatus(dns) over %s: code %s (%v), want NotFound", name, st.Code(), err)
			}
			if !strings.Contains(st.Message(), "dns") {
				t.Errorf("GetServiceStatus(dns) over %s: daemon message %q does not name the service", name, st.Message())
			}
		})
	}
}

// TestDaemonMCPVersionMatchesGRPC asserts platform_daemon_version returns the
// version gRPC GetVersion returns.
func TestDaemonMCPVersionMatchesGRPC(t *testing.T) {
	ctx := context.Background()
	svc, provider := newDaemonParityFixture(t)

	grpcResp, err := svc.GetVersion(ctx, &platformv1.GetVersionRequest{})
	if err != nil {
		t.Fatalf("gRPC GetVersion: %v", err)
	}
	mcpResp, err := provider.DaemonVersion(ctx)
	if err != nil {
		t.Fatalf("MCP DaemonVersion: %v", err)
	}
	version, ok := mcpResp.(map[string]interface{})
	if !ok {
		t.Fatalf("MCP result type = %T, want map", mcpResp)
	}
	if version["version"] != grpcResp.GetVersion() || version["goVersion"] != grpcResp.GetGoVersion() {
		t.Fatalf("MCP version = %v, gRPC = %s/%s", version, grpcResp.GetVersion(), grpcResp.GetGoVersion())
	}
}

// TestDaemonMCPUnwiredServiceIsUnavailable asserts the MCP daemon reads
// answer Unavailable, not Internal, when no daemon service is wired.
func TestDaemonMCPUnwiredServiceIsUnavailable(t *testing.T) {
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{Logger: slog.Default()})

	_, err := provider.DaemonGetService(context.Background(), "tpm")
	if got := status.Code(err); got != codes.Unavailable {
		t.Fatalf("code = %v, want Unavailable (err: %v)", got, err)
	}
}
