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
	"log/slog"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// newServiceReadsFixture is a daemon Service with tpm running for 1h2m5s
// (on a fixed clock, started at a time with nonzero nanoseconds, so a
// transport that drops the fraction fails proto.Equal, #3429) and dns never
// started.
func newServiceReadsFixture(t *testing.T) (*Service, *recordingManagedService) {
	t.Helper()
	svc, err := NewService(DefaultConfig())
	require.NoError(t, err)
	started := time.Unix(1_700_000_000, 123_456_789)
	svc.now = func() time.Time { return started }
	tpm := &recordingManagedService{name: "tpm"}
	require.NoError(t, svc.RegisterService(tpm))
	require.NoError(t, svc.RegisterService(&recordingManagedService{name: "dns"}))
	startForTest(t, svc, "tpm")
	svc.now = func() time.Time { return started.Add(time.Hour + 2*time.Minute + 5*time.Second) }
	return svc, tpm
}

// requireServiceReadsMatchGRPC requires ListServices and GetServiceStatus
// through client to answer what the daemon's gRPC handlers answer, and the
// requests the daemon's name-keyed reads cannot express to be refused before
// they are sent (#3384).
func requireServiceReadsMatchGRPC(t *testing.T, svc *Service, backend *recordingManagedService, client platformv1.PlatformDaemonClient) {
	t.Helper()
	ctx := context.Background()
	byName := func(s []*platformv1.ServiceInfo) []*platformv1.ServiceInfo {
		sort.Slice(s, func(i, j int) bool { return s[i].GetName() < s[j].GetName() })
		return s
	}

	want, err := svc.ListServices(ctx, &platformv1.ListServicesRequest{})
	require.NoError(t, err)
	got, err := client.ListServices(ctx, &platformv1.ListServicesRequest{})
	require.NoError(t, err)
	wantList, gotList := byName(want.GetServices()), byName(got.GetServices())
	require.Len(t, gotList, len(wantList))
	for i := range wantList {
		require.True(t, proto.Equal(wantList[i], gotList[i]),
			"ListServices[%d]:\nwant %v\n got %v", i, wantList[i], gotList[i])
	}

	for _, typ := range []platformv1.ServiceType{
		platformv1.ServiceType_SERVICE_TYPE_TPM,
		platformv1.ServiceType_SERVICE_TYPE_DNS,
	} {
		req := &platformv1.GetServiceStatusRequest{Service: typ}
		want, err := svc.GetServiceStatus(ctx, req)
		require.NoError(t, err)
		got, err := client.GetServiceStatus(ctx, req)
		require.NoError(t, err, "GetServiceStatus %s", typ)
		require.True(t, proto.Equal(want.GetService(), got.GetService()),
			"GetServiceStatus %s:\nwant %v\n got %v", typ, want.GetService(), got.GetService())
	}
	tpm, err := client.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_TPM})
	require.NoError(t, err)
	require.Equal(t, platformv1.ServiceStatus_SERVICE_STATUS_RUNNING, tpm.GetService().GetStatus())
	require.Equal(t, platformv1.HealthStatus_HEALTH_STATUS_HEALTHY, tpm.GetService().GetHealth())
	require.Equal(t, uint64(3725), tpm.GetService().GetUptimeSeconds())
	require.Equal(t, int32(123_456_789), tpm.GetService().GetStartedAt().GetNanos(), "the start time keeps its nanoseconds")

	sdn := &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_SDN}
	_, err = svc.GetServiceStatus(ctx, sdn)
	require.Equal(t, codes.NotFound, status.Code(err), "gRPC, an unregistered service: %v", err)
	_, err = client.GetServiceStatus(ctx, sdn)
	require.Error(t, err, "an unregistered service is not answered")
	require.Equal(t, codes.NotFound, status.Code(err), "an unregistered service: %v", err)

	// An unspecified or unrecognised type is refused by the shared handler
	// and by the adapter with the same code (#3429).
	for _, typ := range []platformv1.ServiceType{
		platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED,
		platformv1.ServiceType(99),
	} {
		req := &platformv1.GetServiceStatusRequest{Service: typ}
		_, grpcErr := svc.GetServiceStatus(ctx, req)
		require.Equal(t, codes.InvalidArgument, status.Code(grpcErr), "gRPC, service type %d: %v", typ, grpcErr)
		_, err = client.GetServiceStatus(ctx, req)
		require.Equal(t, status.Code(grpcErr), status.Code(err), "service type %d: %v", typ, err)
	}
	// The filter applies on every transport: a mix of matching and
	// nonmatching services lists what gRPC lists (#3429).
	tpmType, dnsType := platformv1.ServiceType_SERVICE_TYPE_TPM, platformv1.ServiceType_SERVICE_TYPE_DNS
	running, stopped := platformv1.ServiceStatus_SERVICE_STATUS_RUNNING, platformv1.ServiceStatus_SERVICE_STATUS_STOPPED
	for _, tc := range []struct {
		req  *platformv1.ListServicesRequest
		want []string
	}{
		{&platformv1.ListServicesRequest{Types: []platformv1.ServiceType{tpmType}}, []string{"tpm"}},
		{&platformv1.ListServicesRequest{Statuses: []platformv1.ServiceStatus{running}}, []string{"tpm"}},
		{&platformv1.ListServicesRequest{Types: []platformv1.ServiceType{tpmType, dnsType}, Statuses: []platformv1.ServiceStatus{stopped}}, []string{"dns"}},
		{&platformv1.ListServicesRequest{Types: []platformv1.ServiceType{platformv1.ServiceType_SERVICE_TYPE_SDN}}, nil},
	} {
		want, err := svc.ListServices(ctx, tc.req)
		require.NoError(t, err, "gRPC, list %v", tc.req)
		got, err := client.ListServices(ctx, tc.req)
		require.NoError(t, err, "list %v", tc.req)
		wantList, gotList := byName(want.GetServices()), byName(got.GetServices())
		var names []string
		for _, s := range wantList {
			names = append(names, s.GetName())
		}
		require.Equal(t, tc.want, names, "gRPC, list %v", tc.req)
		require.Len(t, gotList, len(wantList), "list %v", tc.req)
		for i := range wantList {
			require.True(t, proto.Equal(wantList[i], gotList[i]),
				"list %v [%d]:\nwant %v\n got %v", tc.req, i, wantList[i], gotList[i])
		}
	}
	for _, bad := range []*platformv1.ListServicesRequest{
		{Types: []platformv1.ServiceType{platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED}},
		{Types: []platformv1.ServiceType{platformv1.ServiceType(99)}},
		{Statuses: []platformv1.ServiceStatus{platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED}},
	} {
		_, grpcErr := svc.ListServices(ctx, bad)
		require.Equal(t, codes.InvalidArgument, status.Code(grpcErr), "gRPC, list %v: %v", bad, grpcErr)
		_, err = client.ListServices(ctx, bad)
		require.Equal(t, codes.InvalidArgument, status.Code(err), "list %v: %v", bad, err)
	}

	starts, stops := backend.calls()
	require.Equal(t, 1, starts, "only the fixture started tpm")
	require.Zero(t, stops, "reads stop nothing")
}

// TestSDKMCP_DaemonServiceReadsMatchGRPC drives the service reads through
// the SDK MCP adapter into the daemon's MCP tools (#3384).
func TestSDKMCP_DaemonServiceReadsMatchGRPC(t *testing.T) {
	svc, tpm := newServiceReadsFixture(t)
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{HealthService: svc, Logger: slog.Default()})
	a := serveMCPProvider(t, provider)

	requireServiceReadsMatchGRPC(t, svc, tpm, platformv1.NewPlatformDaemonClient(a.Connection()))
}

// TestSDKEmbedded_DaemonServiceReadsMatchGRPC drives the service reads
// through the SDK embedded adapter, connected to a ServiceRegistry holding
// the fixture's daemon Service, so its method registration and response
// copying are checked as the network adapters' are (#3429).
func TestSDKEmbedded_DaemonServiceReadsMatchGRPC(t *testing.T) {
	svc, tpm := newServiceReadsFixture(t)
	a, err := embedded.New(&embedded.ServiceRegistry{Daemon: svc})
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Close() })

	requireServiceReadsMatchGRPC(t, svc, tpm, platformv1.NewPlatformDaemonClient(a.Connection()))
}

// TestSDKQUIC_DaemonServiceReadsMatchGRPC drives the service reads through
// the SDK QUIC adapter into the daemon's QUIC handlers (#3384).
func TestSDKQUIC_DaemonServiceReadsMatchGRPC(t *testing.T) {
	svc, tpm := newServiceReadsFixture(t)
	bundle := testutil.GenerateTestTLSBundle(t)
	h := newTestQUICServiceHandler(logging.DefaultLogger(), mtlsQUICAuth(t, bundle), WithQUICDaemonService(svc))

	requireServiceReadsMatchGRPC(t, svc, tpm, platformv1.NewPlatformDaemonClient(newPhase35QUICClient(t, h, bundle).Connection()))
}


// TestQUICDaemonListServices_FilterPayload sends the list filter as the
// handler's unexported wire type: the filter is a QUIC payload shape, not a
// Go API, so no SPEC row has to list it (#3429).
func TestQUICDaemonListServices_FilterPayload(t *testing.T) {
	svc, _ := newServiceReadsFixture(t)
	bundle := testutil.GenerateTestTLSBundle(t)
	h := newTestQUICServiceHandler(logging.DefaultLogger(), mtlsQUICAuth(t, bundle), WithQUICDaemonService(svc))

	payload, err := quicwire.EncodePayload(&quicDaemonListServicesRequest{Types: []string{"tpm", "dns"}, Statuses: []string{"stopped"}})
	require.NoError(t, err)
	resp := h.handleDaemonOperation(context.Background(), &quicwire.Request{Opcode: quicwire.OpDaemonListServices, Payload: payload})
	require.Equal(t, quicwire.StatusOK, resp.Status)
	var list QUICDaemonListServicesResponse
	require.NoError(t, quicwire.DecodePayload(resp.Payload, &list))
	require.Len(t, list.Services, 1)
	require.Equal(t, "dns", list.Services[0].Name)
}
