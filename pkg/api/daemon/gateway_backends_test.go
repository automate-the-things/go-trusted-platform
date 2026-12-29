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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// gatewayIPCNode is the minimal running gateway behind the test datapath
// server; the gateway-services RPCs do not consult it.
type gatewayIPCNode struct{}

func (gatewayIPCNode) GetState() gateway.GatewayState                      { return gateway.GatewayStateRunning }
func (gatewayIPCNode) ServiceReports() []gateway.ServiceReport             { return nil }
func (gatewayIPCNode) Snapshot() *gwstate.Snapshot                         { return &gwstate.Snapshot{} }
func (gatewayIPCNode) Apply(context.Context, *gwstate.DesiredConfig) error { return nil }
func (gatewayIPCNode) DesiredConfigState() gwstate.DesiredConfigState {
	var state gwstate.DesiredConfigState
	return state
}

// gatewayDatapathFakes are the gatewayd-resident services the test
// datapath child hosts.
type gatewayDatapathFakes struct {
	lb    *fakeGatewayLB
	nat64 *fakeGatewayNAT64
	perf  *fakeGatewayPerf
}

// serveGatewayDatapath starts a real gatewayd IPC server hosting fakes on a
// socket in a short directory and returns the socket path.
func serveGatewayDatapath(t *testing.T) (string, *gatewayDatapathFakes) {
	t.Helper()
	fakes := &gatewayDatapathFakes{
		lb:    newFakeGatewayLB(),
		nat64: &fakeGatewayNAT64{health: nat64TestHealth()},
		perf:  &fakeGatewayPerf{},
	}
	return serveGatewayDatapathServices(t, ipc.Services{LoadBalancer: fakes.lb, NAT64: fakes.nat64, Perf: fakes.perf}), fakes
}

// serveGatewayDatapathServices is serveGatewayDatapath for a child hosting
// services.
func serveGatewayDatapathServices(t *testing.T, services ipc.Services) string {
	t.Helper()
	path := filepath.Join(shortSocketDir(t), "d.sock")
	uid := uint32(os.Getuid())
	srv := ipc.NewServer(gatewayIPCNode{}, ipc.Policy{ControlUIDs: []uint32{uid}})
	srv.SetServices(services)
	require.NoError(t, srv.Listen(path, 0o600, -1))
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	t.Cleanup(func() {
		srv.Stop()
		assert.NoError(t, <-served)
	})
	return path
}

func TestGatewayBackendOptions_NoSocketNoLocalPerfWiresNothing(t *testing.T) {
	opts, client, err := gatewayBackendOptions("", nil)
	require.NoError(t, err)
	assert.Nil(t, client)
	assert.Empty(t, opts)

	_, err = NewGatewayService(opts...).GetLBStatus(context.Background(), &platformv1.GetLBStatusRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestGatewayBackendOptions_NoSocketKeepsTheLocalPerf(t *testing.T) {
	local := &fakeGatewayPerf{}
	opts, client, err := gatewayBackendOptions("", local)
	require.NoError(t, err)
	assert.Nil(t, client)

	svc := NewGatewayService(opts...)
	assert.Same(t, local, svc.Perf())
	assert.Nil(t, svc.LoadBalancer(), "no datapath socket, no load balancer")
	assert.Nil(t, svc.NAT64(), "no datapath socket, no NAT64")
}

func TestGatewayBackendOptions_SocketServesEveryBackendOverIPC(t *testing.T) {
	path, fakes := serveGatewayDatapath(t)
	local := &fakeGatewayPerf{}

	opts, client, err := gatewayBackendOptions(path, local)
	require.NoError(t, err)
	require.NotNil(t, client)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })

	svc := NewGatewayService(opts...)
	ctx := context.Background()
	_, err = svc.GetPerfFlows(ctx, &platformv1.GetPerfFlowsRequest{Bridge: "br-ipc"})
	require.NoError(t, err)
	assert.Equal(t, "br-ipc", fakes.perf.lastBridge, "the gatewayd perf service measured it")
	assert.Empty(t, local.lastBridge, "the IPC perf replaces the local one")

	_, err = svc.GetLBStatus(ctx, &platformv1.GetLBStatusRequest{})
	require.NoError(t, err)
	_, err = svc.GetNAT64Status(ctx, &platformv1.GetNAT64StatusRequest{})
	require.NoError(t, err)
}

func TestGatewayBackendOptions_SocketWithNoServerIsUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.sock")
	opts, client, err := gatewayBackendOptions(path, nil)
	require.NoError(t, err, "the dial is lazy; gatewayd may start after platformd")
	require.NotNil(t, client)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })

	svc := NewGatewayService(opts...)
	ctx := context.Background()
	_, err = svc.GetLBStatus(ctx, &platformv1.GetLBStatusRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err), "LB: %v", err)
	_, err = svc.GetNAT64Status(ctx, &platformv1.GetNAT64StatusRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err), "NAT64: %v", err)
	_, err = svc.GetPerfDatapath(ctx, &platformv1.GetPerfDatapathRequest{Bridge: "br-ipc"})
	assert.Equal(t, codes.Unavailable, status.Code(err), "perf: %v", err)
}

// TestGatewayService_AbsentBackendAnswersNotConfigured: each backend absent
// on this node, the other two present, answers Unavailable with the typed
// SERVICE_NOT_CONFIGURED detail, and the present ones answer.
func TestGatewayService_AbsentBackendAnswersNotConfigured(t *testing.T) {
	ctx := context.Background()
	lbStatus := func(svc *GatewayService) error {
		_, err := svc.GetLBStatus(ctx, &platformv1.GetLBStatusRequest{})
		return err
	}
	nat64Status := func(svc *GatewayService) error {
		_, err := svc.GetNAT64Status(ctx, &platformv1.GetNAT64StatusRequest{})
		return err
	}
	perfDatapath := func(svc *GatewayService) error {
		_, err := svc.GetPerfDatapath(ctx, &platformv1.GetPerfDatapathRequest{Bridge: "br-int"})
		return err
	}
	lb := WithLoadBalancer(newFakeGatewayLB())
	nat := WithNAT64(&fakeGatewayNAT64{health: nat64TestHealth()})
	perf := WithPerf(&fakeGatewayPerf{})
	for _, tc := range []struct {
		name    string
		opts    []GatewayServiceOption
		absent  func(*GatewayService) error
		message string
		present []func(*GatewayService) error
	}{
		{"load balancer", []GatewayServiceOption{nat, perf}, lbStatus, "load balancer not configured", []func(*GatewayService) error{nat64Status, perfDatapath}},
		{"nat64", []GatewayServiceOption{lb, perf}, nat64Status, "nat64 translator not configured", []func(*GatewayService) error{lbStatus, perfDatapath}},
		{"perf", []GatewayServiceOption{lb, nat}, perfDatapath, "gateway perf service not configured", []func(*GatewayService) error{lbStatus, nat64Status}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewGatewayService(tc.opts...)
			err := tc.absent(svc)
			require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
			st, _ := status.FromError(err)
			assert.Equal(t, "gateway", notConfiguredServiceName(t, st))
			assert.Contains(t, st.Message(), tc.message)
			for _, call := range tc.present {
				assert.NoError(t, call(svc))
			}
		})
	}
}

// TestGatewayService_ChildWithoutABackendAnswersNotConfigured: with the
// datapath socket configured, a child running without one service, as it does
// without perf when it has no OVS runtime, answers SERVICE_NOT_CONFIGURED for
// that service, and the other two answer.
func TestGatewayService_ChildWithoutABackendAnswersNotConfigured(t *testing.T) {
	all := ipc.Services{
		LoadBalancer: newFakeGatewayLB(),
		NAT64:        &fakeGatewayNAT64{health: nat64TestHealth()},
		Perf:         &fakeGatewayPerf{},
	}
	noLB, noNAT64, noPerf := all, all, all
	noLB.LoadBalancer, noNAT64.NAT64, noPerf.Perf = nil, nil, nil
	for _, tc := range []struct {
		absent   string
		services ipc.Services
		message  string
	}{
		{"lb", noLB, "load balancer not configured"},
		{"nat64", noNAT64, "nat64 translator not configured"},
		{"perf", noPerf, "gateway perf service not configured"},
	} {
		t.Run(tc.absent, func(t *testing.T) {
			opts, client, err := gatewayBackendOptions(serveGatewayDatapathServices(t, tc.services), nil)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, client.Close()) })
			svc, ctx := NewGatewayService(opts...), context.Background()

			_, lbErr := svc.GetLBStatus(ctx, &platformv1.GetLBStatusRequest{})
			_, natErr := svc.GetNAT64Status(ctx, &platformv1.GetNAT64StatusRequest{})
			_, datapathErr := svc.GetPerfDatapath(ctx, &platformv1.GetPerfDatapathRequest{Bridge: "br-int"})
			_, conntrackErr := svc.GetPerfConntrack(ctx, &platformv1.GetPerfConntrackRequest{})
			for _, call := range []struct {
				backend string
				err     error
			}{{"lb", lbErr}, {"nat64", natErr}, {"perf", datapathErr}, {"perf", conntrackErr}} {
				if call.backend != tc.absent {
					assert.NoError(t, call.err, call.backend)
					continue
				}
				require.Equal(t, codes.Unavailable, status.Code(call.err), "%v", call.err)
				st, _ := status.FromError(call.err)
				assert.Equal(t, "gateway", notConfiguredServiceName(t, st))
				assert.Contains(t, st.Message(), tc.message)
			}
		})
	}
}

// TestGatewayService_UnreachableBackendIsNotNotConfigured: a backend that
// is configured but failing keeps the plain Unavailable.
func TestGatewayService_UnreachableBackendIsNotNotConfigured(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.sock")
	opts, client, err := gatewayBackendOptions(path, nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })

	svc, ctx := NewGatewayService(opts...), context.Background()
	_, lbErr := svc.GetLBStatus(ctx, &platformv1.GetLBStatusRequest{})
	_, natErr := svc.GetNAT64Status(ctx, &platformv1.GetNAT64StatusRequest{})
	_, perfErr := svc.GetPerfDatapath(ctx, &platformv1.GetPerfDatapathRequest{Bridge: "br-int"})
	for backend, err := range map[string]error{"lb": lbErr, "nat64": natErr, "perf": perfErr} {
		require.Equal(t, codes.Unavailable, status.Code(err), backend)
		st, _ := status.FromError(err)
		for _, detail := range st.Details() {
			info, ok := detail.(*errdetails.ErrorInfo)
			assert.False(t, ok && info.GetReason() == response.ReasonServiceNotConfigured,
				"%s: a configured backend that fails is not SERVICE_NOT_CONFIGURED", backend)
		}
	}
}

func TestCloseGatewayIPC_NoClientIsANoOp(t *testing.T) {
	d := &Daemon{}
	assert.NotPanics(t, d.closeGatewayIPC)
}

func TestCloseGatewayIPC_ClosesTheClient(t *testing.T) {
	path, _ := serveGatewayDatapath(t)
	client, err := ipc.Dial(path)
	require.NoError(t, err)
	d := &Daemon{gatewayIPC: &gatewayIPCClients{datapath: client, routing: client, supervisor: client}}

	d.closeGatewayIPC()

	_, err = client.LBStatus(context.Background())
	var unreachable *ipc.ErrServiceUnreachable
	assert.ErrorAs(t, err, &unreachable, "a closed client no longer reaches gatewayd")
}

// TestNew_ServesGatewayBackendsOverIPC is the #660 verification: the
// production daemon wiring, given a datapath socket with gatewayd's
// services running behind it, answers the load-balancer, perf and NAT64
// verbs instead of unavailable.
func TestNew_ServesGatewayBackendsOverIPC(t *testing.T) {
	path, fakes := serveGatewayDatapath(t)
	config := testConfig(filepath.Join(t.TempDir(), "p.sock"))
	config.GatewayDatapathSocket = path

	d, err := New(config)
	require.NoError(t, err)
	t.Cleanup(d.closeGatewayIPC)
	svc := d.gatewayGRPCService
	ctx := context.Background()

	lb, err := svc.GetLBStatus(ctx, &platformv1.GetLBStatusRequest{})
	require.NoError(t, err, "GetLBStatus")
	assert.NotNil(t, lb)

	nat, err := svc.GetNAT64Status(ctx, &platformv1.GetNAT64StatusRequest{})
	require.NoError(t, err, "GetNAT64Status")
	assert.Equal(t, "tp-nat64", nat.GetStatus().GetInstance())

	_, err = svc.GetPerfFlows(ctx, &platformv1.GetPerfFlowsRequest{Bridge: "br-ipc"})
	require.NoError(t, err, "GetPerfFlows")
	assert.Equal(t, "br-ipc", fakes.perf.lastBridge)
	_, err = svc.GetPerfDatapath(ctx, &platformv1.GetPerfDatapathRequest{Bridge: "br-ipc"})
	require.NoError(t, err, "GetPerfDatapath")
	_, err = svc.GetPerfConntrack(ctx, &platformv1.GetPerfConntrackRequest{})
	require.NoError(t, err, "GetPerfConntrack")
}
