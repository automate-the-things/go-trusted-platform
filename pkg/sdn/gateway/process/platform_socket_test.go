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

package process

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// platformBGP is platformd's BGP backend over the sockets in dir. The test
// process is no root supervisor, so it is dialed without ipc.DialSupervised.
func platformBGP(t *testing.T, dir string) *ipc.RoutingClient {
	t.Helper()
	routing, err := ipc.Dial(filepath.Join(dir, "routing.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, routing.Close()) })
	supervisor, err := ipc.Dial(filepath.Join(dir, ipc.SupervisorSocket))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, supervisor.Close()) })
	return ipc.NewRoutingClient(routing, supervisor)
}

// A proxy-only gateway runs neither a routing nor a datapath child: the
// supervisor is what tells it from one whose routing child is down.
func TestServeConfiguration_SaysWhetherBGPIsConfiguredWithoutAChild(t *testing.T) {
	serve := func(t *testing.T, cfg *gateway.GatewayConfig) *ipc.RoutingClient {
		supervisor, launcher, _ := newSupervisor(t, nil)
		cfg.Enabled, cfg.ID, cfg.Supervisor = true, "gw-test", supervisor
		gw, err := gateway.NewGateway(cfg)
		require.NoError(t, err)
		stop, err := supervisor.ServeConfiguration(gw, nil)
		require.NoError(t, err)
		t.Cleanup(stop)
		require.Zero(t, launcher.launchCount(), "no child runs")
		return platformBGP(t, supervisor.cfg.RuntimeDir)
	}

	t.Run("no bgp section", func(t *testing.T) {
		_, err := serve(t, &gateway.GatewayConfig{}).BGPStatus(testContext(t))
		var notConfigured *gateway.ErrBGPNotConfigured
		assert.ErrorAs(t, err, &notConfigured)
	})
	t.Run("bgp section", func(t *testing.T) {
		cfg := &gateway.GatewayConfig{BGP: &bgp.BGPConfig{ASN: 64512, RouterID: netip.MustParseAddr("192.0.2.9")}}
		_, err := serve(t, cfg).BGPStatus(testContext(t))
		var unreachable *ipc.ErrServiceUnreachable
		assert.ErrorAs(t, err, &unreachable)
	})
}

// The kernel processes run under the supervisor's user ID, as this test does:
// a control caller gets the one answer platformd needs and nothing else.
func TestServeConfiguration_RefusesAControlUIDEverythingButTheConfiguration(t *testing.T) {
	supervisor, _, _ := newSupervisor(t, nil)
	gw, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "gw-test"})
	require.NoError(t, err)
	stop, err := supervisor.ServeConfiguration(gw, nil)
	require.NoError(t, err)
	t.Cleanup(stop)
	client, err := ipc.Dial(filepath.Join(supervisor.cfg.RuntimeDir, ipc.SupervisorSocket))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	ctx := testContext(t)

	before := gw.DesiredConfigState()
	_, err = client.ApplyDesired(ctx, &gwstate.DesiredConfig{})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "ApplyDesired: %v", err)
	assert.Equal(t, before, gw.DesiredConfigState(), "the supervisor's gateway applied it")

	_, err = client.BGPStatus(ctx)
	var notConfigured *gateway.ErrBGPNotConfigured
	assert.ErrorAs(t, err, &notConfigured)
}

// The supervisor's socket names the routing child that runs now: none before
// the start, the successor after a crash, none after the stop.
func TestServeConfiguration_NamesTheRoutingProcessThatRuns(t *testing.T) {
	supervisor, launcher, _ := newSupervisor(t, nil)
	gw, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "gw-test"})
	require.NoError(t, err)
	stop, err := supervisor.ServeConfiguration(gw, nil)
	require.NoError(t, err)
	t.Cleanup(stop)
	client, err := ipc.Dial(filepath.Join(supervisor.cfg.RuntimeDir, ipc.SupervisorSocket))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	ctx := testContext(t)
	named := func() peercred.PidfdIdentity {
		id, err := client.RoutingProcess(ctx)
		require.NoError(t, err)
		return id
	}

	require.NoError(t, supervisor.StartService(ctx, gateway.ServiceProxy))
	assert.Zero(t, named(), "the proxy process is not the routing process")

	require.NoError(t, supervisor.StartService(ctx, gateway.ServiceTransit))
	first := launcher.lastChild()
	assert.Equal(t, first.Identity(), named())

	first.exit(errors.New("crashed"))
	require.Eventually(t, func() bool {
		return launcher.lastChild() != first && named() == launcher.lastChild().Identity()
	}, 5*time.Second, 5*time.Millisecond, "the restarted child is named")

	require.NoError(t, supervisor.StopService(ctx, gateway.ServiceTransit))
	assert.Zero(t, named())
}

func TestServeConfiguration_StoppingClosesTheSocket(t *testing.T) {
	supervisor, _, _ := newSupervisor(t, nil)
	gw, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "gw-test"})
	require.NoError(t, err)
	stop, err := supervisor.ServeConfiguration(gw, nil)
	require.NoError(t, err)
	stop()
	_, err = net.Dial("unix", filepath.Join(supervisor.cfg.RuntimeDir, ipc.SupervisorSocket))
	assert.Error(t, err)
}

func TestClaimSocket_RefusesASocketTheChildDoesNotListenOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routing.sock")
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	defer listener.Close()

	require.NoError(t, claimSocket(path, os.Getpid()))

	var other *ErrSocketNotChild
	require.ErrorAs(t, claimSocket(path, os.Getpid()+1), &other)
	assert.Equal(t, os.Getpid(), other.PID)
	assert.ErrorIs(t, claimSocket(path+".absent", os.Getpid()), os.ErrNotExist)
}

func TestStartService_TheRoutingSocketIsClaimed(t *testing.T) {
	supervisor, launcher, _ := newSupervisor(t, nil)
	socket := filepath.Join(supervisor.cfg.RuntimeDir, "routing.sock")
	stale, err := net.Listen("unix", socket)
	require.NoError(t, err)
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	require.NoError(t, stale.Close())

	claimed := map[string]int{}
	claim := supervisor.claimSocket
	supervisor.claimSocket = func(path string, pid int) error {
		claimed[path] = pid
		return claim(path, pid)
	}
	require.NoError(t, supervisor.StartService(testContext(t), gateway.ServiceTransit))
	assert.Equal(t, map[string]int{socket: launcher.lastChild().PID()}, claimed)

	require.NoError(t, supervisor.StartService(testContext(t), gateway.ServiceProxy))
	assert.Len(t, claimed, 1, "platformd does not call the proxy process")
}

func TestStartService_AnUnclaimedRoutingSocketIsAFailedStart(t *testing.T) {
	supervisor, _, _ := newSupervisor(t, nil)
	supervisor.claimSocket = func(string, int) error { return &ErrSocketNotChild{PID: 1, Child: 2} }

	err := supervisor.StartService(testContext(t), gateway.ServiceTransit)
	var claim *ErrSocketClaim
	require.ErrorAs(t, err, &claim)
	assert.Equal(t, "routing", claim.Process)
	assert.False(t, supervisor.ServiceActive(gateway.ServiceTransit))
}

func TestClearClaimedSocket_RemovesOnlyASocketOfTheRoutingProcess(t *testing.T) {
	routing, err := DefinitionByName("routing")
	require.NoError(t, err)
	proxy, err := DefinitionByName("proxy")
	require.NoError(t, err)

	file := filepath.Join(t.TempDir(), "routing.sock")
	require.NoError(t, clearClaimedSocket(routing, file), "nothing to remove")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.NoError(t, clearClaimedSocket(routing, file))
	assert.FileExists(t, file, "not a socket")

	socket := filepath.Join(t.TempDir(), "child.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	defer listener.Close()
	require.NoError(t, clearClaimedSocket(proxy, socket))
	_, err = os.Lstat(socket)
	require.NoError(t, err, "the proxy process owns its socket")
	require.NoError(t, clearClaimedSocket(routing, socket))
	_, err = os.Lstat(socket)
	assert.ErrorIs(t, err, os.ErrNotExist)
}
