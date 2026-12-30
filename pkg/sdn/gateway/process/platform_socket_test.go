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
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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

// supervisorHelperEnv makes TestSupervisorHelperProcess a supervisor on the
// runtime directory it names.
const supervisorHelperEnv = "GATEWAYD_TEST_SUPERVISOR_RUNTIME_DIR"

// TestSupervisorHelperProcess is no test of its own: it serves the
// supervisor's socket, as gatewayd serve does, until its input ends.
func TestSupervisorHelperProcess(t *testing.T) {
	dir, helper := os.LookupEnv(supervisorHelperEnv)
	if !helper {
		t.Skip("runs only as the child of another test")
	}
	cfg, err := Settings{Enabled: true, User: currentUserName(t), RuntimeDir: dir}.Config(Inherited{}, nil)
	require.NoError(t, err)
	gw, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "gw-test"})
	require.NoError(t, err)
	stop, err := New(cfg).ServeConfiguration(gw, nil)
	require.NoError(t, err)
	defer stop()
	_, err = os.Stdout.WriteString("serving\n")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, os.Stdin)
	require.NoError(t, err)
}

// startSupervisorIn runs a supervisor whose working directory is dir and whose
// runtime directory is configured as runtimeDir.
func startSupervisorIn(t *testing.T, dir, runtimeDir string) {
	t.Helper()
	binary, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(binary, "-test.run=^TestSupervisorHelperProcess$") // #nosec G204 -- the test binary re-executes itself
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), supervisorHelperEnv+"="+runtimeDir)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	output := bufio.NewReader(stdout)
	t.Cleanup(func() {
		assert.NoError(t, stdin.Close())
		rest, err := io.ReadAll(output)
		assert.NoError(t, err)
		assert.NoError(t, cmd.Wait(), "the supervisor process: %s", rest)
	})
	line, err := output.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "serving\n", line)
}

// Two supervisors are configured with the same relative runtime directory and
// started in different working directories. Each binds a path of its own, so
// once their sockets are exchanged the client refuses both.
func TestServeConfiguration_SupervisorsWithTheSameRelativeDirectoryAreToldApart(t *testing.T) {
	const runtimeDir = "run"
	wd, err := os.Getwd()
	require.NoError(t, err)
	socketIn := func(dir string) string { return filepath.Join(dir, runtimeDir, ipc.SupervisorSocket) }
	// ask calls the socket in dir by a relative path. This process may lack
	// CAP_SETPCAP, which is checked after the bound path.
	ask := func(dir string) string {
		path, err := filepath.Rel(wd, socketIn(dir))
		require.NoError(t, err)
		client, err := ipc.DialSupervised(path)
		require.NoError(t, err)
		defer client.Close()
		_, err = client.BGPStatus(testContext(t))
		require.Error(t, err, "the gateway has no bgp section")
		return err.Error()
	}

	first, second := shortSocketDir(t), shortSocketDir(t)
	startSupervisorIn(t, first, runtimeDir)
	startSupervisorIn(t, second, runtimeDir)
	for _, dir := range []string{first, second} {
		assert.NotContains(t, ask(dir), "its listener bound", "the supervisor's own socket")
	}

	aside := filepath.Join(first, "aside.sock")
	require.NoError(t, os.Rename(socketIn(first), aside))
	require.NoError(t, os.Rename(socketIn(second), socketIn(first)))
	require.NoError(t, os.Rename(aside, socketIn(second)))
	// gRPC quotes the refusal once more.
	bound := func(dir string) string {
		return strings.Trim(strconv.Quote("its listener bound "+strconv.Quote(socketIn(dir))), `"`)
	}
	assert.Contains(t, ask(first), bound(second))
	assert.Contains(t, ask(second), bound(first))
}

func TestServeConfiguration_RefusesARelativeRuntimeDirectory(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	relative, err := filepath.Rel(wd, filepath.Join(t.TempDir(), "run"))
	require.NoError(t, err)
	supervisor := New(Config{RuntimeDir: relative, SocketGID: -1})
	_, err = supervisor.ServeConfiguration(nil, nil)
	var dirErr *ErrSocketDir
	require.ErrorAs(t, err, &dirErr)
	assert.Equal(t, relative, dirErr.Path)
	assert.NoDirExists(t, relative, "nothing is created")
}

func TestSettings_SettlesTheRuntimeDirectoryOnce(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	config := func(dir string) (Config, error) {
		return Settings{Enabled: true, User: currentUserName(t), RuntimeDir: dir}.Config(Inherited{}, nil)
	}
	cfg, err := config("state/../run/")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(wd, "run"), cfg.RuntimeDir)
	assert.Equal(t, filepath.Join(wd, "run", "routing.sock"), New(cfg).socketPath("routing"))

	long := "/" + strings.Repeat("d", 100)
	_, err = config(long)
	var tooLong *ipc.ErrSocketPathTooLong
	require.ErrorAs(t, err, &tooLong)
	assert.Equal(t, long, filepath.Dir(tooLong.Path))
	assert.ErrorContains(t, err, long)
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
