//go:build integration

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

package sdn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const (
	// envGatewaydPath names a prebuilt gatewayd; without it the test builds one.
	envGatewaydPath = "GATEWAYD_PATH"

	// gbEstablished is how the speaker reports a peer whose session is up.
	gbEstablished = "Established"

	// gbStopBound is how long gatewayd may take to stop on SIGTERM.
	gbStopBound = 30 * time.Second
)

// gbGatewaydConfig is a gateway whose only service is the BGP speaker, with
// the upstream router of startGRUpstream as its one peer.
const gbGatewaydConfig = `gateway:
  enabled: true
  id: gw-bgp-cli
  bgp:
    asn: %d
    router-id: 192.0.2.1
    listen-port: %d
    listen-addresses: [%s]
    peers:
      - address: %s
        asn: %d
        passive: true
        policy:
          import-default-accept: true
          export-default-accept: true
process:
  enabled: true
  user: nobody
  group: nogroup
  runtime-dir: %s
  platform-uids: [%d]
sdn:
  enabled: true
  environment:
    id: 4
`

// TestGatewayBGPCLI drives `platformctl sdn gateway bgp` through the
// GatewayService of platformd to a running gatewayd routing process: the
// peer's state is read back, a prefix it announces reaches the upstream
// router and one it withdraws leaves it. Once that process is gone the verbs
// say that it did not answer.
//
// The shared platformd of the suite names no gatewayd, and the verbs answer
// "not configured" there (TestOverlayMultiProtocol), so this test serves the
// GatewayService itself on a Unix socket.
func TestGatewayBGPCLI(t *testing.T) {
	ctx, cancel := LongRunningTestContext()
	t.Cleanup(cancel)

	port := grFreePort(t)
	upstream := startGRUpstream(t, port)
	socketDir, stopGatewayd := gbStartRoutingProcess(t, port)

	cli := NewCLIAdapter()
	cli.socketPath = gbServeGatewayService(t, socketDir)
	require.NoError(t, cli.Setup(ctx), "CLI setup")
	t.Cleanup(func() { require.NoError(t, cli.Teardown(), "CLI teardown") })

	gbAwaitPeer(t, ctx, cli, "the session with the upstream to establish", func(peer *platformv1.BGPPeer) bool {
		return peer.GetState() == gbEstablished
	})
	require.Empty(t, gbAnnounced(t, ctx, cli), "the gateway announces a prefix nobody asked for")

	_, err := cli.runCommand(ctx, "sdn", "gateway", "bgp", "announce", "--prefix", grPrefix.String())
	require.NoError(t, err, "announce %s", grPrefix)
	upstream.awaitRoute(t, false)
	require.Equal(t, []string{grPrefix.String()}, gbAnnounced(t, ctx, cli))
	gbAwaitPeer(t, ctx, cli, "the session to outlive the announce", func(peer *platformv1.BGPPeer) bool {
		return peer.GetState() == gbEstablished
	})

	_, err = cli.runCommand(ctx, "sdn", "gateway", "bgp", "withdraw", "--prefix", grPrefix.String())
	require.NoError(t, err, "withdraw %s", grPrefix)
	require.Eventually(t, func() bool {
		_, found := upstream.route(t)
		return !found
	}, grSessionBound, grPoll, "the upstream still holds the withdrawn %s", grPrefix)
	require.Empty(t, gbAnnounced(t, ctx, cli))
	gbAwaitPeer(t, ctx, cli, "the session to outlive the withdraw", func(peer *platformv1.BGPPeer) bool {
		return peer.GetState() == gbEstablished
	})

	stopGatewayd()
	_, err = cli.runCommand(ctx, "sdn", "gateway", "bgp", "peers")
	var failed ErrCLIExecutionFailed
	require.ErrorAs(t, err, &failed, "peers must fail with no routing process")
	require.Contains(t, failed.Stderr, "routing process did not answer")
}

// gbAwaitPeer polls `bgp peers` until the gateway's one peer satisfies ready.
func gbAwaitPeer(t *testing.T, ctx context.Context, cli *CLIAdapter, what string, ready func(*platformv1.BGPPeer) bool) {
	t.Helper()
	var last []*platformv1.BGPPeer
	deadline := time.Now().Add(grSessionBound)
	for {
		out, err := cli.runCommand(ctx, "sdn", "gateway", "bgp", "peers")
		require.NoError(t, err, "bgp peers")
		last = nil
		require.NoError(t, cli.parseJSONOutput(out, &last))
		require.Len(t, last, 1, "the gateway has one peer")
		require.Equal(t, grUpstreamAddress, last[0].GetAddress())
		require.EqualValues(t, grUpstreamASN, last[0].GetAsn())
		if ready(last[0]) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s; last peer: %v", grSessionBound, what, last[0])
		}
		time.Sleep(grPoll)
	}
}

// gbAnnounced returns the prefixes `bgp routes` prints.
func gbAnnounced(t *testing.T, ctx context.Context, cli *CLIAdapter) []string {
	t.Helper()
	out, err := cli.runCommand(ctx, "sdn", "gateway", "bgp", "routes")
	require.NoError(t, err, "bgp routes")
	var announced []*platformv1.AnnouncedPrefix
	require.NoError(t, cli.parseJSONOutput(out, &announced))
	prefixes := make([]string, 0, len(announced))
	for _, prefix := range announced {
		prefixes = append(prefixes, prefix.GetPrefix())
	}
	return prefixes
}

// gbServeGatewayService serves platformd's GatewayService on a Unix socket,
// its BGP verbs wired to the gatewayd sockets in socketDir, and returns the
// socket's path.
func gbServeGatewayService(t *testing.T, socketDir string) string {
	t.Helper()
	supervisor, err := ipc.DialSupervised(filepath.Join(socketDir, ipc.SupervisorSocket))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, supervisor.Close()) })
	routing, err := ipc.DialRouting(filepath.Join(socketDir, "routing.sock"), supervisor)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, routing.Close()) })

	dir, err := os.MkdirTemp("", "gwbgp-api-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "platformd.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	srv := grpc.NewServer(
		grpc.Creds(peercred.NewUnixTransportCredentials(peercred.WithRequireCredentials(true))),
		grpc.ChainUnaryInterceptor(peercred.UnixCredentialsUnaryInterceptorRequired()))
	platformv1.RegisterGatewayServiceServer(srv,
		daemon.NewGatewayService(daemon.WithBGP(ipc.NewRoutingClient(routing, supervisor))))
	served := make(chan error, 1)
	go func() { served <- srv.Serve(listener) }()
	t.Cleanup(func() {
		srv.Stop()
		require.NoError(t, <-served)
	})
	return socket
}

// gbStartRoutingProcess runs gatewayd's routing process as its supervisor
// does, with the BGP listener on port, and waits for its control socket. It
// returns the directory of that socket and a function that stops the process.
// The process drops to an unprivileged account, which only root can do.
func gbStartRoutingProcess(t *testing.T, port uint16) (string, func()) {
	t.Helper()
	binary := gbGatewaydBinary(t)
	uid, gid := gbServiceAccount(t)

	// The process reads its configuration and binds its socket after the
	// drop, so the directory cannot be t.TempDir (0700).
	dir, err := os.MkdirTemp("", "gwbgp-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, 0o755))
	runDir := filepath.Join(dir, "run")
	// The supervisor owns the directory and the process writes to it through
	// its group.
	require.NoError(t, os.Mkdir(runDir, 0o750))
	require.NoError(t, os.Chown(runDir, os.Getuid(), gid))
	require.NoError(t, os.Chmod(runDir, 0o770|os.ModeSetgid|os.ModeSticky))

	configPath := filepath.Join(dir, "gatewayd.yaml")
	config := fmt.Sprintf(gbGatewaydConfig, grGatewayASN, port, grGatewayAddress,
		grUpstreamAddress, grUpstreamASN, runDir, os.Getuid())
	require.NoError(t, os.WriteFile(configPath, []byte(config), 0o644))

	logPath := filepath.Join(dir, "gatewayd.log")
	logFile, err := os.Create(logPath)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, logFile.Close()) })
	logged := func() string {
		data, err := os.ReadFile(logPath)
		if err != nil {
			return err.Error()
		}
		return string(data)
	}

	socket := filepath.Join(runDir, "routing.sock")
	cmd := exec.Command(binary, "service", "run", "routing",
		"--config", configPath, "--data-dir", runDir, "--log-format", "text",
		"--ipc-socket", socket,
		"--supervisor-uid", strconv.Itoa(os.Getuid()),
		"--uid", strconv.Itoa(uid), "--gid", strconv.Itoa(gid))
	cmd.Stdout, cmd.Stderr = logFile, logFile
	require.NoError(t, cmd.Start())
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	stop := func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(gbStopBound):
			_ = cmd.Process.Kill()
			<-exited
			t.Errorf("gatewayd did not stop within %v of SIGTERM", gbStopBound)
		}
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Logf("gatewayd log:\n%s", logged())
		}
	})

	client, err := ipc.Dial(socket)
	require.NoError(t, err)
	defer func() { require.NoError(t, client.Close()) }()
	answers := func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := client.BGPStatus(ctx)
		var unreachable *ipc.ErrServiceUnreachable
		return !errors.As(err, &unreachable)
	}
	deadline := time.Now().Add(grSessionBound)
	for {
		if answers() {
			// The supervisor takes the socket over once its process answers,
			// and names that process on its own socket.
			require.NoError(t, os.Chown(socket, os.Getuid(), -1))
			gbServeSupervisor(t, runDir, cmd.Process.Pid)
			return runDir, stop
		}
		select {
		case <-exited:
			t.Fatalf("gatewayd exited before it served %s: %v", socket, cmd.ProcessState)
		case <-time.After(grPoll):
		}
		if time.Now().After(deadline) {
			t.Fatalf("gatewayd did not serve %s within %v", socket, grSessionBound)
		}
	}
}

// gbServeSupervisor serves the supervisor's own socket in runDir: it names
// process pid as the routing process.
func gbServeSupervisor(t *testing.T, runDir string, pid int) {
	t.Helper()
	pidfd, err := unix.PidfdOpen(pid, 0)
	require.NoError(t, err)
	identity, err := peercred.PidfdIdentityOf(pidfd)
	require.NoError(t, errors.Join(err, unix.Close(pidfd)))

	server := ipc.NewConfigurationServer(nil, func() peercred.PidfdIdentity { return identity },
		ipc.Policy{ControlUIDs: []uint32{uint32(os.Getuid())}})
	require.NoError(t, server.Listen(filepath.Join(runDir, ipc.SupervisorSocket), 0o600, -1))
	served := make(chan error, 1)
	go func() { served <- server.Serve() }()
	t.Cleanup(func() {
		server.Stop()
		require.NoError(t, <-served)
	})
}

// gbGatewaydBinary returns the gatewayd the environment names, or builds one
// with this test binary's own build tags.
func gbGatewaydBinary(t *testing.T) string {
	t.Helper()
	if binary := os.Getenv(envGatewaydPath); binary != "" {
		return binary
	}
	info, ok := debug.ReadBuildInfo()
	require.True(t, ok, "the test binary carries no build information")
	tags := ""
	for _, setting := range info.Settings {
		if setting.Key == "-tags" {
			tags = setting.Value
		}
	}
	require.NotEmpty(t, tags, "the test binary names no build tags")
	binary := filepath.Join(t.TempDir(), "gatewayd")
	out, err := exec.Command("go", "build", "-buildvcs=false", "-tags", tags, "-o", binary,
		"github.com/jeremyhahn/go-trusted-platform/cmd/gatewayd").CombinedOutput()
	require.NoError(t, err, "build gatewayd: %s", out)
	return binary
}

// gbServiceAccount returns the uid and gid the routing process drops to.
func gbServiceAccount(t *testing.T) (int, int) {
	t.Helper()
	account, err := user.Lookup("nobody")
	require.NoError(t, err)
	uid, err := strconv.Atoi(account.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(account.Gid)
	require.NoError(t, err)
	return uid, gid
}
