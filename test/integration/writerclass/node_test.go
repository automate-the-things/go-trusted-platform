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

//go:build integration

package writerclass

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// Environment variables the runner sets for this suite
// (build/docker/devcontainer/run-integration-tests.sh, prepare_writerclass).
const (
	// envBinary is the platformd the suite starts.
	envBinary = "PLATFORM_WRITERCLASS_BIN"
	// envConfig is the shared integration configuration the suite's own
	// configuration file is made from.
	envConfig = "PLATFORM_WRITERCLASS_CONFIG"
	// envDir is the directory of the node. Every test starts platformd on
	// it: the node has one TPM, whose keys belong to one platform directory.
	envDir = "PLATFORM_WRITERCLASS_DIR"
)

const (
	// ovsBridge is the bridge the runner makes in Open vSwitch.
	ovsBridge = "br-platform-int"

	startTimeout = 3 * time.Minute
	stopTimeout  = time.Minute
	callTimeout  = 30 * time.Second
	pollInterval = 250 * time.Millisecond

	// loopback is the address every listener of the daemon binds.
	loopback = "127.0.0.1"
	// portAttempts bounds the search for a port free on both TCP and UDP.
	portAttempts = 16

	// logTail is how much of the daemon's output a failed start or stop prints.
	logTail = 16 << 10

	// operatorSecret opens the node's store, which no TPM of this suite seals.
	operatorSecret = "123456"

	// serving is what platformd prints once every web service has bound its
	// listeners. platformd registers for SIGTERM before it, and reports
	// SYSTEM_STATUS_READY before it registers.
	serving = "Platform daemon running with webservices."
)

// section is one mapping of the configuration file.
type section = map[string]any

// node is one run of platformd on the suite's platform directory, with the
// clients that reach it over its Unix socket.
type node struct {
	cmd     *exec.Cmd
	exited  chan struct{}
	conn    *grpc.ClientConn
	logPath string
	// stopped is set once the test has judged the end of platformd.
	stopped bool

	daemon  platformv1.PlatformDaemonClient
	proxy   platformv1.ProxyServiceClient
	gateway platformv1.GatewayServiceClient
	sdn     platformv1.SDNServiceClient
}

// declared is what a test's configuration file says beyond the parts every
// start of the suite shares.
type declared struct {
	// proxy is the proxy: section.
	proxy section
	// pools is sdn.ipam.pools.
	pools []section
	// zones is sdn.zones.
	zones []section
}

// requireEnv returns the value of name, which the runner sets.
func requireEnv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	require.NotEmptyf(t, v, "%s is unset: build/docker/devcontainer/run-integration-tests.sh sets it for the writerclass target", name)
	return v
}

// writeConfig writes the configuration file of one node to dir and returns its
// path. It is the shared integration configuration with the suite's own
// directories, the declared sections, and the address pools in the persistent
// backend, so that a pool is still stored at the next start. The file has a
// web service, on tlsPort, because platformd makes the zones' VLANs only beside
// one.
func writeConfig(t *testing.T, dir string, tlsPort int, want declared) string {
	t.Helper()
	raw, err := os.ReadFile(requireEnv(t, envConfig))
	require.NoError(t, err)
	cfg := section{}
	require.NoError(t, yaml.Unmarshal(raw, &cfg))

	cfg["platform-dir"] = dir
	cfg["log-dir"] = filepath.Join(dir, "log")
	cfg["ca-dir"] = filepath.Join(dir, "ca")
	quicbaas, ok := cfg["quicbaas"].(section)
	require.True(t, ok, "the shared configuration has no quicbaas section")
	quicbaas["data-dir"] = filepath.Join(dir, "quicbaas")
	vtpm, ok := cfg["vtpm"].(section)
	require.True(t, ok, "the shared configuration has no vtpm section")
	vtpm["base-dir"] = filepath.Join(dir, "vtpm")

	// The suite reads neither name nor time service, and the runner starts
	// chronyd for the shared daemon only.
	delete(cfg, "dns")
	delete(cfg, "ntp")

	sdn, ok := cfg["sdn"].(section)
	require.True(t, ok, "the shared configuration has no sdn section")
	delete(sdn, "overlay")
	sdn["zones"] = want.zones
	sdn["ipam"] = section{"backend": "quicbaas", "pools": want.pools}
	if want.proxy != nil {
		cfg["proxy"] = want.proxy
	}

	cfg["webservices"] = []section{{
		"name":      "writerclass",
		"home":      filepath.Join(dir, "www"),
		"bind-host": loopback,
		"port":      0,
		"tls-port":  tlsPort,
		"index":     "index.html",
		"jwt":       section{"expiration": 60, "issuer": "trusted-platform"},
		"key": section{
			"algorithm":           "ECDSA",
			"ecc":                 section{"curve": "P-256"},
			"signature-algorithm": "ECDSA-SHA256",
			"hash":                "SHA-256",
			"store":               "software",
			"password":            "123456",
			"platform-policy":     true,
		},
		"certificate": section{
			"subject": section{"cn": "localhost", "organization": "Trusted Platform Integration Tests", "country": "US"},
			"sans":    section{"dns": []string{"localhost"}},
		},
	}}

	for _, sub := range []string{"log", "ca", "quicbaas", "vtpm", "www"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o755))
	}
	out, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	path := filepath.Join(dir, "platformd.yaml")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

// startNode starts platformd with a file that declares want, waits until it
// reports that it is ready, and stops it when the test ends.
func startNode(t *testing.T, want declared) *node {
	t.Helper()
	dir := requireEnv(t, envDir)
	ports := choosePorts(t)
	configPath := writeConfig(t, dir, ports.tls, want)
	socketPath := filepath.Join(dir, "platformd.sock")

	n := &node{
		exited:  make(chan struct{}),
		logPath: filepath.Join(dir, "platformd-output.log"),
	}
	logFile, err := os.Create(n.logPath)
	require.NoError(t, err)
	// platformd holds its own descriptor of the file.
	defer func() { require.NoError(t, logFile.Close()) }()

	n.cmd = exec.Command(requireEnv(t, envBinary), "serve",
		"--config", configPath,
		"--platform-dir", dir,
		"--log-dir", filepath.Join(dir, "log"),
		"--ca-dir", filepath.Join(dir, "ca"),
		"--socket-path", socketPath,
		"--rest-port", strconv.Itoa(ports.rest),
		"--grpc-port", strconv.Itoa(ports.grpc),
		"--quic-port", strconv.Itoa(ports.quic),
		"--mcp-port", strconv.Itoa(ports.mcp),
		"--raw-so-pin", "123456",
		"--raw-pin", "123456",
		"--enable-mtls",
		"--debug",
	)
	n.cmd.Stdout = logFile
	n.cmd.Stderr = logFile
	require.NoError(t, n.cmd.Start())
	go func() {
		// The exit status is in n.cmd.ProcessState once exited is closed.
		_ = n.cmd.Wait()
		close(n.exited)
	}()
	t.Cleanup(func() { n.stop(t) })

	n.conn, err = grpc.NewClient("unix://"+socketPath, helpers.GRPCUnixCredentials())
	require.NoError(t, err)
	n.daemon = platformv1.NewPlatformDaemonClient(n.conn)
	n.proxy = platformv1.NewProxyServiceClient(n.conn)
	n.gateway = platformv1.NewGatewayServiceClient(n.conn)
	n.sdn = platformv1.NewSDNServiceClient(n.conn)
	n.waitReady(t, socketPath)
	return n
}

// waitReady gives the gate on the daemon's socket the operator's secret and
// returns once platformd reports SYSTEM_STATUS_READY and has printed
// serving, so that a SIGTERM from then on reaches its graceful stop. It fails
// the test with the daemon's output when platformd exits or does not get there
// in time.
func (n *node) waitReady(t *testing.T, socketPath string) {
	t.Helper()
	deadline := time.After(startTimeout)
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		select {
		case <-n.exited:
			n.stopped = true
			t.Fatalf("platformd exited during its start: %s\n%s", n.cmd.ProcessState, n.output(t))
		case <-deadline:
			t.Fatalf("platformd was not ready after %s\n%s", startTimeout, n.output(t))
		case <-tick.C:
			ctx, cancel := context.WithTimeout(t.Context(), callTimeout)
			_, err := helpers.AnswerGate(ctx, socketPath, operatorSecret)
			require.NoError(t, err, "the gate refused the operator")
			resp, err := n.daemon.GetStatus(ctx, &platformv1.GetStatusRequest{})
			cancel()
			if err != nil || resp.GetStatus() != platformv1.SystemStatus_SYSTEM_STATUS_READY {
				continue
			}
			printed, err := os.ReadFile(n.logPath)
			require.NoError(t, err)
			if bytes.Contains(printed, []byte(serving)) {
				return
			}
		}
	}
}

// stop ends platformd the way an init system does and waits for its exit, so
// the next start finds the datastore closed and the TPM free. An exit before
// the SIGTERM, and an exit status other than success after it, fail the test. A
// second call does nothing.
func (n *node) stop(t *testing.T) {
	t.Helper()
	if n.conn != nil {
		if err := n.conn.Close(); err != nil {
			t.Errorf("close the connection to platformd: %v", err)
		}
		n.conn = nil
	}
	if n.stopped {
		return
	}
	n.stopped = true
	select {
	case <-n.exited:
		t.Errorf("platformd exited before the test stopped it: %s\n%s", n.cmd.ProcessState, n.output(t))
		return
	default:
	}
	if err := n.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("stop platformd: %v", err)
	}
	select {
	case <-n.exited:
		if !n.cmd.ProcessState.Success() {
			t.Errorf("platformd did not stop cleanly on SIGTERM: %s\n%s", n.cmd.ProcessState, n.output(t))
		}
	case <-time.After(stopTimeout):
		if err := n.cmd.Process.Kill(); err != nil {
			t.Errorf("kill platformd: %v", err)
		}
		<-n.exited
		t.Errorf("platformd did not stop within %s of SIGTERM\n%s", stopTimeout, n.output(t))
	}
}

// output returns the end of what platformd wrote.
func (n *node) output(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(n.logPath)
	if err != nil {
		return "no output of platformd: " + err.Error()
	}
	if len(raw) > logTail {
		raw = raw[len(raw)-logTail:]
	}
	return string(raw)
}

// callContext bounds one call to the daemon.
func callContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), callTimeout)
	t.Cleanup(cancel)
	return ctx
}

// proxyRoutes returns the routes the daemon serves by ID.
func (n *node) proxyRoutes(t *testing.T) map[string]*platformv1.ProxyRoute {
	t.Helper()
	resp, err := n.proxy.ListRoutes(callContext(t), &platformv1.ListProxyRoutesRequest{})
	require.NoError(t, err)
	out := make(map[string]*platformv1.ProxyRoute, len(resp.GetRoutes()))
	for _, r := range resp.GetRoutes() {
		out[r.GetId()] = r
	}
	return out
}

// proxyPools returns the backend pools the daemon serves by ID.
func (n *node) proxyPools(t *testing.T) map[string]*platformv1.ProxyPool {
	t.Helper()
	resp, err := n.proxy.ListPools(callContext(t), &platformv1.ListProxyPoolsRequest{})
	require.NoError(t, err)
	out := make(map[string]*platformv1.ProxyPool, len(resp.GetPools()))
	for _, p := range resp.GetPools() {
		out[p.GetId()] = p
	}
	return out
}

// addressPools returns the address pools the daemon serves by name.
func (n *node) addressPools(t *testing.T) map[string]*platformv1.IPAMPool {
	t.Helper()
	resp, err := n.gateway.ListIPAMPools(callContext(t), &platformv1.ListIPAMPoolsRequest{})
	require.NoError(t, err)
	out := make(map[string]*platformv1.IPAMPool, len(resp.GetPools()))
	for _, p := range resp.GetPools() {
		out[p.GetName()] = p
	}
	return out
}

// zones returns the network zones the daemon serves by name.
func (n *node) zones(t *testing.T) map[string]*platformv1.NetworkZone {
	t.Helper()
	resp, err := n.sdn.ListNetworkZones(callContext(t), &platformv1.ListNetworkZonesRequest{})
	require.NoError(t, err)
	out := make(map[string]*platformv1.NetworkZone, len(resp.GetZones()))
	for _, z := range resp.GetZones() {
		out[z.GetConfig().GetName()] = z
	}
	return out
}

// nodePorts are the ports of one start of platformd, all on loopback.
type nodePorts struct {
	// rest is validated only: beside a web service the daemon opens no REST
	// listener of its own.
	rest int
	grpc int
	mcp  int
	quic int
	// tls is the web service's TLS port: HTTPS on TCP and HTTP/3 on UDP.
	tls int
}

// choosePorts returns ports nothing listens on. It probes loopback, which is
// where platformd binds each of them: the daemon's transports by default, the
// web service by its bind-host. Every probe stays open until the last port is
// chosen, so no two ports are the same.
func choosePorts(t *testing.T) nodePorts {
	t.Helper()
	var held []io.Closer
	defer func() {
		for _, c := range held {
			require.NoError(t, c.Close())
		}
	}()
	tcp := func() int {
		l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", net.JoinHostPort(loopback, "0"))
		require.NoError(t, err)
		held = append(held, l)
		addr, ok := l.Addr().(*net.TCPAddr)
		require.True(t, ok)
		return addr.Port
	}
	udp := func(port int) (int, error) {
		c, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", net.JoinHostPort(loopback, strconv.Itoa(port)))
		if err != nil {
			return 0, err
		}
		held = append(held, c)
		addr, ok := c.LocalAddr().(*net.UDPAddr)
		require.True(t, ok)
		return addr.Port, nil
	}

	ports := nodePorts{rest: tcp(), grpc: tcp(), mcp: tcp()}
	var err error
	ports.quic, err = udp(0)
	require.NoError(t, err)
	for range portAttempts {
		// A TCP port whose UDP twin is taken stays held, so the next attempt
		// gets another one.
		port := tcp()
		_, err = udp(port)
		if err == nil {
			ports.tls = port
			return ports
		}
		require.ErrorIs(t, err, syscall.EADDRINUSE)
	}
	require.NoErrorf(t, err, "no port is free on both TCP and UDP after %d attempts", portAttempts)
	return ports
}
