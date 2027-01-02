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

//go:build integration

package tpm

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	idevidsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/idevid"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/mcp"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

const (
	// envPlatformdPath names the platformd binary the runner built.
	envPlatformdPath = "PLATFORM_MCP_PATH"

	// suiteConfigPath is the config of the suite's shared daemon, relative
	// to this package.
	suiteConfigPath = "../config.yaml"

	// swtpmProvisionPath is the runner's own TPM provisioning, relative to
	// this package.
	swtpmProvisionPath = "../../../build/docker/devcontainer/swtpm-provision.sh"

	// espMountPoint is where platformd looks for the EFI system partition.
	espMountPoint = "/boot/efi"

	// loopMajor is the block device major number of the loop driver.
	loopMajor = 7

	// maxLoopMinor is the highest minor number a Linux device number holds.
	maxLoopMinor = 1<<20 - 1

	// The common names of the certificate authorities in suiteConfigPath.
	suiteRootCN         = "root-ca.localhost"
	suiteIntermediateCN = "ca01.localhost"

	identityDaemonStart = 3 * time.Minute
	identityPoll        = 250 * time.Millisecond
)

// TestIDevIDChainIssuedIdentity reads the certificate chain of a device whose
// IDevID certificate the platform's CA issued, on every transport and with
// platformctl.
//
// It runs a platformd of its own, on a TPM of its own. The suite's shared daemon
// has no idevid section, so it refuses an IDevID certificate, and the other
// tests of this package rely on that (testIDevIDChain, TestIdentityCLI).
func TestIDevIDChainIssuedIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	startIdentityDaemon(t, ctx)
	issued := checkKeptIDevIDIssuers(t, ctx)

	adapters := []TPMCommands{
		NewCLIAdapter(),
		NewRESTAdapter(),
		NewGRPCAdapter(),
		NewQUICAdapter(),
		NewMCPAdapter(),
		newSDKMCPAdapter(),
		NewUnixAdapter(),
	}
	gate := helpers.NewAdapterGate(t, "tpm", helpers.AdapterNames(adapters)...)
	for _, adapter := range adapters {
		t.Run(adapter.Name(), func(t *testing.T) {
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			defer func() { assert.NoError(t, adapter.Teardown()) }()

			callCtx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			chain, err := adapter.IDevIDChain(callCtx)
			require.NoError(t, err)
			requireIssuedChain(t, issued, chain)
		})
	}
}

// requireIssuedChain requires chain to be the certificates of issued, the
// device's first and the root last, with the valid verdict.
func requireIssuedChain(t *testing.T, issued []*x509.Certificate, chain *idevidsvc.IDevIDChain) {
	t.Helper()
	require.NotNil(t, chain)
	subjects := make([]string, 0, len(chain.Certificates))
	for _, cert := range chain.Certificates {
		subjects = append(subjects, cert.SubjectCN)
	}
	require.Equal(t, []string{issued[0].Subject.CommonName, suiteIntermediateCN, suiteRootCN}, subjects,
		"the chain runs from the device certificate to its root")
	require.Len(t, chain.Certificates, len(issued))
	for i, cert := range chain.Certificates {
		returned := parseCertificates(t, []byte(cert.PEM))
		require.Len(t, returned, 1, "certificate %d", i+1)
		require.Equal(t, issued[i].Raw, returned[0].Raw,
			"certificate %d is the issued one, %s", i+1, issued[i].Subject)
	}
	require.Equal(t, idevidsvc.IDevIDChainStatusValid, chain.Verdict.Status,
		"verdict reason: %s", chain.Verdict.Reason)
}

// sdkMCPAdapter is the MCP adapter with the chain read through the Go SDK's
// MCP connection, where MCPAdapter calls the tool itself.
type sdkMCPAdapter struct {
	*MCPAdapter
	client platform.Client
}

func newSDKMCPAdapter() *sdkMCPAdapter {
	return &sdkMCPAdapter{MCPAdapter: NewMCPAdapter()}
}

func (a *sdkMCPAdapter) Name() string { return "MCP SDK" }

func (a *sdkMCPAdapter) Setup(ctx context.Context) error {
	if err := a.MCPAdapter.Setup(ctx); err != nil {
		return err
	}
	client, err := platform.Connect(ctx, platform.NewOptions(
		platform.WithOnlyProtocol(platform.ProtocolMCP),
		platform.WithMCPAddr(a.endpoint),
		platform.WithTLSConfig(helpers.TLSConfigOrInsecure()),
	))
	if err != nil {
		return err
	}
	a.client = client
	return nil
}

func (a *sdkMCPAdapter) Teardown() error {
	return errors.Join(a.client.Close(), a.MCPAdapter.Teardown())
}

func (a *sdkMCPAdapter) IDevIDChain(ctx context.Context) (*idevidsvc.IDevIDChain, error) {
	return idevidsvc.NewClientFromGRPC(a.client.IDevID()).GetIDevIDChainDomain(ctx)
}

// checkKeptIDevIDIssuers requires that the daemon kept the issuers of the
// IDevID certificate it issued itself at first boot. It then installs that
// certificate once more, followed by its issuers, so that the tests after it
// read a chain kept by an install. It returns the chain, the device
// certificate first and the root last.
func checkKeptIDevIDIssuers(t *testing.T, ctx context.Context) []*x509.Certificate {
	t.Helper()
	conn, err := grpc.NewClient(os.Getenv(EnvPlatformGRPCEndpoint), helpers.GRPCTransportCredentials())
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close()) }()

	idevid := idevidsvc.NewClientFromGRPC(pb.NewIDevIDServiceClient(conn))
	installed, err := idevid.GetIDevIDCertificateDomain(ctx)
	require.NoError(t, err)
	device := parseCertificates(t, []byte(installed.PEM))
	require.Len(t, device, 1)

	bundle, err := pb.NewCAServiceClient(conn).GetCABundle(ctx, &pb.GetCABundleRequest{IncludeIntermediates: true})
	require.NoError(t, err)
	chain := append(device, issuersOf(t, device[0], parseCertificates(t, bundle.GetBundle().GetPem()))...)

	kept, err := idevid.GetIDevIDChainDomain(ctx)
	require.NoError(t, err)
	requireIssuedChain(t, chain, kept)

	var chainPEM bytes.Buffer
	for _, cert := range chain {
		require.NoError(t, pem.Encode(&chainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	ok, message, err := idevid.InstallIDevIDCertificateDomain(ctx, chainPEM.Bytes())
	require.NoError(t, err)
	require.True(t, ok, message)
	return chain
}

// issuersOf returns the issuers of cert among candidates, the nearest first
// and the self-signed root last.
func issuersOf(t *testing.T, cert *x509.Certificate, candidates []*x509.Certificate) []*x509.Certificate {
	t.Helper()
	var issuers []*x509.Certificate
	for !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		var issuer *x509.Certificate
		for _, candidate := range candidates {
			if bytes.Equal(cert.RawIssuer, candidate.RawSubject) && cert.CheckSignatureFrom(candidate) == nil {
				issuer = candidate
				break
			}
		}
		require.NotNil(t, issuer, "the CA bundle has no issuer for %s", cert.Subject)
		issuers = append(issuers, issuer)
		cert = issuer
	}
	return issuers
}

func parseCertificates(t *testing.T, raw []byte) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		certs = append(certs, cert)
	}
	return certs
}

// startIdentityDaemon starts a TPM and a platformd whose config has the iak
// and idevid sections, so that its CA issues the device identity at first
// boot. It points this test's adapters at that daemon, gives its gate the
// operator's secret, and returns once the daemon reports itself ready. Both processes end with the test.
func startIdentityDaemon(t *testing.T, ctx context.Context) {
	t.Helper()
	platformd := os.Getenv(envPlatformdPath)
	require.NotEmpty(t, platformd, "%s must name the platformd binary", envPlatformdPath)

	// Not t.TempDir: its path is too long for a Unix socket's.
	dir, err := os.MkdirTemp("", "idevid-chain-")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })

	esp := espDevice(t, ctx, dir)
	configPath := writeIdentityConfig(t, dir, startIdentityTPM(t, ctx, filepath.Join(dir, "swtpm")))
	ports := freeLoopbackPorts(t)
	socket := filepath.Join(dir, "platformd.sock")
	exited := startProcess(t, filepath.Join(dir, "platformd.log"), "unshare", withESP(esp, platformd, "serve",
		"--config", configPath,
		"--enable-mtls",
		"--socket-path", socket,
		"--rest-port", ports.rest,
		"--grpc-port", ports.grpc,
		"--quic-port", ports.quic,
		"--mcp-port", ports.mcp,
		"--raw-so-pin", "123456",
		"--raw-pin", "123456",
		"--debug",
	)...)

	clientBundle := filepath.Join(dir, "tls", "client-bundle.pem")
	for name, value := range map[string]string{
		"PLATFORMD_SOCKET":      socket,
		EnvPlatformUnixSocket:   socket,
		EnvPlatformRESTEndpoint: "https://localhost:" + ports.rest,
		EnvPlatformGRPCEndpoint: "localhost:" + ports.grpc,
		EnvPlatformQUICEndpoint: "localhost:" + ports.quic,
		EnvPlatformMCPEndpoint:  "https://localhost:" + ports.mcp,
		helpers.EnvClientCert:   clientBundle,
		helpers.EnvClientKey:    clientBundle,
		helpers.EnvCACert:       filepath.Join(dir, "tls", "ca-bundle.crt"),
	} {
		t.Setenv(name, value)
	}

	waitFor(t, ctx, exited, "platformd to report itself ready", func() bool {
		gateCtx, cancelGate := context.WithTimeout(ctx, 30*time.Second)
		defer cancelGate()
		_, err := helpers.AnswerGate(gateCtx, socket, "123456")
		require.NoError(t, err, "the gate refused the operator")
		if !helpers.MTLSEnabled() {
			return false
		}
		conn, err := grpc.NewClient("unix://"+socket, helpers.GRPCUnixCredentials())
		if err != nil {
			return false
		}
		defer func() { _ = conn.Close() }()
		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		resp, err := pb.NewPlatformDaemonClient(conn).GetStatus(callCtx, &pb.GetStatusRequest{})
		return err == nil && resp.GetStatus() == pb.SystemStatus_SYSTEM_STATUS_READY
	})
}

// espDevice returns a loop device that holds an empty FAT file system, for use
// as an EFI system partition. The device is detached when the test ends.
func espDevice(t *testing.T, ctx context.Context, dir string) string {
	t.Helper()
	backing := filepath.Join(dir, "esp.img")
	require.NoError(t, os.WriteFile(backing, nil, 0o600))
	require.NoError(t, os.Truncate(backing, 64<<20))
	out, err := exec.CommandContext(ctx, "mkfs.vfat", "-F", "32", "-n", "EFI", backing).CombinedOutput()
	require.NoError(t, err, "mkfs.vfat: %s", out)
	return attachLoop(t, ctx, backing)
}

// withESP returns the arguments of unshare that run command in a mount
// namespace of its own, with device mounted as the EFI system partition.
// platformd provisions a TPM that lacks the configured identity keys only
// beside a mounted partition that holds no sealed key: without one it cannot
// tell whether a clear would destroy a seal (pkg/app/tpm_seal_guard.go).
//
// The suite's shared daemon looks at the same mount point, and private
// propagation keeps the mount from it. unshare and the shell each replace
// themselves with the next program, so the process started is command itself,
// and the mount ends with it. It needs root, as the runner has.
func withESP(device string, command ...string) []string {
	const mountAndRun = `mkdir -p "$2"
mount -t vfat "$1" "$2"
mkdir "$2/EFI"
shift 2
exec "$@"`
	return append([]string{
		"--mount", "--propagation", "private", "--",
		"sh", "-ec", mountAndRun, "with-esp", device, espMountPoint,
	}, command...)
}

// attachLoop attaches backing to a free loop device until the test ends. It
// creates the device's node first when it is missing: a container's /dev
// lists only the loop devices that existed when it started. Another process
// can take the free device in between, so it tries more than once.
func attachLoop(t *testing.T, ctx context.Context, backing string) string {
	t.Helper()
	control, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() { assert.NoError(t, control.Close()) }()

	var stderr bytes.Buffer
	for range 5 {
		free, err := unix.IoctlRetInt(int(control.Fd()), unix.LOOP_CTL_GET_FREE)
		require.NoError(t, err, "find a free loop device")
		if free < 0 || free > maxLoopMinor {
			require.FailNow(t, "no loop device", "the kernel names loop device %d", free)
		}
		err = unix.Mknod(fmt.Sprintf("/dev/loop%d", free), unix.S_IFBLK|0o600,
			int(unix.Mkdev(loopMajor, uint32(free))))
		if !errors.Is(err, unix.EEXIST) {
			require.NoError(t, err, "create the node of loop device %d", free)
		}
		losetup := exec.CommandContext(ctx, "losetup", "--find", "--show", backing)
		losetup.Stderr = &stderr
		if out, err := losetup.Output(); err == nil {
			device := string(bytes.TrimSpace(out))
			t.Cleanup(func() { assert.NoError(t, exec.Command("losetup", "--detach", device).Run()) })
			return device
		}
	}
	require.FailNow(t, "no loop device", "losetup: %s", stderr.String())
	return ""
}

// startIdentityTPM provisions a swtpm the way the runner provisions the
// suite's, starts it and returns its socket.
func startIdentityTPM(t *testing.T, ctx context.Context, state string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(state, 0o700))
	out, err := exec.CommandContext(ctx, "bash", "-c",
		`source "$1" && provision_swtpm_state "$2"`, "swtpm-provision", swtpmProvisionPath, state).CombinedOutput()
	require.NoError(t, err, "provision the TPM: %s", out)

	socket := filepath.Join(state, "swtpm.sock")
	exited := startProcess(t, filepath.Join(state, "swtpm.log"), "swtpm", "socket", "--tpm2",
		"--tpmstate", "dir="+state,
		"--server", "type=unixio,path="+socket,
		"--ctrl", "type=unixio,path="+socket+".ctrl",
		"--flags", "startup-clear,not-need-init",
	)
	waitFor(t, ctx, exited, "the TPM's socket", func() bool {
		_, err := os.Stat(socket)
		return err == nil
	})
	return socket
}

// writeIdentityConfig writes the suite's config with the directories moved
// under dir, the TPM at tpmSocket and the iak and idevid sections added. The
// sections that claim something the shared daemon already holds on this host
// are left out: the DNS port, chrony and the OVS bridge.
func writeIdentityConfig(t *testing.T, dir, tpmSocket string) string {
	t.Helper()
	raw, err := os.ReadFile(suiteConfigPath)
	require.NoError(t, err)
	var config map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &config))
	for _, shared := range []string{"dns", "ntp", "sdn"} {
		delete(config, shared)
	}

	config["platform-dir"] = dir
	config["config-dir"] = filepath.Join(dir, "etc")
	config["log-dir"] = filepath.Join(dir, "log")
	config["ca-dir"] = filepath.Join(dir, "ca")
	configSection(t, config, "quicbaas")["data-dir"] = filepath.Join(dir, "quicbaas")
	configSection(t, config, "vtpm")["base-dir"] = filepath.Join(dir, "vtpm")

	tpm := configSection(t, config, "tpm")
	tpm["device"] = tpmSocket
	tpm["iak"] = map[string]any{
		"debug":               true,
		"hash":                "SHA-256",
		"handle":              0x81010002,
		"rsa":                 map[string]any{"size": 2048},
		"signature-algorithm": "SHA256-RSA",
	}
	tpm["idevid"] = map[string]any{
		"model":               "tpm-suite",
		"serial":              "idevid-chain-01",
		"debug":               true,
		"hash":                "SHA-256",
		"handle":              0x81020000,
		"pad":                 true,
		"rsa":                 map[string]any{"size": 2048},
		"signature-algorithm": "SHA256-RSA",
	}

	out, err := yaml.Marshal(config)
	require.NoError(t, err)
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

func configSection(t *testing.T, config map[string]any, name string) map[string]any {
	t.Helper()
	section, ok := config[name].(map[string]any)
	require.True(t, ok, "%s has no %s section", suiteConfigPath, name)
	return section
}

type loopbackPorts struct {
	rest, grpc, quic, mcp string
}

// freeLoopbackPorts chooses the daemon's ports. All four sockets are held
// until the last one is bound, so the ports are distinct per network.
func freeLoopbackPorts(t *testing.T) loopbackPorts {
	t.Helper()
	var held []io.Closer
	defer func() {
		for _, socket := range held {
			assert.NoError(t, socket.Close())
		}
	}()
	tcp := func() string {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		held = append(held, listener)
		return fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	}
	udp := func() string {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		held = append(held, conn)
		return fmt.Sprint(conn.LocalAddr().(*net.UDPAddr).Port)
	}
	return loopbackPorts{rest: tcp(), grpc: tcp(), quic: udp(), mcp: tcp()}
}

// startProcess runs a program until the test ends, its output in logPath. A
// failed test prints the end of that log. The channel closes when the
// program exits.
func startProcess(t *testing.T, logPath, name string, args ...string) <-chan struct{} {
	t.Helper()
	log, err := os.Create(logPath)
	require.NoError(t, err)
	cmd := exec.Command(name, args...)
	cmd.Stdout = log
	cmd.Stderr = log
	require.NoError(t, cmd.Start())

	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_ = cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		assert.NoError(t, log.Close())
		if !t.Failed() {
			return
		}
		const shown = 8 << 10
		if raw, err := os.ReadFile(logPath); err == nil {
			t.Logf("the end of %s:\n%s", logPath, raw[max(0, len(raw)-shown):])
		}
	})
	return exited
}

// waitFor polls until ready reports true, and fails the test when the process
// behind exited ends first or identityDaemonStart passes.
func waitFor(t *testing.T, ctx context.Context, exited <-chan struct{}, what string, ready func() bool) {
	t.Helper()
	deadline, cancel := context.WithTimeout(ctx, identityDaemonStart)
	defer cancel()
	ticker := time.NewTicker(identityPoll)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-exited:
			require.FailNow(t, "the process exited", "waiting for %s", what)
		case <-deadline.Done():
			require.FailNow(t, "timed out", "waiting for %s", what)
		case <-ticker.C:
		}
	}
}
