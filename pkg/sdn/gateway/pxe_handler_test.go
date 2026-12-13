package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// fakePXEServer stands in for ipxe.Server: Start blocks until its context
// ends or Stop is called, and is ready at once unless startErr is set.
type fakePXEServer struct {
	startErr error

	mu      sync.Mutex
	config  *ipxe.ServerConfig
	starts  int
	stops   int
	running bool
	stop    chan struct{}
	ready   chan struct{}
}

func newFakePXEServer() *fakePXEServer {
	return &fakePXEServer{stop: make(chan struct{}), ready: make(chan struct{})}
}

func (s *fakePXEServer) Start(ctx context.Context) error {
	s.mu.Lock()
	s.starts++
	if s.startErr != nil {
		s.mu.Unlock()
		return s.startErr
	}
	s.running = true
	close(s.ready)
	s.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-s.stop:
	}
	s.mu.Lock()
	s.running = false
	s.mu.Unlock()
	return nil
}

func (s *fakePXEServer) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stops++
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	return nil
}

func (s *fakePXEServer) Ready() <-chan struct{} { return s.ready }

func (s *fakePXEServer) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// pxeBootFiles writes a kernel and an initrd into one directory.
func pxeBootFiles(t *testing.T) (kernel, initrd string) {
	t.Helper()
	dir := t.TempDir()
	kernel = filepath.Join(dir, "vmlinuz")
	initrd = filepath.Join(dir, "initrd.img")
	require.NoError(t, os.WriteFile(kernel, []byte("kernel"), 0o600))
	require.NoError(t, os.WriteFile(initrd, []byte("initrd"), 0o600))
	return kernel, initrd
}

// pxeTestConfig enables pxe on zone405 (10.40.5.1/24) with an injected
// server. Its Host is the dhcp test runtime, so dhcp can be enabled on it too.
func pxeTestConfig(t *testing.T, id string, server *fakePXEServer) *GatewayConfig {
	t.Helper()
	kernel, initrd := pxeBootFiles(t)
	cfg := dhcpTestConfig(id, &fakeDHCPIPAM{}, &fakeDHCPServer{})
	cfg.DHCP = nil
	cfg.PXE = &PXEServiceConfig{
		Enabled:           true,
		Interface:         "zone405",
		HTTPPort:          8069,
		TFTPPort:          6969,
		KernelPath:        kernel,
		InitrdPath:        initrd,
		FirmwareDir:       "/usr/share/ipxe",
		ConfigServerURL:   "https://platform.example:8443",
		BootstrapStrategy: "tpm",
	}
	cfg.Host.PXEServer = func(c *ipxe.ServerConfig) (PXEServer, error) {
		server.mu.Lock()
		server.config = c
		server.mu.Unlock()
		return server, nil
	}
	return cfg
}

func startPXEGateway(t *testing.T, cfg *GatewayConfig) (*Gateway, error) {
	t.Helper()
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	gw.SetNodeMetrics(validNodeMetrics())
	startErr := gw.Start(context.Background())
	return gw, startErr
}

func TestBuildPXE_ServesHTTPAndTFTPOnConfiguredPorts(t *testing.T) {
	server := newFakePXEServer()
	cfg := pxeTestConfig(t, "pxe-start", server)
	gw, err := startPXEGateway(t, cfg)
	require.NoError(t, err)

	assert.True(t, gw.HasService(ServicePXE))
	assert.True(t, server.isRunning())
	c := server.config
	require.NotNil(t, c)
	assert.Equal(t, "zone405", c.Interface)
	assert.Equal(t, "10.40.5.1", c.BindHost, "the boot server listens on the interface address only")
	assert.Equal(t, 8069, c.HTTPPort)
	assert.Equal(t, 6969, c.TFTPPort)
	assert.False(t, c.EnableDHCP, "the dhcp section answers DHCP, not the boot server")
	assert.Equal(t, "/usr/share/ipxe", c.FirmwareDir)
	assert.True(t, c.FirmwareOffline, "gatewayd never downloads firmware")
	assert.Equal(t, "http://10.40.5.1:8069", c.ExternalURL)
	assert.Equal(t, filepath.Dir(cfg.PXE.KernelPath), c.LocalFilesDir)
	assert.Empty(t, c.DataDir)
	assert.Empty(t, c.InstallsDir)
	require.Len(t, c.BootEntries, 1)
	entry := c.BootEntries[0]
	assert.Equal(t, "http://10.40.5.1:8069/files/vmlinuz", entry.Kernel)
	assert.Equal(t, "http://10.40.5.1:8069/files/initrd.img", entry.Initrd)
	assert.Equal(t, "platform_config=https://platform.example:8443 bootstrap_strategy=tpm", entry.Args)
	assert.Equal(t, serviceStatus(true), gw.Snapshot().PXE.Status)

	require.NoError(t, gw.Stop(context.Background()))
	assert.False(t, server.isRunning())
	assert.False(t, gw.HasService(ServicePXE))
}

func TestBuildPXE_DefaultTFTPPortIs69(t *testing.T) {
	server := newFakePXEServer()
	cfg := pxeTestConfig(t, "pxe-tftp-default", server)
	cfg.PXE.TFTPPort = 0
	gw, err := startPXEGateway(t, cfg)
	require.NoError(t, err)
	assert.Equal(t, ipxe.DefaultTFTPPort, server.config.TFTPPort)
	require.NoError(t, gw.Stop(context.Background()))
}

func TestBuildPXE_MissingKernelFailsStart(t *testing.T) {
	server := newFakePXEServer()
	cfg := pxeTestConfig(t, "pxe-no-kernel", server)
	require.NoError(t, os.Remove(cfg.PXE.KernelPath))
	gw, err := startPXEGateway(t, cfg)

	var missing *ErrPXEBootFile
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, cfg.PXE.KernelPath, missing.Path)
	assert.Zero(t, server.starts, "no server runs without its kernel")
	assert.False(t, gw.HasService(ServicePXE))
}

func TestBuildPXE_DirectoryAsInitrdFailsStart(t *testing.T) {
	server := newFakePXEServer()
	cfg := pxeTestConfig(t, "pxe-dir-initrd", server)
	require.NoError(t, os.Remove(cfg.PXE.InitrdPath))
	require.NoError(t, os.Mkdir(cfg.PXE.InitrdPath, 0o700))
	_, err := startPXEGateway(t, cfg)

	var missing *ErrPXEBootFile
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, cfg.PXE.InitrdPath, missing.Path)
	assert.Zero(t, server.starts)
}

func TestBuildPXE_InterfaceWithoutAddressFailsStart(t *testing.T) {
	server := newFakePXEServer()
	cfg := pxeTestConfig(t, "pxe-no-addr", server)
	cfg.PXE.Interface = "eth9"
	_, err := startPXEGateway(t, cfg)

	var address *ErrPXEServerAddress
	require.ErrorAs(t, err, &address)
	assert.Equal(t, "eth9", address.Interface)
	assert.Zero(t, server.starts)
}

func TestBuildPXE_ServerStartErrorFailsStart(t *testing.T) {
	server := newFakePXEServer()
	server.startErr = errors.New("bind: address already in use")
	cfg := pxeTestConfig(t, "pxe-bind", server)
	gw, err := startPXEGateway(t, cfg)

	require.ErrorIs(t, err, server.startErr)
	assert.False(t, gw.HasService(ServicePXE))
	assert.Empty(t, gw.ActiveServices())
}

func TestPXEBackend_ActiveFollowsTheServer(t *testing.T) {
	server := newFakePXEServer()
	cfg := pxeTestConfig(t, "pxe-active", server)
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	built, err := buildPXE(gw)
	require.NoError(t, err)
	backend := built.(*pxeBackend)

	assert.False(t, backend.Active(), "never active before a server runs")
	require.NoError(t, backend.Start(context.Background()))
	assert.True(t, backend.Active())
	assert.True(t, backend.Healthy())

	// The server stops on its own (a listener failed after start).
	require.NoError(t, server.Stop())
	assert.Eventually(t, func() bool { return !backend.Active() }, 5*time.Second, 10*time.Millisecond,
		"a section whose server exited is not active")
	assert.False(t, backend.Healthy())

	require.NoError(t, backend.Stop(context.Background()))
	require.NoError(t, backend.Stop(context.Background()), "stopping a stopped section is a no-op")
}

func TestGateway_DHCPAndPXETogether(t *testing.T) {
	// Both start; the DHCP server's offers on the shared interface point PXE
	// clients at this gateway's boot server.
	pxeServer := newFakePXEServer()
	dhcpServer := &fakeDHCPServer{}
	cfg := pxeTestConfig(t, "gw-dhcp-pxe", pxeServer)
	base := dhcpTestConfig("unused", &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool()}}, dhcpServer)
	cfg.DHCP = base.DHCP
	cfg.Host.DHCPAllocator = base.Host.DHCPAllocator
	cfg.Host.DHCPServer = base.Host.DHCPServer

	gw, err := startPXEGateway(t, cfg)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{ServiceDHCP, ServicePXE}, gw.ActiveServices())

	require.NotNil(t, dhcpServer.config)
	require.Len(t, dhcpServer.config.Interfaces, 1)
	pxe := dhcpServer.config.Interfaces[0].PXE
	require.NotNil(t, pxe, "dhcp on the pxe interface offers the boot server")
	assert.True(t, pxe.NextServer.Equal(net.ParseIP("10.40.5.1")))
	assert.Equal(t, "http://10.40.5.1:8069/boot.ipxe", pxe.IPXEScript)
	assert.Equal(t, ipxe.DefaultBootFilenameByArch(), pxe.ArchitectureFilters)
	assert.NotEmpty(t, pxe.BootFileName)

	snap := gw.Snapshot()
	assert.Equal(t, serviceStatus(true), snap.DHCP.Status)
	assert.Equal(t, serviceStatus(true), snap.PXE.Status)
	require.NoError(t, gw.Stop(context.Background()))
	assert.False(t, pxeServer.isRunning())
	assert.Equal(t, 1, dhcpServer.stops)
}

func TestGateway_PXEStartFailureRollsBackDHCP(t *testing.T) {
	// dhcp starts first; a pxe that fails to start stops it again.
	pxeServer := newFakePXEServer()
	dhcpServer := &fakeDHCPServer{}
	cfg := pxeTestConfig(t, "gw-dhcp-pxe-rollback", pxeServer)
	require.NoError(t, os.Remove(cfg.PXE.KernelPath))
	base := dhcpTestConfig("unused", &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool()}}, dhcpServer)
	cfg.DHCP = base.DHCP
	cfg.Host.DHCPAllocator = base.Host.DHCPAllocator
	cfg.Host.DHCPServer = base.Host.DHCPServer

	gw, err := startPXEGateway(t, cfg)
	var missing *ErrPXEBootFile
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, 1, dhcpServer.starts)
	assert.Equal(t, 1, dhcpServer.stops)
	assert.Empty(t, gw.ActiveServices())
}

func TestGateway_DHCPOnAnotherInterfaceOffersNoPXE(t *testing.T) {
	pxeServer := newFakePXEServer()
	dhcpServer := &fakeDHCPServer{}
	cfg := pxeTestConfig(t, "gw-dhcp-pxe-apart", pxeServer)
	base := dhcpTestConfig("unused", &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool()}}, dhcpServer)
	cfg.DHCP = base.DHCP
	cfg.Host.DHCPAllocator = base.Host.DHCPAllocator
	cfg.Host.DHCPServer = base.Host.DHCPServer
	cfg.PXE.Interface = "zone406"
	cfg.Host.InterfaceAddress = func(name string) (netip.Prefix, error) {
		switch name {
		case "zone405":
			return netip.MustParsePrefix("10.40.5.1/24"), nil
		case "zone406":
			return netip.MustParsePrefix("10.40.6.1/24"), nil
		}
		return netip.Prefix{}, errors.New("no such interface")
	}

	gw, err := startPXEGateway(t, cfg)
	require.NoError(t, err)
	require.Len(t, dhcpServer.config.Interfaces, 1)
	assert.Nil(t, dhcpServer.config.Interfaces[0].PXE, "pxe serves another segment")
	require.NoError(t, gw.Stop(context.Background()))
}
