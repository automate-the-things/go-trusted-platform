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

package gateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/dhcp"
)

// PXEServer is the boot server the pxe section runs (ipxe.Server). Start
// blocks until the server stops and returns the first listener failure;
// Ready closes once every listener has bound.
type PXEServer interface {
	Start(ctx context.Context) error
	Stop() error
	Ready() <-chan struct{}
}

// PXEServerFactory builds the pxe section's boot server from its
// configuration.
type PXEServerFactory func(cfg *ipxe.ServerConfig) (PXEServer, error)

// ErrPXEBootFile reports a kernel or initrd the pxe section cannot serve.
type ErrPXEBootFile struct {
	Path   string
	Reason string
	Cause  error
}

// Error implements the error interface.
func (e *ErrPXEBootFile) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("gateway: pxe: boot file %s: %s: %v", e.Path, e.Reason, e.Cause)
	}
	return fmt.Sprintf("gateway: pxe: boot file %s: %s", e.Path, e.Reason)
}

// Unwrap returns the underlying filesystem error.
func (e *ErrPXEBootFile) Unwrap() error { return e.Cause }

// ErrPXEServerAddress reports an interface the pxe section cannot serve
// from: it has no IPv4 address.
type ErrPXEServerAddress struct {
	Interface string
	Cause     error
}

// Error implements the error interface.
func (e *ErrPXEServerAddress) Error() string {
	return fmt.Sprintf("gateway: pxe: interface %s has no IPv4 address: %v", e.Interface, e.Cause)
}

// Unwrap returns the address lookup error.
func (e *ErrPXEServerAddress) Unwrap() error { return e.Cause }

// ErrPXEServerExited reports a boot server that stopped before it was ready.
type ErrPXEServerExited struct {
	Interface string
}

// Error implements the error interface.
func (e *ErrPXEServerExited) Error() string {
	return "gateway: pxe: the boot server on " + e.Interface + " stopped before its listeners bound"
}

// buildPXE is the pxe section: pkg/ipxe's HTTP and TFTP boot server on the
// section's interface address. It answers no DHCP; a dhcp section on the same
// interface points PXE clients at it (pxeOptionsFor).
func buildPXE(g *Gateway) (backedService, error) {
	host := g.config.hostRuntime()
	factory := host.PXEServer
	if factory == nil {
		factory = func(cfg *ipxe.ServerConfig) (PXEServer, error) {
			return ipxe.NewServer(cfg, nil)
		}
	}
	interfaceAddress := host.InterfaceAddress
	if interfaceAddress == nil {
		interfaceAddress = kernelInterfaceIPv4
	}
	return &pxeBackend{
		config:           *g.config.PXE,
		factory:          factory,
		interfaceAddress: interfaceAddress,
	}, nil
}

// pxeBackend runs the boot server. Its HTTP handler serves the kernel's
// directory under /files/ and writes /boot.ipxe from one boot entry.
type pxeBackend struct {
	config           PXEServiceConfig
	factory          PXEServerFactory
	interfaceAddress func(name string) (netip.Prefix, error)

	mu     sync.Mutex
	server PXEServer
	cancel context.CancelFunc
	exited chan struct{}
}

// Start checks the boot files, then runs the server until its listeners
// have bound. The server outlives ctx: Stop ends it.
func (b *pxeBackend) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	for _, path := range []string{b.config.KernelPath, b.config.InitrdPath} {
		if err := checkPXEBootFile(path); err != nil {
			return err
		}
	}
	local, err := b.interfaceAddress(b.config.Interface)
	if err != nil {
		return &ErrPXEServerAddress{Interface: b.config.Interface, Cause: err}
	}
	server, err := b.factory(pxeServerConfig(&b.config, local.Addr()))
	if err != nil {
		return err
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	exited := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		defer close(exited)
		result <- server.Start(runCtx)
	}()
	select {
	case <-server.Ready():
	case err := <-result:
		cancel()
		if err == nil {
			err = &ErrPXEServerExited{Interface: b.config.Interface}
		}
		return err
	case <-ctx.Done():
		cancel()
		_ = server.Stop()
		<-exited
		return ctx.Err()
	}
	b.server, b.cancel, b.exited = server, cancel, exited
	return nil
}

// Stop ends the server; stopping a section that never started is a no-op.
func (b *pxeBackend) Stop(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.server == nil {
		return nil
	}
	b.cancel()
	err := b.server.Stop()
	select {
	case <-b.exited:
	case <-ctx.Done():
		return ctx.Err()
	}
	b.server, b.cancel, b.exited = nil, nil, nil
	return err
}

// Active reports a server that started and has not exited.
func (b *pxeBackend) Active() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.server == nil {
		return false
	}
	select {
	case <-b.exited:
		return false
	default:
		return true
	}
}

// Healthy is Active: the server has no other health signal.
func (b *pxeBackend) Healthy() bool { return b.Active() }

// checkPXEBootFile requires a regular file the process can open.
func checkPXEBootFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return &ErrPXEBootFile{Path: path, Reason: "cannot be read", Cause: err}
	}
	if !info.Mode().IsRegular() {
		return &ErrPXEBootFile{Path: path, Reason: "is not a regular file"}
	}
	f, err := os.Open(path) // #nosec G304 -- the operator's configured boot file
	if err != nil {
		return &ErrPXEBootFile{Path: path, Reason: "cannot be opened", Cause: err}
	}
	return f.Close()
}

// pxeTFTPPort is the section's TFTP port, 69 when unset.
func pxeTFTPPort(c *PXEServiceConfig) int {
	if c.TFTPPort == 0 {
		return ipxe.DefaultTFTPPort
	}
	return c.TFTPPort
}

// pxeExternalURL is the boot server's HTTP base on the interface address.
func pxeExternalURL(c *PXEServiceConfig, addr netip.Addr) string {
	return "http://" + net.JoinHostPort(addr.String(), strconv.Itoa(c.HTTPPort))
}

// pxeKernelArgs are the kernel arguments ipxe.ScriptGenerator writes for a
// device: where its configuration comes from and how it bootstraps trust.
func pxeKernelArgs(c *PXEServiceConfig) string {
	var args []string
	if c.ConfigServerURL != "" {
		args = append(args, "platform_config="+c.ConfigServerURL)
	}
	if c.BootstrapStrategy != "" {
		args = append(args, "bootstrap_strategy="+c.BootstrapStrategy)
	}
	return strings.Join(args, " ")
}

// pxeServerConfig is the boot server's configuration: HTTP and TFTP bound to
// addr, firmware from FirmwareDir only, no DHCP, no upload or data endpoints.
func pxeServerConfig(c *PXEServiceConfig, addr netip.Addr) *ipxe.ServerConfig {
	external := pxeExternalURL(c, addr)
	files := external + "/files/"
	return &ipxe.ServerConfig{
		Interface:       c.Interface,
		BindHost:        addr.String(),
		HTTPPort:        c.HTTPPort,
		TFTPPort:        pxeTFTPPort(c),
		FirmwareDir:     c.FirmwareDir,
		FirmwareOffline: true,
		ExternalURL:     external,
		LocalFilesDir:   filepath.Dir(filepath.Clean(c.KernelPath)),
		EnableDHCP:      false,
		BootEntries: []ipxe.BootEntry{{
			Name:        "gateway",
			Description: "Boot from gateway " + c.Interface,
			Kernel:      files + filepath.Base(c.KernelPath),
			Initrd:      files + filepath.Base(c.InitrdPath),
			Args:        pxeKernelArgs(c),
		}},
	}
}

// pxeOptionsFor is what a dhcp section on iface offers PXE clients: this
// gateway's boot server, when the pxe section serves the same interface.
// iPXE itself is handed the boot script; every other PXE client the iPXE
// firmware for its architecture over TFTP.
func pxeOptionsFor(c *PXEServiceConfig, iface string, addr netip.Addr) *dhcp.PXEOptions {
	if c == nil || !c.Enabled || c.Interface != iface {
		return nil
	}
	archFilters := ipxe.DefaultBootFilenameByArch()
	return &dhcp.PXEOptions{
		NextServer:          net.IP(addr.AsSlice()),
		BootFileName:        archFilters[dhcp.PXEArchIntelX86],
		ArchitectureFilters: archFilters,
		IPXEScript:          pxeExternalURL(c, addr) + "/boot.ipxe",
	}
}
