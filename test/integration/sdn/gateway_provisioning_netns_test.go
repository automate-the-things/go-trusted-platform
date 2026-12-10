//go:build integration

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

package sdn

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/edge"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testenv"
)

// The provisioning segment: RFC 5737 TEST-NET-2, so it never shadows a
// route the host already has.
const (
	gwProvHostLink   = "gwprov0"
	gwProvClientLink = "gwprov1"
	gwProvZone       = "provisioning"
)

var (
	gwProvServerAddr = netip.MustParseAddr("198.51.100.1")
	gwProvPrefix     = netip.MustParsePrefix("198.51.100.0/24")
	gwProvRangeStart = netip.MustParseAddr("198.51.100.100")
	gwProvRangeEnd   = netip.MustParseAddr("198.51.100.200")
)

// Device IDs the fake control plane rules on.
const (
	gwProvVerifiedDevice   uint64 = 7
	gwProvUnverifiedDevice uint64 = 13
)

// gwProvVerifier stands in for platformd's device service: it verifies
// only gwProvVerifiedDevice and refuses every other device's evidence.
type gwProvVerifier struct{}

func (gwProvVerifier) Challenge(_ context.Context, deviceID uint64) (edge.Challenge, error) {
	return edge.Challenge{ID: "challenge-" + strconv.FormatUint(deviceID, 10), Nonce: []byte("nonce")}, nil
}

func (gwProvVerifier) Attest(_ context.Context, deviceID uint64, _ string, _ []byte) (edge.Verdict, error) {
	if deviceID == gwProvVerifiedDevice {
		return edge.Verdict{Verified: true}, nil
	}
	return edge.Verdict{Verified: false, Message: "pcr policy mismatch"}, nil
}

// gwProvFreePort reserves and releases a port on the segment address.
func gwProvFreePort(t *testing.T, network string) int {
	t.Helper()
	addr := net.JoinHostPort(gwProvServerAddr.String(), "0")
	if network == "udp" {
		conn, err := net.ListenPacket("udp4", addr)
		require.NoError(t, err)
		port := conn.LocalAddr().(*net.UDPAddr).Port
		require.NoError(t, conn.Close())
		return port
	}
	ln, err := net.Listen("tcp4", addr)
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return port
}

// gwProvBootFiles writes the kernel, initrd and iPXE firmware the pxe
// section refuses to start without (it never downloads firmware).
func gwProvBootFiles(t *testing.T) (kernel, initrd, firmware string) {
	t.Helper()
	dir := t.TempDir()
	kernel = filepath.Join(dir, "vmlinuz")
	initrd = filepath.Join(dir, "initrd.img")
	require.NoError(t, os.WriteFile(kernel, []byte("kernel"), 0o600))
	require.NoError(t, os.WriteFile(initrd, []byte("initrd"), 0o600))
	firmware = filepath.Join(dir, "firmware")
	require.NoError(t, os.Mkdir(firmware, 0o700))
	for _, name := range []string{"ipxe.efi", "ipxe32.efi", "undionly.kpxe", ipxe.FirmwareSNPOnlyAArch64} {
		require.NoError(t, os.WriteFile(filepath.Join(firmware, name), []byte("firmware"), 0o600))
	}
	return kernel, initrd, firmware
}

// gwProvOnboard runs the edge onboarding exchange from the client
// namespace and returns the gateway's verdict line.
func gwProvOnboard(t *testing.T, ns netns.NsHandle, addr string, deviceID uint64) edge.Result {
	t.Helper()
	var conn net.Conn
	inNS(t, ns, func() {
		var err error
		conn, err = (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp4", addr)
		require.NoError(t, err)
	})
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	reader := bufio.NewReader(conn)
	_, err := fmt.Fprintf(conn, "{\"device_id\":%d}\n", deviceID)
	require.NoError(t, err)
	_, err = reader.ReadBytes('\n')
	require.NoError(t, err, "the gateway answers the hello with a challenge")
	_, err = conn.Write([]byte(`{"evidence":"ZXZpZGVuY2U="}` + "\n"))
	require.NoError(t, err)
	line, err := reader.ReadBytes('\n')
	require.NoError(t, err)
	var result edge.Result
	require.NoError(t, json.Unmarshal(line, &result))
	return result
}

// TestGatewayProvisioning_NetNS_DHCPPXEAndEdge runs gatewayd's dhcp, pxe
// and edge sections with their real backends on one interface, and a
// client on the other end of a veth in its own namespace. The control
// plane is faked at its seams: an in-memory IPAM stands in for
// platformd's, and a verifier for its device service.
//
// The gateway stays in the test process's namespace: the pxe boot server
// binds its listeners from its own goroutines, which a thread locked into
// another namespace cannot steer. Run it where that namespace is
// disposable (make integration-test-sdn-full runs it in the devcontainer).
func TestGatewayProvisioning_NetNS_DHCPPXEAndEdge(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (CAP_NET_ADMIN) for the veth and namespace; run make integration-test-sdn-full")
	}

	clientNS := newNS(t)
	ch, err := netlink.NewHandleAt(clientNS)
	require.NoError(t, err)
	defer ch.Close()

	require.NoError(t, netlink.LinkAdd(testenv.NewVeth(gwProvHostLink, gwProvClientLink)))
	t.Cleanup(func() {
		if link, err := netlink.LinkByName(gwProvHostLink); err == nil {
			_ = netlink.LinkDel(link)
		}
	})
	clientLink, err := netlink.LinkByName(gwProvClientLink)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(clientLink, int(clientNS)))

	hostLink, err := netlink.LinkByName(gwProvHostLink)
	require.NoError(t, err)
	hostAddr, err := netlink.ParseAddr(netip.PrefixFrom(gwProvServerAddr, gwProvPrefix.Bits()).String())
	require.NoError(t, err)
	require.NoError(t, netlink.AddrAdd(hostLink, hostAddr))
	require.NoError(t, netlink.LinkSetUp(hostLink))
	for _, name := range []string{"lo", gwProvClientLink} {
		link, err := ch.LinkByName(name)
		require.NoError(t, err)
		require.NoError(t, ch.LinkSetUp(link))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	allocator := backends.NewMemoryBackend()
	t.Cleanup(func() { _ = allocator.Close() })
	require.NoError(t, allocator.CreatePool(ctx, &ipam.Pool{
		ID:                   "pool-provisioning",
		Name:                 "provisioning",
		Zone:                 gwProvZone,
		CIDR:                 gwProvPrefix,
		Gateway:              gwProvServerAddr,
		RangeStart:           gwProvRangeStart,
		RangeEnd:             gwProvRangeEnd,
		DefaultLeaseDuration: time.Hour,
	}))

	kernel, initrd, firmware := gwProvBootFiles(t)
	httpPort := gwProvFreePort(t, "tcp")
	tftpPort := gwProvFreePort(t, "udp")
	edgeAddr := net.JoinHostPort(gwProvServerAddr.String(), strconv.Itoa(gwProvFreePort(t, "tcp")))

	cfg := &gateway.GatewayConfig{
		Enabled:       true,
		ID:            "gw-provisioning-netns",
		MinReputation: gateway.MinReputation,
		MinAgeDays:    gateway.MinAgeDays,
		MinUptimePct:  gateway.MinUptimePct,
		DHCP:          &gateway.DHCPServiceConfig{Enabled: true, Interface: gwProvHostLink, Zone: gwProvZone},
		PXE: &gateway.PXEServiceConfig{
			Enabled:           true,
			Interface:         gwProvHostLink,
			HTTPPort:          httpPort,
			TFTPPort:          tftpPort,
			KernelPath:        kernel,
			InitrdPath:        initrd,
			FirmwareDir:       firmware,
			ConfigServerURL:   "https://platform.example:8443",
			BootstrapStrategy: "tpm",
		},
		Edge: &gateway.EdgeConfig{Enabled: true, Listen: edgeAddr, MaxDevices: 4, MaxServices: 4},
		Host: &gateway.HostRuntime{
			DHCPAllocator: allocator,
			EdgeVerifier:  gwProvVerifier{},
		},
	}
	gw, err := gateway.NewGateway(cfg)
	require.NoError(t, err)
	gw.SetNodeMetrics(0.90, time.Duration(gateway.MinAgeDays+10)*24*time.Hour, 99.0)
	require.NoError(t, gw.Start(ctx))
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	assert.ElementsMatch(t, []string{gateway.ServiceDHCP, gateway.ServicePXE, gateway.ServiceEdge}, gw.ActiveServices())

	// A PXE client on the segment: DISCOVER to ACK through the dhcp section.
	var lease *nclient4.Lease
	inNS(t, clientNS, func() {
		client, err := nclient4.New(gwProvClientLink, nclient4.WithTimeout(3*time.Second), nclient4.WithRetry(5))
		require.NoError(t, err)
		defer func() { _ = client.Close() }()
		lease, err = client.Request(ctx,
			dhcpv4.WithOption(dhcpv4.OptClassIdentifier("PXEClient:Arch:00007:UNDI:003016")),
			dhcpv4.WithOption(dhcpv4.OptClientArch(iana.EFI_X86_64)))
		require.NoError(t, err)
	})

	t.Run("dhcp leases an address on the section interface", func(t *testing.T) {
		require.NotNil(t, lease.ACK)
		assert.Equal(t, dhcpv4.MessageTypeAck, lease.ACK.MessageType())
		leased, ok := netip.AddrFromSlice(lease.ACK.YourIPAddr.To4())
		require.True(t, ok, "the ACK carries the leased address")
		assert.True(t, leased.Compare(gwProvRangeStart) >= 0 && leased.Compare(gwProvRangeEnd) <= 0,
			"%s is from the control plane's pool", leased)
		assert.Equal(t, gwProvServerAddr.String(), lease.ACK.ServerIdentifier().String(),
			"the server identifier is the section interface's address")
	})

	t.Run("pxe on the same interface puts the boot server in the offer", func(t *testing.T) {
		require.NotNil(t, lease.Offer)
		assert.Equal(t, gwProvServerAddr.String(), lease.Offer.ServerIPAddr.String(), "siaddr is the boot server")
		assert.NotEmpty(t, lease.Offer.BootFileName, "a PXE client is offered a boot file")
	})

	// Address the client with its lease, so it can reach the segment.
	leased, ok := netip.AddrFromSlice(lease.ACK.YourIPAddr.To4())
	require.True(t, ok)
	clientAddr, err := netlink.ParseAddr(netip.PrefixFrom(leased, gwProvPrefix.Bits()).String())
	require.NoError(t, err)
	link, err := ch.LinkByName(gwProvClientLink)
	require.NoError(t, err)
	require.NoError(t, ch.AddrAdd(link, clientAddr))

	t.Run("the pxe http port answers on the interface address", func(t *testing.T) {
		addr := net.JoinHostPort(gwProvServerAddr.String(), strconv.Itoa(httpPort))
		// net/http dials from its own goroutine, outside the namespace, so
		// the connection is dialled here, on the namespace's thread.
		var conn net.Conn
		inNS(t, clientNS, func() {
			var err error
			conn, err = (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp4", addr)
			require.NoError(t, err)
		})
		defer func() { _ = conn.Close() }()
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		_, err := fmt.Fprintf(conn, "GET /health HTTP/1.0\r\nHost: %s\r\n\r\n", addr)
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("edge admits a verified device", func(t *testing.T) {
		result := gwProvOnboard(t, clientNS, edgeAddr, gwProvVerifiedDevice)
		assert.True(t, result.Admitted, result.Reason)
	})

	t.Run("edge refuses a device whose verdict is not verified", func(t *testing.T) {
		result := gwProvOnboard(t, clientNS, edgeAddr, gwProvUnverifiedDevice)
		assert.False(t, result.Admitted)
		assert.Contains(t, result.Reason, "pcr policy mismatch")
	})
}
