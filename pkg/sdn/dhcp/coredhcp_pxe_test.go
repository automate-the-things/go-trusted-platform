package dhcp

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bootScriptURL = "http://192.0.2.1:8080/boot.ipxe"

// newPXEReplyTestHandler is newReplyTestHandler with the boot options of
// an interface that carries PXE.
func newPXEReplyTestHandler(t *testing.T) server4.Handler {
	t.Helper()
	ctx := context.Background()
	allocator := backends.NewMemoryBackend()
	t.Cleanup(func() { require.NoError(t, allocator.Close()) })
	createTestPool(ctx, t, allocator, "test-pool")

	srv, err := NewCoreDHCPServer(testServerConfig(), allocator)
	require.NoError(t, err)
	plugin, err := NewIPAMPlugin(allocator, "test-pool", testServerConfig().Interfaces[0].Options,
		WithLeaseStore(srv.leases))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, plugin.Close()) })
	boot, err := NewPXEPlugin(net.ParseIP("192.0.2.1"), "ipxe.efi",
		WithArchitectureFilters(map[uint16]string{PXEArchIntelX86: "undionly.kpxe"}),
		WithIPXEScript(bootScriptURL))
	require.NoError(t, err)
	return srv.createHandlerFunc(plugin, boot, netip.Addr{})
}

func pxeClient(arch uint16) dhcpv4.Modifier {
	return func(d *dhcpv4.DHCPv4) {
		d.UpdateOption(dhcpv4.OptClassIdentifier("PXEClient:Arch:00007"))
		d.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionClientSystemArchitectureType, []byte{byte(arch >> 8), byte(arch)}))
	}
}

func TestCoreDHCPServer_PXEClientIsOfferedTheBootServer(t *testing.T) {
	handle := newPXEReplyTestHandler(t)

	offer := exchange(handle, newReplyTestRequest(t, dhcpv4.MessageTypeDiscover, pxeClient(PXEArchEFIX8664)))
	require.Len(t, offer.sent, 1)
	reply := offer.sent[0]
	assert.Equal(t, dhcpv4.MessageTypeOffer, reply.MessageType())
	assert.Equal(t, "192.0.2.1", reply.ServerIPAddr.String(), "next-server is the boot server")
	assert.Equal(t, "ipxe.efi", reply.BootFileName)

	bios := exchange(handle, newReplyTestRequest(t, dhcpv4.MessageTypeDiscover, pxeClient(PXEArchIntelX86)))
	require.Len(t, bios.sent, 1)
	assert.Equal(t, "undionly.kpxe", bios.sent[0].BootFileName, "the boot file follows the client architecture")
}

func TestCoreDHCPServer_IPXEClientIsGivenTheScript(t *testing.T) {
	handle := newPXEReplyTestHandler(t)
	ipxe := func(d *dhcpv4.DHCPv4) {
		d.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionUserClassInformation, []byte("iPXE")))
	}
	offer := exchange(handle, newReplyTestRequest(t, dhcpv4.MessageTypeDiscover, pxeClient(PXEArchEFIX8664), ipxe))
	require.Len(t, offer.sent, 1)
	assert.Equal(t, bootScriptURL, offer.sent[0].BootFileName, "iPXE fetches the script, not the firmware again")
}

func TestCoreDHCPServer_NonPXEClientGetsNoBootOptions(t *testing.T) {
	handle := newPXEReplyTestHandler(t)
	offer := exchange(handle, newReplyTestRequest(t, dhcpv4.MessageTypeDiscover))
	require.Len(t, offer.sent, 1)
	assert.Empty(t, offer.sent[0].BootFileName)
	assert.True(t, offer.sent[0].ServerIPAddr == nil || offer.sent[0].ServerIPAddr.IsUnspecified())

	nak := exchange(handle, newReplyTestRequest(t, dhcpv4.MessageTypeRequest, pxeClient(PXEArchEFIX8664)))
	require.Len(t, nak.sent, 1)
	assert.Equal(t, dhcpv4.MessageTypeNak, nak.sent[0].MessageType())
	assert.Empty(t, nak.sent[0].BootFileName, "a NAK carries no boot options")
}

func TestInterfaceConfig_CloneCopiesPXE(t *testing.T) {
	iface := &InterfaceConfig{Name: "eth0", PXE: &PXEOptions{NextServer: net.ParseIP("198.51.100.1"), BootFileName: "ipxe.efi", IPXEScript: bootScriptURL}}
	clone := iface.Clone()
	require.NotNil(t, clone.PXE)
	assert.Equal(t, bootScriptURL, clone.PXE.IPXEScript)
	clone.PXE.NextServer[15] = 9
	assert.Equal(t, "198.51.100.1", iface.PXE.NextServer.String())
}
