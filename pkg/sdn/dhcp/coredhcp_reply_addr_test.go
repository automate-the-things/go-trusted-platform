package dhcp

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addressingConn records where each reply was sent.
type addressingConn struct {
	net.PacketConn
	sent []*dhcpv4.DHCPv4
	to   []net.Addr
}

func (c *addressingConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	reply, err := dhcpv4.FromBytes(b)
	if err != nil {
		return 0, err
	}
	c.sent = append(c.sent, reply)
	c.to = append(c.to, addr)
	return len(b), nil
}

func TestCoreDHCPServer_ReplyToAnUnaddressedClientIsBroadcastWithTheServerIdentifier(t *testing.T) {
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
	handle := srv.createHandlerFunc(plugin, nil, netip.MustParseAddr("192.168.1.1"))

	// A client with no address sends from 0.0.0.0:68.
	conn := &addressingConn{}
	handle(conn, &net.UDPAddr{IP: net.IPv4zero, Port: dhcpv4.ClientPort},
		newReplyTestRequest(t, dhcpv4.MessageTypeDiscover))
	require.Len(t, conn.sent, 1)
	assert.Equal(t, dhcpv4.MessageTypeOffer, conn.sent[0].MessageType())
	assert.Equal(t, "192.168.1.1", conn.sent[0].ServerIdentifier().String(),
		"the client copies the identifier into its REQUEST")
	assert.Equal(t, (&net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}).String(), conn.to[0].String(),
		"a reply to 0.0.0.0 never leaves the host")
}

func TestReplyDestination(t *testing.T) {
	unaddressed := &net.UDPAddr{IP: net.IPv4zero, Port: dhcpv4.ClientPort}
	addressed := &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: dhcpv4.ClientPort}
	relayed := &dhcpv4.DHCPv4{GatewayIPAddr: net.ParseIP("192.0.2.254")}
	renewing := &dhcpv4.DHCPv4{ClientIPAddr: net.ParseIP("192.0.2.20")}

	assert.Equal(t, addressed, replyDestination(addressed, &dhcpv4.DHCPv4{}), "an addressed peer is answered where it is")
	assert.Equal(t, "255.255.255.255:68", replyDestination(unaddressed, &dhcpv4.DHCPv4{}).String())
	assert.Equal(t, "192.0.2.254:67", replyDestination(unaddressed, relayed).String())
	assert.Equal(t, "192.0.2.20:68", replyDestination(unaddressed, renewing).String())
}
