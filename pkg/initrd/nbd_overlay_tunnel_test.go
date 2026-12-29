//go:build !fips

package initrd

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
)

type recordingWireGuardClient struct {
	got   []tunnel.WireGuardClientConfig
	keyAt []byte
	err   error
}

func (c *recordingWireGuardClient) Up(cfg tunnel.WireGuardClientConfig) error {
	c.got = append(c.got, cfg)
	c.keyAt = bytes.Clone(cfg.PrivateKey)
	return c.err
}

func overlayTunnelConfig() NBDOverlayTunnelConfig {
	return NBDOverlayTunnelConfig{
		Name:          "wg-nbd0",
		PrivateKey:    bytes.Repeat([]byte{0x11}, 32),
		Address:       netip.MustParsePrefix("203.0.113.5/32"),
		PeerPublicKey: bytes.Repeat([]byte{0x22}, 32),
		PeerEndpoint:  netip.MustParseAddrPort("192.0.2.1:51820"),
		Routes:        []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
}

// TestWireGuardOverlayTunnel_UpFromDeviceConfig proves the overlay step brings
// up the kernel WireGuard interface through pkg/sdn/tunnel with exactly the
// keys, address, peer and routes the device configuration carried.
func TestWireGuardOverlayTunnel_UpFromDeviceConfig(t *testing.T) {
	client := &recordingWireGuardClient{}
	overlay := &WireGuardOverlayTunnel{client: client}
	want := overlayTunnelConfig()
	if err := overlay.Up(overlayTunnelConfig()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if len(client.got) != 1 {
		t.Fatalf("WireGuard client Up called %d times, want 1", len(client.got))
	}
	got := client.got[0]
	if got.Name != want.Name || got.Address != want.Address ||
		got.PeerEndpoint != want.PeerEndpoint {
		t.Errorf("interface = %q %v peer %v, want %q %v peer %v",
			got.Name, got.Address, got.PeerEndpoint, want.Name, want.Address, want.PeerEndpoint)
	}
	if !bytes.Equal(client.keyAt, want.PrivateKey) {
		t.Errorf("private key not the device configuration's")
	}
	if !bytes.Equal(got.PeerPublicKey, want.PeerPublicKey) {
		t.Errorf("peer public key not the device configuration's")
	}
	if !slices.Equal(got.Routes, want.Routes) {
		t.Errorf("Routes = %v, want %v", got.Routes, want.Routes)
	}
	if got.MTU != 0 || got.Keepalive != 0 {
		t.Errorf("MTU %d keepalive %v, want the tunnel defaults (0, 0)", got.MTU, got.Keepalive)
	}
}

// TestWireGuardOverlayTunnel_UpError proves a failed bring-up is returned to
// AttachNBDOverlay, which then stops before the NBD attach.
func TestWireGuardOverlayTunnel_UpError(t *testing.T) {
	boom := errors.New("netlink refused")
	overlay := &WireGuardOverlayTunnel{client: &recordingWireGuardClient{err: boom}}
	if err := overlay.Up(overlayTunnelConfig()); !errors.Is(err, boom) {
		t.Fatalf("Up error = %v, want %v", err, boom)
	}
}

// TestWireGuardOverlayTunnel_DefaultClient proves the zero value uses the
// kernel WireGuard client of pkg/sdn/tunnel, not a second implementation.
func TestWireGuardOverlayTunnel_DefaultClient(t *testing.T) {
	overlay := &WireGuardOverlayTunnel{}
	if _, ok := overlay.wireGuardClient().(*tunnel.WireGuardClient); !ok {
		t.Fatalf("default client = %T, want *tunnel.WireGuardClient", overlay.wireGuardClient())
	}
}
