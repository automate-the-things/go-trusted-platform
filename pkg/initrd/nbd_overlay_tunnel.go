//go:build !fips

package initrd

import (
	"log/slog"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
)

// nbdOverlayBuildKind is the tunnel an ordinary build takes from the device
// configuration.
const nbdOverlayBuildKind = NBDOverlayWireGuard

// wireGuardOverlayClient is the part of tunnel.WireGuardClient the overlay
// step uses; tests substitute it.
type wireGuardOverlayClient interface {
	Up(cfg tunnel.WireGuardClientConfig) error
}

// WireGuardOverlayTunnel is the diskless-nbd overlay step: it brings up the
// kernel WireGuard interface through pkg/sdn/tunnel's client, with the keys,
// address, peer and routes the device configuration carried and nothing else.
// The tunnel client zeroizes the private key once the kernel holds it.
type WireGuardOverlayTunnel struct {
	// Logger is passed to the tunnel client; nil uses slog.Default().
	Logger *slog.Logger

	client wireGuardOverlayClient
}

func (t *WireGuardOverlayTunnel) wireGuardClient() wireGuardOverlayClient {
	if t.client != nil {
		return t.client
	}
	logger := t.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return tunnel.NewWireGuardClient(logger)
}

// Up implements NBDOverlayTunnel and returns the WireGuard interface. MTU and
// keepalive are left at the tunnel client's defaults.
func (t *WireGuardOverlayTunnel) Up(cfg NBDOverlayTunnelConfig) (string, error) {
	if cfg.IPsec != nil {
		return "", &NBDOverlayKindError{Kind: NBDOverlayIPsec, Want: NBDOverlayWireGuard}
	}
	err := t.wireGuardClient().Up(tunnel.WireGuardClientConfig{
		Name:          cfg.Name,
		PrivateKey:    cfg.PrivateKey,
		Address:       cfg.Address,
		PeerPublicKey: cfg.PeerPublicKey,
		PeerEndpoint:  cfg.PeerEndpoint,
		Routes:        cfg.Routes,
	})
	if err != nil {
		return "", err
	}
	return cfg.Name, nil
}
