//go:build fips

package initrd

import "log/slog"

// WireGuardOverlayTunnel is the diskless-nbd overlay step. FIPS builds offer
// no WireGuard (pkg/sdn/tunnel/wireguard_fips.go), so Up always refuses;
// AttachNBDOverlay refuses before reaching it in any case.
type WireGuardOverlayTunnel struct {
	// Logger is unused in FIPS builds; it keeps the type's fields identical.
	Logger *slog.Logger
}

// Up implements NBDOverlayTunnel and returns ErrNBDOverlayUnavailable.
func (t *WireGuardOverlayTunnel) Up(NBDOverlayTunnelConfig) error {
	return ErrNBDOverlayUnavailable
}
