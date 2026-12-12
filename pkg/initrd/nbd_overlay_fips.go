//go:build fips

package initrd

// nbdOverlayAvailable is false in FIPS builds: WireGuard is not offered
// there (pkg/sdn/tunnel/wireguard_fips.go), so a diskless-nbd node has no
// overlay and AttachNBDOverlay refuses with ErrNBDOverlayUnavailable rather
// than attach plain NBD outside a tunnel.
const nbdOverlayAvailable = false
