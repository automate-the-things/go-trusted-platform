//go:build !fips

package initrd

// nbdOverlayAvailable is true outside FIPS builds: the kernel WireGuard
// overlay a diskless-nbd attach runs inside is offered.
const nbdOverlayAvailable = true
