//go:build !fips

package initrd

// nbdOverlayBuildAvailable is true outside FIPS builds: the kernel WireGuard
// overlay a diskless-nbd attach runs inside is offered.
const nbdOverlayBuildAvailable = true
