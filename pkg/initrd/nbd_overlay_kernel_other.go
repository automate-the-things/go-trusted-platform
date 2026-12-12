//go:build nbd && !linux

package initrd

import (
	"errors"
	"net"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
)

// kernelNBDConnect has no kernel nbd driver to hand the socket to off Linux.
func kernelNBDConnect(net.Conn, *nbd.Export) (int, error) {
	return 0, errors.New("the kernel nbd driver is Linux only")
}
