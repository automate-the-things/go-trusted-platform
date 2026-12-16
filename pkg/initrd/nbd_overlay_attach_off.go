//go:build !nbd

package initrd

import (
	"context"
	"net/netip"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// KernelNBDAttacher is the diskless-nbd attach's last step. A binary built
// without the nbd build tag holds no NBD client, so Attach refuses with
// disklessroot.ErrNBDNotBuilt and dials nothing.
type KernelNBDAttacher struct{}

// Attach implements the overlay's NBD step and always refuses.
func (a *KernelNBDAttacher) Attach(context.Context, string, netip.AddrPort, string) (string, error) {
	return "", disklessroot.ErrNBDNotBuilt
}
