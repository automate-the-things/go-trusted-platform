package initrd

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
)

// KernelNBDAttacher is the diskless-nbd attach's last step (row #1695): plain
// kernel NBD inside the WireGuard overlay. It dials the boot server's overlay
// address, negotiates the device configuration's export as plain NBD (the
// tunnel, not TLS, protects it), and hands the socket to the kernel nbd
// driver over generic netlink, so no nbd-client and no process holding the
// socket outlives the initrd.
type KernelNBDAttacher struct {
	// Dial opens the TCP connection; nil uses a net.Dialer. It runs only
	// after the overlay step brought the tunnel up, so the socket routes
	// through it.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Negotiate runs the NBD handshake; nil uses nbd.AttachPlain.
	Negotiate func(ctx context.Context, conn net.Conn, export string) (*nbd.Export, error)
	// Connect hands the negotiated socket to the kernel driver and returns
	// the nbd device index; nil uses the kernel's nbd netlink family.
	Connect func(conn net.Conn, export *nbd.Export) (int, error)
}

// Attach implements NBDAttacher. The process closes its own socket on every
// return: on success the kernel holds its own reference to it.
func (a *KernelNBDAttacher) Attach(ctx context.Context, server netip.AddrPort, export string) (string, error) {
	if export == "" {
		return "", &MessageError{Msg: "diskless-nbd NBD step: the device configuration names no export"}
	}
	dial := a.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	negotiate := a.Negotiate
	if negotiate == nil {
		negotiate = func(ctx context.Context, conn net.Conn, export string) (*nbd.Export, error) {
			return nbd.AttachPlain(ctx, conn, export, 0)
		}
	}
	connect := a.Connect
	if connect == nil {
		connect = kernelNBDConnect
	}

	conn, err := dial(ctx, "tcp", server.String())
	if err != nil {
		return "", fmt.Errorf("dial NBD server %s: %w", server, err)
	}
	defer func() { _ = conn.Close() }()
	exp, err := negotiate(ctx, conn, export)
	if err != nil {
		return "", fmt.Errorf("negotiate NBD export %q: %w", export, err)
	}
	index, err := connect(exp.Conn, exp)
	if err != nil {
		return "", fmt.Errorf("hand NBD export %q to the kernel: %w", export, err)
	}
	return fmt.Sprintf("/dev/nbd%d", index), nil
}
