//go:build nbd

package initrd

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
)

// KernelNBDAttacher is the diskless-nbd attach's last step (row #1695): plain
// kernel NBD inside the WireGuard overlay. It dials the boot server's overlay
// address, negotiates the device configuration's export as plain NBD (the
// tunnel, not TLS, protects it), and hands the socket to the kernel nbd
// driver over generic netlink, so no nbd-client and no process holding the
// socket outlives the initrd.
type KernelNBDAttacher struct {
	// Dial opens the TCP connection; nil uses nbdOverlayDialer, a
	// net.Dialer whose socket is bound (SO_BINDTODEVICE) to the overlay
	// interface, so a more specific route on another interface can never
	// carry the cleartext NBD stream.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Negotiate runs the NBD handshake; nil uses nbd.AttachPlain.
	Negotiate func(ctx context.Context, conn net.Conn, export string) (*nbd.Export, error)
	// Connect hands the negotiated socket to the kernel driver and returns
	// the nbd device index; nil uses the kernel's nbd netlink family.
	Connect func(conn net.Conn, export *nbd.Export) (int, error)
}

// Attach implements NBDAttacher. The process closes its own socket on every
// return: on success the kernel holds its own reference to it.
func (a *KernelNBDAttacher) Attach(ctx context.Context, iface string, server netip.AddrPort, export string) (string, error) {
	if export == "" {
		return "", &MessageError{Msg: "diskless-nbd NBD step: the device configuration names no export"}
	}
	if iface == "" {
		return "", &MessageError{Msg: "diskless-nbd NBD step: no overlay interface to bind the NBD socket to"}
	}
	dial := a.Dial
	if dial == nil {
		dial = nbdOverlayDialer(iface).DialContext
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

// nbdOverlayDialer returns the dialer the NBD step uses: its Control hook
// binds the socket to iface before connect, so the kernel never routes it
// out of any other interface.
func nbdOverlayDialer(iface string) *net.Dialer {
	return &net.Dialer{
		Control: func(_, _ string, c syscall.RawConn) error {
			var bindErr error
			if err := c.Control(func(fd uintptr) {
				bindErr = nbdBindToDevice(fd, iface)
			}); err != nil {
				return err
			}
			if bindErr != nil {
				return fmt.Errorf("bind NBD socket to overlay interface %q: %w", iface, bindErr)
			}
			return nil
		},
	}
}
