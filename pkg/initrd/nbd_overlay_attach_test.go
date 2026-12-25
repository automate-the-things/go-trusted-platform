//go:build nbd

package initrd

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
)

// trackedConn records whether the attacher closed it.
type trackedConn struct {
	net.Conn
	closed bool
}

func (c *trackedConn) Close() error {
	c.closed = true
	return c.Conn.Close()
}

type fakeKernelNBD struct {
	dialNetwork, dialAddr string
	dialErr               error
	conn                  *trackedConn

	negotiated string
	negErr     error
	export     *nbd.Export

	connectCalls int
	connectConn  net.Conn
	connectExp   *nbd.Export
	index        int
	connectErr   error
}

func (f *fakeKernelNBD) attacher(t *testing.T) *KernelNBDAttacher {
	t.Helper()
	return &KernelNBDAttacher{
		Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			f.dialNetwork, f.dialAddr = network, addr
			if f.dialErr != nil {
				return nil, f.dialErr
			}
			a, b := net.Pipe()
			t.Cleanup(func() { _ = b.Close() })
			f.conn = &trackedConn{Conn: a}
			return f.conn, nil
		},
		Negotiate: func(_ context.Context, conn net.Conn, export string) (*nbd.Export, error) {
			f.negotiated = export
			if f.negErr != nil {
				return nil, f.negErr
			}
			f.export = &nbd.Export{Conn: conn, Size: 1 << 30, Flags: 1}
			return f.export, nil
		},
		Connect: func(conn net.Conn, export *nbd.Export) (int, error) {
			f.connectCalls++
			f.connectConn, f.connectExp = conn, export
			return f.index, f.connectErr
		},
	}
}

var testNBDServer = netip.MustParseAddrPort("203.0.113.1:10809")

// TestKernelNBDAttacher_HandsNegotiatedSocketToKernel proves the NBD step
// (row #1695: plain kernel NBD inside the overlay) dials the server's overlay
// address over TCP, negotiates the device configuration's export, hands that
// socket to the kernel driver, and names the device the kernel picked.
func TestKernelNBDAttacher_HandsNegotiatedSocketToKernel(t *testing.T) {
	f := &fakeKernelNBD{index: 3}
	dev, err := f.attacher(t).Attach(t.Context(), "wg-nbd0", testNBDServer, "node-7")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if dev != "/dev/nbd3" {
		t.Fatalf("device %q, want /dev/nbd3", dev)
	}
	if f.dialNetwork != "tcp" || f.dialAddr != testNBDServer.String() {
		t.Fatalf("dialled %s %s, want tcp %s", f.dialNetwork, f.dialAddr, testNBDServer)
	}
	if f.negotiated != "node-7" {
		t.Fatalf("negotiated export %q, want node-7", f.negotiated)
	}
	if f.connectConn != f.export.Conn || f.connectExp != f.export {
		t.Fatal("the kernel was not handed the negotiated socket and export")
	}
	if !f.conn.closed {
		t.Fatal("the process kept its socket after the kernel took its own reference")
	}
}

// TestKernelNBDAttacher_StopsBeforeKernel proves a dial or negotiation
// failure never reaches the kernel driver and leaves no socket open.
func TestKernelNBDAttacher_StopsBeforeKernel(t *testing.T) {
	dialErr := errors.New("no route to overlay")
	negErr := errors.New("export refused")
	for _, tc := range []struct {
		name string
		f    *fakeKernelNBD
		want error
	}{
		{"dial", &fakeKernelNBD{dialErr: dialErr}, dialErr},
		{"negotiate", &fakeKernelNBD{negErr: negErr}, negErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.f.attacher(t).Attach(t.Context(), "wg-nbd0", testNBDServer, "node-7")
			if !errors.Is(err, tc.want) {
				t.Fatalf("Attach error %v, want %v", err, tc.want)
			}
			if tc.f.connectCalls != 0 {
				t.Fatal("the kernel was handed a socket after a failed step")
			}
			if tc.f.conn != nil && !tc.f.conn.closed {
				t.Fatal("socket left open after the failure")
			}
		})
	}
}

// TestKernelNBDAttacher_KernelRefusalClosesSocket proves a refused kernel
// connect fails the step and closes the socket.
func TestKernelNBDAttacher_KernelRefusalClosesSocket(t *testing.T) {
	kernelErr := errors.New("nbd module not loaded")
	f := &fakeKernelNBD{connectErr: kernelErr}
	_, err := f.attacher(t).Attach(t.Context(), "wg-nbd0", testNBDServer, "node-7")
	if !errors.Is(err, kernelErr) {
		t.Fatalf("Attach error %v, want %v", err, kernelErr)
	}
	if !f.conn.closed {
		t.Fatal("socket left open after the kernel refused it")
	}
}

// TestKernelNBDAttacher_RefusesEmptyExport proves the step dials nothing
// without an export name.
func TestKernelNBDAttacher_RefusesEmptyExport(t *testing.T) {
	f := &fakeKernelNBD{}
	if _, err := f.attacher(t).Attach(t.Context(), "wg-nbd0", testNBDServer, ""); err == nil {
		t.Fatal("Attach accepted an empty export")
	}
	if f.dialAddr != "" {
		t.Fatal("dialled without an export name")
	}
}

func TestKernelNBDAttacher_RefusesEmptyInterface(t *testing.T) {
	f := &fakeKernelNBD{}
	if _, err := f.attacher(t).Attach(t.Context(), "", testNBDServer, "node-7"); err == nil {
		t.Fatal("Attach accepted an empty overlay interface")
	}
	if f.dialAddr != "" {
		t.Fatal("dialled without an overlay interface to bind to")
	}
}

// fakeRawConn runs Control's function on a made-up descriptor, so the
// dialer's Control hook is exercised without opening a socket.
type fakeRawConn struct{ fd uintptr }

func (c fakeRawConn) Control(f func(uintptr)) error { f(c.fd); return nil }
func (fakeRawConn) Read(func(uintptr) bool) error   { return nil }
func (fakeRawConn) Write(func(uintptr) bool) error  { return nil }

func TestNBDOverlayDialer_BindsSocketToOverlayInterface(t *testing.T) {
	var gotFD uintptr
	var gotIface string
	bindErr := errors.New("bind refused")
	var ret error
	orig := nbdBindToDevice
	nbdBindToDevice = func(fd uintptr, iface string) error {
		gotFD, gotIface = fd, iface
		return ret
	}
	t.Cleanup(func() { nbdBindToDevice = orig })

	d := nbdOverlayDialer("wg-nbd0")
	if d.Control == nil {
		t.Fatal("NBD dialer has no Control hook: the socket would follow the routing table")
	}
	if err := d.Control("tcp4", "198.51.100.1:10809", fakeRawConn{fd: 42}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if gotFD != 42 || gotIface != "wg-nbd0" {
		t.Errorf("bound fd %d to %q, want fd 42 to %q", gotFD, gotIface, "wg-nbd0")
	}

	ret = bindErr
	if err := d.Control("tcp4", "198.51.100.1:10809", fakeRawConn{fd: 42}); !errors.Is(err, bindErr) {
		t.Errorf("Control error = %v, want the bind failure", err)
	}
}

var _ io.Closer = (*trackedConn)(nil)
