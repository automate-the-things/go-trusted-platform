//go:build nbd && linux

package initrd

import "golang.org/x/sys/unix"

// nbdBindToDevice binds the socket fd to the network interface iface
// (SO_BINDTODEVICE). A variable so tests observe the call without a socket.
var nbdBindToDevice = func(fd uintptr, iface string) error {
	return unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
}
