//go:build nbd && linux

package initrd

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
)

// The kernel's nbd generic netlink family (include/uapi/linux/nbd-netlink.h).
const (
	nbdGenlFamily  = "nbd"
	nbdGenlVersion = 1

	nbdCmdConnect = 1

	nbdAttrIndex          = 1
	nbdAttrSizeBytes      = 2
	nbdAttrBlockSizeBytes = 3
	nbdAttrTimeout        = 4
	nbdAttrServerFlags    = 5
	nbdAttrSockets        = 7

	nbdSockItem = 1
	nbdSockFD   = 1
)

// nbdIOTimeoutSeconds is NBD_ATTR_TIMEOUT on the connect: an NBD request
// with no reply after this long fails instead of blocking root I/O forever
// when the overlay tunnel is lost.
const nbdIOTimeoutSeconds = 30

// kernelNBDConnect sends NBD_CMD_CONNECT with conn's socket and returns the
// device index the kernel chose. The kernel takes its own reference to the
// socket, so the caller closes conn afterwards.
func kernelNBDConnect(conn net.Conn, export *nbd.Export) (int, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, fmt.Errorf("NBD connection %T has no socket", conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	family, err := netlink.GenlFamilyGet(nbdGenlFamily)
	if err != nil {
		return 0, fmt.Errorf("kernel nbd netlink family (is the nbd module loaded?): %w", err)
	}

	var (
		index   int
		sendErr error
	)
	ctrlErr := raw.Control(func(fd uintptr) {
		sockFD, fdErr := nbdSocketFD(fd)
		if fdErr != nil {
			sendErr = fdErr
			return
		}
		index, sendErr = sendNBDConnect(family.ID, sockFD, export)
	})
	if ctrlErr != nil {
		return 0, ctrlErr
	}
	return index, sendErr
}

func sendNBDConnect(familyID uint16, fd uint32, export *nbd.Export) (int, error) {
	req := nbdConnectRequest(familyID, fd, export)
	msgs, err := req.Execute(unix.NETLINK_GENERIC, familyID)
	if err != nil {
		return 0, fmt.Errorf("NBD_CMD_CONNECT: %w", err)
	}
	return nbdConnectIndex(msgs)
}

// nbdSocketFD range-checks a socket descriptor once, before it is carried
// as the kernel's u32 NBD_SOCK_FD attribute: one above MaxInt32 is refused.
func nbdSocketFD(fd uintptr) (uint32, error) {
	if fd > math.MaxInt32 {
		return 0, fmt.Errorf("socket descriptor %d is out of range for NBD_SOCK_FD", fd)
	}
	return uint32(fd), nil
}

// nbdConnectRequest builds the NBD_CMD_CONNECT request. It carries an I/O
// timeout: without one, a request on a lost tunnel waits forever and root
// I/O hangs without bound; with it, the kernel fails the request.
func nbdConnectRequest(familyID uint16, fd uint32, export *nbd.Export) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(int(familyID), unix.NLM_F_ACK)
	req.AddData(&nl.Genlmsg{Command: nbdCmdConnect, Version: nbdGenlVersion})
	req.AddData(nl.NewRtAttr(nbdAttrSizeBytes, nl.Uint64Attr(export.Size)))
	req.AddData(nl.NewRtAttr(nbdAttrTimeout, nl.Uint64Attr(nbdIOTimeoutSeconds)))
	if bs := nbdBlockSize(export); bs != 0 {
		req.AddData(nl.NewRtAttr(nbdAttrBlockSizeBytes, nl.Uint64Attr(bs)))
	}
	req.AddData(nl.NewRtAttr(nbdAttrServerFlags, nl.Uint64Attr(uint64(export.Flags))))
	sockets := nl.NewRtAttr(nbdAttrSockets|int(nl.NLA_F_NESTED), nil)
	item := sockets.AddRtAttr(nbdSockItem|int(nl.NLA_F_NESTED), nil)
	item.AddRtAttr(nbdSockFD, nl.Uint32Attr(fd))
	req.AddData(sockets)
	return req
}

// nbdConnectIndex reads the device index from the NBD_CMD_CONNECT reply.
func nbdConnectIndex(msgs [][]byte) (int, error) {
	for _, m := range msgs {
		if len(m) < nl.SizeofGenlmsg {
			continue
		}
		attrs, err := nl.ParseRouteAttr(m[nl.SizeofGenlmsg:])
		if err != nil {
			return 0, fmt.Errorf("NBD_CMD_CONNECT reply: %w", err)
		}
		for _, a := range attrs {
			if a.Attr.Type == nbdAttrIndex && len(a.Value) >= 4 {
				return int(nl.NativeEndian().Uint32(a.Value)), nil
			}
		}
	}
	return 0, errors.New("NBD_CMD_CONNECT reply names no device index")
}

// nbdBlockSize is the server's preferred block size when the kernel takes
// it (a power of two from 512 to 4096); zero leaves the kernel default.
func nbdBlockSize(export *nbd.Export) uint64 {
	bs := export.PreferredBlockSize
	if bs < 512 || bs > 4096 || bits.OnesCount32(bs) != 1 {
		return 0
	}
	return uint64(bs)
}
