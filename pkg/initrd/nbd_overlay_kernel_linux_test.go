//go:build nbd && linux

package initrd

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The connect request carries NBD_ATTR_TIMEOUT, so a lost overlay tunnel
// fails NBD requests instead of hanging root I/O without bound.
func TestNBDConnectRequest_CarriesIOTimeout(t *testing.T) {
	req := nbdConnectRequest(0x20, 3, &nbd.Export{Size: 1 << 20})
	msg := req.Serialize()
	off := unix.SizeofNlMsghdr + nl.SizeofGenlmsg
	if len(msg) < off {
		t.Fatalf("request is %d bytes", len(msg))
	}
	attrs, err := nl.ParseRouteAttr(msg[off:])
	if err != nil {
		t.Fatalf("parse attributes: %v", err)
	}
	for _, a := range attrs {
		if a.Attr.Type != nbdAttrTimeout {
			continue
		}
		if len(a.Value) != 8 {
			t.Fatalf("timeout attribute is %d bytes, want 8", len(a.Value))
		}
		if got := nl.NativeEndian().Uint64(a.Value); got != nbdIOTimeoutSeconds || got == 0 {
			t.Fatalf("timeout = %d s, want %d s", got, nbdIOTimeoutSeconds)
		}
		return
	}
	t.Fatal("NBD_CMD_CONNECT carries no NBD_ATTR_TIMEOUT")
}
