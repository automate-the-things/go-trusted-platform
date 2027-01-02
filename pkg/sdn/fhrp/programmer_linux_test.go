// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build linux

package fhrp

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/mdlayher/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// The kernel-facing paths are exercised end to end by
// test/integration/sdn/fhrp_netns_test.go (root, NET_ADMIN, NET_RAW). What
// can be proven without privileges is that every entry point fails closed
// on an interface that does not exist and that the constructor options
// take effect.

func TestNetlinkProgrammer_UnknownInterfaceFailsClosed(t *testing.T) {
	hw := VirtualMAC(FamilyIPv4, 7)
	pfx := netip.MustParsePrefix("198.51.100.1/24")
	for name, p := range map[string]Programmer{
		"default handle": NewNetlinkProgrammer(),
		"explicit handle": func() Programmer {
			h, err := vnl.NewHandle()
			require.NoError(t, err)
			t.Cleanup(h.Close)
			return NewNetlinkProgrammer(WithNetlinkHandle(h))
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, p.AddAddress("no-such-if-585", pfx, hw))
			require.Error(t, p.DeleteAddress("no-such-if-585", pfx, hw))
			require.Error(t, p.Announce("no-such-if-585", pfx.Addr(), hw))
			require.Error(t, p.Announce("no-such-if-585", netip.MustParseAddr("fd00::1"), hw))
		})
	}
}

func TestRawTransport_UnknownInterfaceFailsClosed(t *testing.T) {
	_, err := NewRawTransport().Open("no-such-if-585", FamilyIPv4, netip.MustParseAddr("198.51.100.2"))
	require.Error(t, err)
	_, err = NewRawTransport().Open("no-such-if-585", FamilyIPv6, netip.MustParseAddr("fd00::2"))
	require.Error(t, err)
}

// failingRawConn is a syscall.RawConn whose Control never reaches the fd.
type failingRawConn struct{ err error }

func (f failingRawConn) Control(func(uintptr)) error    { return f.err }
func (f failingRawConn) Read(func(uintptr) bool) error  { return f.err }
func (f failingRawConn) Write(func(uintptr) bool) error { return f.err }

func loopbackRawConn(t *testing.T) syscall.RawConn {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, pc.Close()) })
	rc, err := pc.(*net.UDPConn).SyscallConn()
	require.NoError(t, err)
	return rc
}

func TestBindToDevice_ScopesTheSocketToTheInterface(t *testing.T) {
	rc := loopbackRawConn(t)
	require.NoError(t, bindToDevice(rc, "lo"))
	var bound string
	var sockErr error
	require.NoError(t, rc.Control(func(fd uintptr) {
		bound, sockErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}))
	require.NoError(t, sockErr)
	assert.Equal(t, "lo", bound)
}

func TestBindToDevice_ReportsFailures(t *testing.T) {
	require.Error(t, bindToDevice(loopbackRawConn(t), "no-such-if-596"), "an unknown interface is refused")
	assert.ErrorIs(t, bindToDevice(failingRawConn{err: syscall.EBADF}, "lo"), syscall.EBADF, "a socket that cannot be reached is refused")
}

func TestAddrOf(t *testing.T) {
	assert.Equal(t, netip.MustParseAddr("198.51.100.1"), addrOf(&net.IPAddr{IP: net.ParseIP("198.51.100.1")}))
	assert.Equal(t, netip.MustParseAddr("fd00::1"), addrOf(&net.IPAddr{IP: net.ParseIP("fd00::1")}))
	assert.False(t, addrOf(&net.UDPAddr{}).IsValid(), "a non-IPAddr yields the zero address")
}

// The tests below replace the package's host seams, so none of them calls
// t.Parallel.

// addrCall records the link and address a netlink seam was given.
type addrCall struct {
	link vnl.Link
	addr *vnl.Addr
}

// stubNetlink routes the handle-less netlink calls to fakes that fail
// with replaceErr or delErr.
func stubNetlink(t *testing.T, replaceErr, delErr error) (replaced, deleted *addrCall) {
	t.Helper()
	origLink, origReplace, origDel := netlinkLinkByName, netlinkAddrReplace, netlinkAddrDel
	t.Cleanup(func() { netlinkLinkByName, netlinkAddrReplace, netlinkAddrDel = origLink, origReplace, origDel })
	replaced, deleted = &addrCall{}, &addrCall{}
	netlinkLinkByName = func(name string) (vnl.Link, error) {
		if name != seamIface.Name {
			return nil, &errSeam{step: "LinkByName"}
		}
		return &vnl.Dummy{LinkAttrs: vnl.LinkAttrs{Name: name, Index: seamIface.Index}}, nil
	}
	netlinkAddrReplace = func(link vnl.Link, addr *vnl.Addr) error {
		replaced.link, replaced.addr = link, addr
		return replaceErr
	}
	netlinkAddrDel = func(link vnl.Link, addr *vnl.Addr) error {
		deleted.link, deleted.addr = link, addr
		return delErr
	}
	return replaced, deleted
}

func TestNetlinkProgrammer_AddAddressReplacesTheVirtualAddress(t *testing.T) {
	replaced, _ := stubNetlink(t, nil, nil)

	err := NewNetlinkProgrammer().AddAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.1/24"), nil)
	require.NoError(t, err)
	require.NotNil(t, replaced.addr)
	assert.Equal(t, "192.0.2.1/24", replaced.addr.IPNet.String())
	assert.Equal(t, seamIface.Index, replaced.link.Attrs().Index)
}

func TestNetlinkProgrammer_AddAddressReportsFailures(t *testing.T) {
	stubNetlink(t, &errSeam{step: "AddrReplace"}, nil)
	p := NewNetlinkProgrammer()

	requireSeamErr(t, p.AddAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.1/24"), nil), "AddrReplace")
	requireSeamErr(t, p.AddAddress("missing0", netip.MustParsePrefix("192.0.2.1/24"), nil), "LinkByName")
}

func TestNetlinkProgrammer_DeleteAddressRemovesTheVirtualAddress(t *testing.T) {
	_, deleted := stubNetlink(t, nil, nil)

	err := NewNetlinkProgrammer().DeleteAddress(seamIface.Name, netip.MustParsePrefix("2001:db8::1/64"), nil)
	require.NoError(t, err)
	require.NotNil(t, deleted.addr)
	assert.Equal(t, "2001:db8::1/64", deleted.addr.IPNet.String())
}

func TestNetlinkProgrammer_DeleteAddressTreatsAnAbsentAddressAsDone(t *testing.T) {
	stubNetlink(t, nil, unix.EADDRNOTAVAIL)

	assert.NoError(t, NewNetlinkProgrammer().DeleteAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.1/24"), nil))
}

func TestNetlinkProgrammer_DeleteAddressReportsFailures(t *testing.T) {
	stubNetlink(t, nil, &errSeam{step: "AddrDel"})
	p := NewNetlinkProgrammer()

	requireSeamErr(t, p.DeleteAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.1/24"), nil), "AddrDel")
	requireSeamErr(t, p.DeleteAddress("missing0", netip.MustParsePrefix("192.0.2.1/24"), nil), "LinkByName")
}

// stubAddrList routes the handle-less AddrList to a fake that lists addrs
// (or fails with listErr) and records the family it was asked for.
func stubAddrList(t *testing.T, listErr error, addrs ...string) *int {
	t.Helper()
	stubNetlink(t, nil, nil)
	orig := netlinkAddrList
	t.Cleanup(func() { netlinkAddrList = orig })
	family := new(int)
	netlinkAddrList = func(_ vnl.Link, fam int) ([]vnl.Addr, error) {
		*family = fam
		if listErr != nil {
			return nil, listErr
		}
		var out []vnl.Addr
		for _, a := range addrs {
			parsed, err := vnl.ParseAddr(a)
			require.NoError(t, err)
			out = append(out, *parsed)
		}
		return out, nil
	}
	return family
}

func TestNetlinkProgrammer_HasAddressMatchesAddressAndLength(t *testing.T) {
	family := stubAddrList(t, nil, "192.0.2.9/24", "192.0.2.1/24")
	p := NewNetlinkProgrammer().(AddressReader)

	ok, err := p.HasAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.1/24"))
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, vnl.FAMILY_V4, *family)

	ok, err = p.HasAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.1/32"))
	require.NoError(t, err)
	assert.False(t, ok, "another prefix length is not the same address")

	ok, err = p.HasAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.2/24"))
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestNetlinkProgrammer_AddressPrefixesMatchesTheAddressAtAnyLength(t *testing.T) {
	family := stubAddrList(t, nil, "192.0.2.9/24", "192.0.2.1/16")
	p := NewNetlinkProgrammer().(PrefixReader)

	got, err := p.AddressPrefixes(seamIface.Name, netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/16")}, got)
	assert.Equal(t, vnl.FAMILY_V4, *family)

	got, err = p.AddressPrefixes(seamIface.Name, netip.MustParseAddr("192.0.2.2"))
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestNetlinkProgrammer_AddressPrefixesReportsFailures(t *testing.T) {
	stubAddrList(t, errors.New("dump interrupted"))
	p := NewNetlinkProgrammer().(PrefixReader)
	_, err := p.AddressPrefixes(seamIface.Name, netip.MustParseAddr("192.0.2.1"))
	require.Error(t, err)
	_, err = p.AddressPrefixes("missing0", netip.MustParseAddr("192.0.2.1"))
	require.Error(t, err)
}

func TestNetlinkProgrammer_HasAddressAsksForTheIPv6Family(t *testing.T) {
	family := stubAddrList(t, nil, "2001:db8::1/64")
	ok, err := NewNetlinkProgrammer().(AddressReader).HasAddress(seamIface.Name, netip.MustParsePrefix("2001:db8::1/64"))
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, vnl.FAMILY_V6, *family)
}

func TestNetlinkProgrammer_HasAddressReportsFailures(t *testing.T) {
	stubAddrList(t, &errSeam{step: "AddrList"})
	p := NewNetlinkProgrammer().(AddressReader)

	_, err := p.HasAddress(seamIface.Name, netip.MustParsePrefix("192.0.2.1/24"))
	requireSeamErr(t, err, "AddrList")
	_, err = p.HasAddress("missing0", netip.MustParsePrefix("192.0.2.1/24"))
	requireSeamErr(t, err, "LinkByName")
}

// fakeFrameWriter records the frame the gratuitous ARP writes.
type fakeFrameWriter struct {
	fail   string
	frame  []byte
	dst    net.Addr
	closed int
}

func (f *fakeFrameWriter) WriteTo(b []byte, addr net.Addr) (int, error) {
	f.frame, f.dst = append([]byte(nil), b...), addr
	return len(b), failAt(f.fail, "WriteTo")
}

func (f *fakeFrameWriter) Close() error { f.closed++; return nil }

// stubARP makes listenARP hand out w, or fail when w is nil.
func stubARP(t *testing.T, w *fakeFrameWriter) {
	t.Helper()
	stubInterface(t)
	orig := listenARP
	t.Cleanup(func() { listenARP = orig })
	listenARP = func(ifi *net.Interface) (frameWriter, error) {
		if w == nil {
			return nil, &errSeam{step: "ListenARP"}
		}
		return w, nil
	}
}

func TestNetlinkProgrammer_AnnounceSendsAGratuitousARP(t *testing.T) {
	w := &fakeFrameWriter{}
	stubARP(t, w)

	require.NoError(t, NewNetlinkProgrammer().Announce(seamIface.Name, netip.MustParseAddr("192.0.2.1"), nil))

	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	assert.Equal(t, &packet.Addr{HardwareAddr: bcast}, w.dst)
	require.GreaterOrEqual(t, len(w.frame), 42)
	assert.Equal(t, []byte(bcast), w.frame[0:6], "Ethernet destination")
	assert.Equal(t, []byte(seamIface.HardwareAddr), w.frame[6:12], "Ethernet source")
	assert.Equal(t, []byte{0x08, 0x06}, w.frame[12:14], "EtherType ARP")
	assert.Equal(t, []byte{0x00, 0x02}, w.frame[20:22], "ARP reply")
	assert.Equal(t, []byte(seamIface.HardwareAddr), w.frame[22:28], "sender hardware address")
	assert.Equal(t, []byte{192, 0, 2, 1}, w.frame[28:32], "sender protocol address")
	assert.Equal(t, []byte{192, 0, 2, 1}, w.frame[38:42], "target protocol address")
	assert.Equal(t, 1, w.closed)
}

func TestNetlinkProgrammer_AnnounceReportsARPFailures(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")

	t.Run("listen", func(t *testing.T) {
		stubARP(t, nil)
		requireSeamErr(t, NewNetlinkProgrammer().Announce(seamIface.Name, addr, nil), "ListenARP")
	})
	t.Run("write", func(t *testing.T) {
		w := &fakeFrameWriter{fail: "WriteTo"}
		stubARP(t, w)
		requireSeamErr(t, NewNetlinkProgrammer().Announce(seamIface.Name, addr, nil), "WriteTo")
		assert.Equal(t, 1, w.closed)
	})
	t.Run("interface", func(t *testing.T) {
		stubARP(t, &fakeFrameWriter{})
		requireSeamErr(t, NewNetlinkProgrammer().Announce("missing0", addr, nil), "InterfaceByName")
	})
}

// fakeCloser records that the ICMPv6 socket was closed.
type fakeCloser struct{ closed int }

func (f *fakeCloser) Close() error { f.closed++; return nil }

// stubNA makes listenICMPv6 hand out v6, or fail when v6 is nil.
func stubNA(t *testing.T, v6 *fakeIPv6) *fakeCloser {
	t.Helper()
	stubInterface(t)
	orig := listenICMPv6
	t.Cleanup(func() { listenICMPv6 = orig })
	closer := &fakeCloser{}
	listenICMPv6 = func() (io.Closer, ipv6Conn, error) {
		if v6 == nil {
			return nil, nil, &errSeam{step: "ListenICMPv6"}
		}
		return closer, v6, nil
	}
	return closer
}

func TestNetlinkProgrammer_AnnounceSendsAnUnsolicitedNA(t *testing.T) {
	v6 := &fakeIPv6{}
	closer := stubNA(t, v6)
	target := netip.MustParseAddr("2001:db8::1")

	require.NoError(t, NewNetlinkProgrammer().Announce(seamIface.Name, target, nil))

	assert.Equal(t, RequiredTTL, v6.hop)
	assert.Equal(t, RequiredTTL, v6.mhop)
	assert.Same(t, seamIface, v6.ifi)
	assert.Equal(t, &ipv6.ControlMessage{HopLimit: RequiredTTL, IfIndex: seamIface.Index}, v6.cm)
	assert.Equal(t, &net.IPAddr{IP: net.ParseIP("ff02::1"), Zone: seamIface.Name}, v6.dst)
	require.Len(t, v6.payload, 4+4+16+8)
	assert.Equal(t, byte(136), v6.payload[0], "ICMPv6 Neighbor Advertisement")
	assert.Zero(t, v6.payload[1], "code")
	assert.Equal(t, []byte{0xa0, 0, 0, 0}, v6.payload[4:8], "Router and Override set, Solicited clear (RFC 4861 7.2.5)")
	assert.Equal(t, target.AsSlice(), v6.payload[8:24], "target address")
	assert.Equal(t, []byte{2, 1}, v6.payload[24:26], "target link-layer address option")
	assert.Equal(t, []byte(seamIface.HardwareAddr), v6.payload[26:32])
	assert.Equal(t, 1, closer.closed)
}

func TestNetlinkProgrammer_AnnounceReportsNAFailures(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::1")
	for _, step := range []string{"SetHopLimit", "SetMulticastHopLimit", "SetMulticastInterface", "WriteTo"} {
		t.Run(step, func(t *testing.T) {
			closer := stubNA(t, &fakeIPv6{fail: step})
			requireSeamErr(t, NewNetlinkProgrammer().Announce(seamIface.Name, target, nil), step)
			assert.Equal(t, 1, closer.closed)
		})
	}
	t.Run("listen", func(t *testing.T) {
		stubNA(t, nil)
		requireSeamErr(t, NewNetlinkProgrammer().Announce(seamIface.Name, target, nil), "ListenICMPv6")
	})
}
