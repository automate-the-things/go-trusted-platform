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
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

//go:build linux

package fhrp

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// The fakes in this file replace the package's host seams; a test that uses
// one must not call t.Parallel.

// errSeam is the typed failure a fake returns from the step it is told
// to fail.
type errSeam struct{ step string }

func (e *errSeam) Error() string { return "injected failure at " + e.step }

// requireSeamErr asserts err is the errSeam a fake returned at step.
func requireSeamErr(t *testing.T, err error, step string) {
	t.Helper()
	var se *errSeam
	require.ErrorAs(t, err, &se)
	assert.Equal(t, step, se.step)
}

// failAt returns an errSeam when step is the one a fake must fail.
func failAt(want, step string) error {
	if want == step {
		return &errSeam{step: step}
	}
	return nil
}

// fakePacketConn stands in for the raw socket a seam would open.
type fakePacketConn struct {
	closed       int
	readDeadline time.Time
}

func (f *fakePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, &errSeam{step: "ReadFrom"}
}

func (f *fakePacketConn) WriteTo([]byte, net.Addr) (int, error) {
	return 0, &errSeam{step: "WriteTo"}
}

func (f *fakePacketConn) Close() error { f.closed++; return nil }

func (f *fakePacketConn) LocalAddr() net.Addr { return &net.IPAddr{} }

func (f *fakePacketConn) SetDeadline(time.Time) error { return nil }

func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func (f *fakePacketConn) SetReadDeadline(d time.Time) error {
	f.readDeadline = d
	return nil
}

// fakeIPv4 records the socket options the transport sets and the
// datagrams it writes.
type fakeIPv4 struct {
	fail     string
	group    net.Addr
	ifi      *net.Interface
	ttl      int
	mttl     int
	loopback bool
	cf       ipv4.ControlFlags
	payload  []byte
	cm       *ipv4.ControlMessage
	dst      net.Addr
	read     []byte
	readCM   *ipv4.ControlMessage
	readFrom net.Addr
}

func (f *fakeIPv4) JoinGroup(_ *net.Interface, group net.Addr) error {
	f.group = group
	return failAt(f.fail, "JoinGroup")
}

func (f *fakeIPv4) SetTTL(ttl int) error { f.ttl = ttl; return failAt(f.fail, "SetTTL") }

func (f *fakeIPv4) SetMulticastTTL(ttl int) error {
	f.mttl = ttl
	return failAt(f.fail, "SetMulticastTTL")
}

func (f *fakeIPv4) SetMulticastInterface(ifi *net.Interface) error {
	f.ifi = ifi
	return failAt(f.fail, "SetMulticastInterface")
}

func (f *fakeIPv4) SetMulticastLoopback(on bool) error {
	f.loopback = on
	return failAt(f.fail, "SetMulticastLoopback")
}

func (f *fakeIPv4) SetControlMessage(cf ipv4.ControlFlags, on bool) error {
	if on {
		f.cf = cf
	}
	return failAt(f.fail, "SetControlMessage")
}

func (f *fakeIPv4) WriteTo(b []byte, cm *ipv4.ControlMessage, dst net.Addr) (int, error) {
	f.payload, f.cm, f.dst = append([]byte(nil), b...), cm, dst
	return len(b), failAt(f.fail, "WriteTo")
}

func (f *fakeIPv4) ReadFrom(b []byte) (int, *ipv4.ControlMessage, net.Addr, error) {
	if err := failAt(f.fail, "ReadFrom"); err != nil {
		return 0, nil, nil, err
	}
	return copy(b, f.read), f.readCM, f.readFrom, nil
}

// fakeIPv6 is the IPv6 twin of fakeIPv4; the transport and the
// unsolicited Neighbor Advertisement both use it.
type fakeIPv6 struct {
	fail     string
	group    net.Addr
	ifi      *net.Interface
	hop      int
	mhop     int
	cf       ipv6.ControlFlags
	payload  []byte
	cm       *ipv6.ControlMessage
	dst      net.Addr
	read     []byte
	readCM   *ipv6.ControlMessage
	readFrom net.Addr
}

func (f *fakeIPv6) JoinGroup(_ *net.Interface, group net.Addr) error {
	f.group = group
	return failAt(f.fail, "JoinGroup")
}

func (f *fakeIPv6) SetHopLimit(h int) error { f.hop = h; return failAt(f.fail, "SetHopLimit") }

func (f *fakeIPv6) SetMulticastHopLimit(h int) error {
	f.mhop = h
	return failAt(f.fail, "SetMulticastHopLimit")
}

func (f *fakeIPv6) SetMulticastInterface(ifi *net.Interface) error {
	f.ifi = ifi
	return failAt(f.fail, "SetMulticastInterface")
}

func (f *fakeIPv6) SetControlMessage(cf ipv6.ControlFlags, on bool) error {
	if on {
		f.cf = cf
	}
	return failAt(f.fail, "SetControlMessage")
}

func (f *fakeIPv6) WriteTo(b []byte, cm *ipv6.ControlMessage, dst net.Addr) (int, error) {
	f.payload, f.cm, f.dst = append([]byte(nil), b...), cm, dst
	return len(b), failAt(f.fail, "WriteTo")
}

func (f *fakeIPv6) ReadFrom(b []byte) (int, *ipv6.ControlMessage, net.Addr, error) {
	if err := failAt(f.fail, "ReadFrom"); err != nil {
		return 0, nil, nil, err
	}
	return copy(b, f.read), f.readCM, f.readFrom, nil
}

var seamIface = &net.Interface{
	Index:        7,
	Name:         "vrrp0",
	HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x01, 0x0a},
}

// stubInterface makes interfaceByName return seamIface for its name.
func stubInterface(t *testing.T) {
	t.Helper()
	orig := interfaceByName
	t.Cleanup(func() { interfaceByName = orig })
	interfaceByName = func(name string) (*net.Interface, error) {
		if name != seamIface.Name {
			return nil, &errSeam{step: "InterfaceByName"}
		}
		return seamIface, nil
	}
}

// fakeNetConn adds the net.Conn methods x/net's packet conns require.
type fakeNetConn struct{ fakePacketConn }

func (f *fakeNetConn) Read([]byte) (int, error) { return 0, io.EOF }

func (f *fakeNetConn) Write([]byte) (int, error) { return 0, io.EOF }

func (f *fakeNetConn) RemoteAddr() net.Addr { return &net.IPAddr{} }

// TestSeams_DefaultToTheHostCalls guards the production path: a seam left
// pointing at a fake would turn every daemon socket into a no-op.
func TestSeams_DefaultToTheHostCalls(t *testing.T) {
	_, err := interfaceByName("fhrp-missing0")
	assert.Error(t, err)
	assert.IsType(t, &ipv4.PacketConn{}, newIPv4Conn(&fakeNetConn{}))
	assert.IsType(t, &ipv6.PacketConn{}, newIPv6Conn(&fakeNetConn{}))
}
