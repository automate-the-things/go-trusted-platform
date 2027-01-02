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
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// The tests in this file replace the package's host seams, so none of
// them calls t.Parallel.

// listenCall is what the listenPacket seam was asked to open.
type listenCall struct {
	network, address string
	control          bool
}

// stubTransport routes rawTransport.Open's socket calls to fakes.
func stubTransport(t *testing.T, pc *fakePacketConn, v4 *fakeIPv4, v6 *fakeIPv6) *listenCall {
	t.Helper()
	stubInterface(t)
	origListen, origV4, origV6 := listenPacket, newIPv4Conn, newIPv6Conn
	t.Cleanup(func() { listenPacket, newIPv4Conn, newIPv6Conn = origListen, origV4, origV6 })
	call := &listenCall{}
	listenPacket = func(lc *net.ListenConfig, network, address string) (net.PacketConn, error) {
		call.network, call.address, call.control = network, address, lc.Control != nil
		if pc == nil {
			return nil, &errSeam{step: "ListenPacket"}
		}
		return pc, nil
	}
	newIPv4Conn = func(net.PacketConn) ipv4Conn { return v4 }
	newIPv6Conn = func(net.PacketConn) ipv6Conn { return v6 }
	return call
}

func TestRawTransport_OpenIPv4SetsTheRFC9568SocketOptions(t *testing.T) {
	pc, v4 := &fakePacketConn{}, &fakeIPv4{}
	call := stubTransport(t, pc, v4, nil)
	src := netip.MustParseAddr("192.0.2.2")

	conn, err := rawTransport{}.Open(seamIface.Name, FamilyIPv4, src)
	require.NoError(t, err)

	assert.Equal(t, listenCall{network: "ip4:112", address: "0.0.0.0", control: true}, *call)
	rc, ok := conn.(*rawConn)
	require.True(t, ok)
	assert.Same(t, v4, rc.v4)
	assert.Nil(t, rc.v6)
	assert.Equal(t, net.IP(src.AsSlice()), rc.src)
	assert.Equal(t, &net.UDPAddr{IP: net.IP{224, 0, 0, 18}}, v4.group)
	assert.Equal(t, RequiredTTL, v4.ttl)
	assert.Equal(t, RequiredTTL, v4.mttl)
	assert.Same(t, seamIface, v4.ifi)
	assert.False(t, v4.loopback)
	assert.Equal(t, ipv4.FlagTTL, v4.cf)
	assert.Zero(t, pc.closed)
}

func TestRawTransport_OpenIPv4ClosesTheSocketOnEachFailure(t *testing.T) {
	steps := []string{"JoinGroup", "SetTTL", "SetMulticastTTL", "SetMulticastInterface", "SetMulticastLoopback", "SetControlMessage"}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			pc := &fakePacketConn{}
			stubTransport(t, pc, &fakeIPv4{fail: step}, nil)

			conn, err := rawTransport{}.Open(seamIface.Name, FamilyIPv4, netip.MustParseAddr("192.0.2.2"))
			requireSeamErr(t, err, step)
			assert.Nil(t, conn)
			assert.Equal(t, 1, pc.closed)
		})
	}
}

func TestRawTransport_OpenIPv6SetsTheRFC9568SocketOptions(t *testing.T) {
	pc, v6 := &fakePacketConn{}, &fakeIPv6{}
	call := stubTransport(t, pc, nil, v6)
	src := netip.MustParseAddr("fe80::2")

	conn, err := rawTransport{}.Open(seamIface.Name, FamilyIPv6, src)
	require.NoError(t, err)

	assert.Equal(t, listenCall{network: "ip6:112", address: "fe80::2", control: true}, *call)
	rc, ok := conn.(*rawConn)
	require.True(t, ok)
	assert.Same(t, v6, rc.v6)
	assert.Nil(t, rc.v4)
	assert.Equal(t, &net.UDPAddr{IP: net.ParseIP("ff02::12")}, v6.group)
	assert.Equal(t, RequiredTTL, v6.hop)
	assert.Equal(t, RequiredTTL, v6.mhop)
	assert.Same(t, seamIface, v6.ifi)
	assert.Equal(t, ipv6.FlagHopLimit, v6.cf)
	assert.Zero(t, pc.closed)
}

func TestRawTransport_OpenIPv6ClosesTheSocketOnEachFailure(t *testing.T) {
	steps := []string{"JoinGroup", "SetHopLimit", "SetMulticastHopLimit", "SetMulticastInterface", "SetControlMessage"}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			pc := &fakePacketConn{}
			stubTransport(t, pc, nil, &fakeIPv6{fail: step})

			conn, err := rawTransport{}.Open(seamIface.Name, FamilyIPv6, netip.MustParseAddr("fe80::2"))
			requireSeamErr(t, err, step)
			assert.Nil(t, conn)
			assert.Equal(t, 1, pc.closed)
		})
	}
}

func TestRawTransport_OpenReportsAFailedListen(t *testing.T) {
	call := stubTransport(t, nil, &fakeIPv4{}, nil)

	conn, err := rawTransport{}.Open(seamIface.Name, FamilyIPv4, netip.MustParseAddr("192.0.2.2"))
	requireSeamErr(t, err, "ListenPacket")
	assert.Nil(t, conn)
	assert.Equal(t, "ip4:112", call.network)
}

func TestRawConn_SendIPv4CarriesTheSourceAddress(t *testing.T) {
	v4 := &fakeIPv4{}
	c := &rawConn{pc: &fakePacketConn{}, v4: v4, src: net.IP{192, 0, 2, 2}}

	require.NoError(t, c.Send([]byte("advert"), netip.MustParseAddr("224.0.0.18")))
	assert.Equal(t, []byte("advert"), v4.payload)
	assert.Equal(t, &ipv4.ControlMessage{Src: net.IP{192, 0, 2, 2}}, v4.cm)
	assert.Equal(t, &net.IPAddr{IP: net.IP{224, 0, 0, 18}}, v4.dst)
}

func TestRawConn_SendIPv6WritesToTheGroup(t *testing.T) {
	v6 := &fakeIPv6{}
	c := &rawConn{pc: &fakePacketConn{}, v6: v6}

	require.NoError(t, c.Send([]byte("advert"), netip.MustParseAddr("ff02::12")))
	assert.Equal(t, []byte("advert"), v6.payload)
	assert.Nil(t, v6.cm)
	assert.Equal(t, &net.IPAddr{IP: net.ParseIP("ff02::12")}, v6.dst)
}

func TestRawConn_SendIPv6ReportsAWriteFailure(t *testing.T) {
	c := &rawConn{pc: &fakePacketConn{}, v6: &fakeIPv6{fail: "WriteTo"}}

	requireSeamErr(t, c.Send([]byte("advert"), netip.MustParseAddr("ff02::12")), "WriteTo")
}

func TestRawConn_ReceiveIPv6ReportsPayloadSenderAndHopLimit(t *testing.T) {
	pc := &fakePacketConn{}
	v6 := &fakeIPv6{
		read:     []byte("advert"),
		readCM:   &ipv6.ControlMessage{HopLimit: RequiredTTL},
		readFrom: &net.IPAddr{IP: net.ParseIP("fe80::1")},
	}
	c := &rawConn{pc: pc, v6: v6}
	deadline := time.Unix(1700000000, 0)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	t.Cleanup(cancel)

	payload, from, hop, err := c.Receive(ctx)
	require.NoError(t, err)
	assert.Equal(t, []byte("advert"), payload)
	assert.Equal(t, netip.MustParseAddr("fe80::1"), from)
	assert.Equal(t, RequiredTTL, hop)
	assert.True(t, pc.readDeadline.Equal(deadline))
}

func TestRawConn_ReceiveIPv6WithoutAControlMessageReportsHopLimitZero(t *testing.T) {
	v6 := &fakeIPv6{read: []byte("advert"), readFrom: &net.IPAddr{IP: net.ParseIP("fe80::1")}}
	c := &rawConn{pc: &fakePacketConn{}, v6: v6}

	_, _, hop, err := c.Receive(context.Background())
	require.NoError(t, err)
	assert.Zero(t, hop)
}

func TestRawConn_ReceiveIPv6ReportsAReadFailure(t *testing.T) {
	c := &rawConn{pc: &fakePacketConn{}, v6: &fakeIPv6{fail: "ReadFrom"}}

	payload, from, hop, err := c.Receive(context.Background())
	requireSeamErr(t, err, "ReadFrom")
	assert.Nil(t, payload)
	assert.False(t, from.IsValid())
	assert.Zero(t, hop)
}
