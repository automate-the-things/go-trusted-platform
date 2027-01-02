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

package rib

import (
	"errors"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// fakeWatch hands the notices of a test to the RIB that watches.
type fakeWatch struct {
	queue chan any
	// ready wakes the watcher, which looks at the queue again.
	ready  chan struct{}
	closed chan struct{}
	asleep bool
	// endless: another notification always waits.
	endless bool
}

func (f *fakeNetlink) watch() (kernelWatch, error) {
	if f.watchErr != nil {
		return nil, f.watchErr
	}
	f.notices = &fakeWatch{queue: make(chan any, 16), ready: make(chan struct{}, 1), closed: make(chan struct{}), asleep: f.asleep}
	return f.notices, nil
}

func (w *fakeWatch) send(notices ...kernelNotice) { w.put(notices) }

func (w *fakeWatch) fail(err error) { w.put(err) }

func (w *fakeWatch) put(next any) {
	w.queue <- next
	select {
	case w.ready <- struct{}{}:
	default:
	}
}

func (w *fakeWatch) close() { close(w.closed) }

func (w *fakeWatch) wait() error {
	for w.asleep || len(w.queue) == 0 {
		select {
		case <-w.ready:
		case <-w.closed:
			return errWatchClosed
		}
	}
	return nil
}

func (w *fakeWatch) receive() ([]kernelNotice, error) {
	select {
	case <-w.closed:
		return nil, errWatchClosed
	case next := <-w.queue:
		if err, failed := next.(error); failed {
			return nil, err
		}
		return next.([]kernelNotice), nil
	default:
	}
	if w.endless {
		return nil, nil
	}
	return nil, errWatchDrained
}

// suspect and compare are what the watcher does with a notification.
func suspect(r *RIB, notice kernelNotice) (lost, linkLost bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.suspectLocked([]kernelNotice{notice})
}

func compare(r *RIB, linkLost bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	r.compareNowLocked(linkLost)
}

// watched is a RIB with one installed route of BGP and its feed, read up to
// the end of the snapshot.
func watched(t *testing.T) (*fakeNetlink, *fakeClock, *RIB, *testFeed) {
	t.Helper()
	nl, clk := &fakeNetlink{}, &fakeClock{}
	r, err := newRIB(configOf(BGP), nl, clk)
	require.NoError(t, err)
	require.NoError(t, r.Start())
	t.Cleanup(r.Close)
	require.NoError(t, r.Register(BGP))
	require.NoError(t, r.EndOfSync(BGP))
	_, err = r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	feed := watchFeed(t, r, BGP)
	require.True(t, feed.route().Installed)
	feed.snapshotEnd()
	return nl, clk, r, feed
}

func bgpNotice(deleted bool, protocol int) kernelNotice {
	return kernelNotice{deleted: deleted, key: kernelKey{RouteKey: destKey(), metric: 20}, protocol: protocol}
}

func TestWatch_FindsALostRoute(t *testing.T) {
	const static = unix.RTPROT_STATIC
	for name, tc := range map[string]struct {
		left []netlink.Route
		tell func(*fakeWatch)
	}{
		"deleted by hand": {nil, func(w *fakeWatch) { w.send(bgpNotice(true, protocolBGP)) }},
		// Another program's replace gives no message of the deletion.
		"replaced by another program": {
			[]netlink.Route{inKernel(dest, "192.0.2.7", static, 20)},
			func(w *fakeWatch) { w.send(bgpNotice(false, static)) },
		},
		"lost notifications": {nil, func(w *fakeWatch) { w.fail(unix.ENOBUFS) }},
	} {
		t.Run(name, func(t *testing.T) {
			nl, _, _, feed := watched(t)
			nl.routes = tc.left
			tc.tell(nl.notices)
			st := feed.route()
			assert.False(t, st.Installed)
			assert.Equal(t, reasonLost, st.Reason)
		})
	}
}

// TestWatch_ANoticeIsNotProof: rib's own writes give notifications too, and
// one of a deletion can arrive after the route is back.
func TestWatch_ANoticeIsNotProof(t *testing.T) {
	_, _, r, _ := watched(t)
	for name, tc := range map[string]struct {
		notice         kernelNotice
		lost, linkLost bool
	}{
		"own write":                {bgpNotice(false, protocolBGP), false, false},
		"another program's delete": {bgpNotice(true, unix.RTPROT_STATIC), false, false},
		"a route rib does not hold": {
			kernelNotice{deleted: true, protocol: protocolBGP, key: kernelKey{RouteKey: destKey(), metric: 200}}, false, false,
		},
		"own delete":  {bgpNotice(true, protocolBGP), true, false},
		"a lost link": {kernelNotice{linkLost: true}, true, true},
	} {
		lost, linkLost := suspect(r, tc.notice)
		assert.Equal(t, tc.lost, lost, name)
		assert.Equal(t, tc.linkLost, linkLost, name)
	}

	compare(r, false)
	list, err := r.ListRoutes()
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.True(t, list[0].Installed, "a route the kernel has was given up")

	require.NoError(t, r.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil))
	lost, linkLost := suspect(r, kernelNotice{linkLost: true})
	assert.False(t, lost || linkLost, "a link cannot take a route while rib has none")
}

// TestWatch_ReadsTheKernelAgain: a comparison that could not read the kernel
// is made again, and the feed names the route then.
func TestWatch_ReadsTheKernelAgain(t *testing.T) {
	nl, clk, r, feed := watched(t)
	r.mu.Lock()
	nl.routes, nl.listErr = nil, errors.New("no memory")
	r.mu.Unlock()
	compare(r, false)
	list, err := r.ListRoutes()
	require.NoError(t, err)
	require.True(t, list[0].Installed)
	require.Equal(t, clk.at+retryInterval, clk.due)

	r.mu.Lock()
	nl.listErr = nil
	r.mu.Unlock()
	clk.advanceTo(clk.at + retryInterval)
	assert.Equal(t, reasonLost, feed.route().Reason)
}

func TestWatch_StartAndClose(t *testing.T) {
	refused := errors.New("no buffer space")
	r, err := newRIB(configOf(BGP), &fakeNetlink{watchErr: refused}, &fakeClock{})
	require.NoError(t, err)
	var failed *ErrKernel
	require.ErrorAs(t, r.Start(), &failed)
	assert.Equal(t, "watch", failed.Operation)
	require.ErrorIs(t, r.Start(), refused)
	require.ErrorIs(t, r.Register(BGP), ErrNotStarted)

	// A start that fails later leaves no watch open.
	nl := &fakeNetlink{listErr: refused}
	r, err = newRIB(configOf(BGP), nl, &fakeClock{})
	require.NoError(t, err)
	require.ErrorIs(t, r.Start(), refused)
	assert.NotPanics(t, func() { <-nl.notices.closed })

	// Close waits for the watcher, and a comparison after it does nothing.
	r = started(t, &fakeNetlink{}, BGP)
	r.Close()
	compare(r, true)
	assert.False(t, r.uncompared)
	r.Close()
}

// message is one netlink message as the kernel sends it.
func message(kind uint16, header nl.NetlinkRequestData, attrs ...nl.NetlinkRequestData) []byte {
	req := &nl.NetlinkRequest{NlMsghdr: unix.NlMsghdr{Len: unix.SizeofNlMsghdr, Type: kind}}
	req.AddData(header)
	for _, attr := range attrs {
		req.AddData(attr)
	}
	return req.Serialize()
}

func routeHeader(family, length, table, protocol uint8) *nl.RtMsg {
	return &nl.RtMsg{RtMsg: unix.RtMsg{Family: family, Dst_len: length, Table: table, Protocol: protocol}}
}

func number(n uint32) []byte { return nl.Uint32Attr(n) }

func TestWatch_ReadsNotifications(t *testing.T) {
	down, up := nl.NewIfInfomsg(unix.AF_UNSPEC), nl.NewIfInfomsg(unix.AF_UNSPEC)
	up.Flags = unix.IFF_UP
	v4 := netip.MustParsePrefix("10.1.0.0/16")
	v6 := netip.MustParsePrefix("2001:db8::/32")
	at := func(table int, prefix netip.Prefix, metric int) kernelKey {
		return kernelKey{RouteKey: RouteKey{Table: table, Prefix: prefix}, metric: metric}
	}
	for name, tc := range map[string]struct {
		msg  []byte
		want []kernelNotice
	}{
		"link deleted":    {message(unix.RTM_DELLINK, down), []kernelNotice{{linkLost: true}}},
		"link down":       {message(unix.RTM_NEWLINK, down), []kernelNotice{{linkLost: true}}},
		"link up":         {message(unix.RTM_NEWLINK, up), nil},
		"address deleted": {message(unix.RTM_DELADDR, nl.NewIfAddrmsg(unix.AF_INET)), []kernelNotice{{linkLost: true}}},
		"another message": {message(unix.RTM_NEWNEIGH, down), nil},
		"IPv4 route deleted": {
			message(unix.RTM_DELROUTE, routeHeader(unix.AF_INET, 16, unix.RT_TABLE_MAIN, protocolBGP),
				nl.NewRtAttr(unix.RTA_DST, v4.Addr().AsSlice()), nl.NewRtAttr(unix.RTA_PRIORITY, number(20))),
			[]kernelNotice{{deleted: true, key: at(MainTable, v4, 20), protocol: protocolBGP}},
		},
		// A table above 255 is only in its attribute.
		"IPv6 route in a high table": {
			message(unix.RTM_NEWROUTE, routeHeader(unix.AF_INET6, 32, unix.RT_TABLE_COMPAT, protocolTunnels),
				nl.NewRtAttr(unix.RTA_DST, v6.Addr().AsSlice()), nl.NewRtAttr(unix.RTA_TABLE, number(1000)),
				nl.NewRtAttr(unix.RTA_PRIORITY, number(1))),
			[]kernelNotice{{key: at(1000, v6, 1), protocol: protocolTunnels}},
		},
		// A default route has no destination attribute.
		"IPv4 default route": {
			message(unix.RTM_DELROUTE, routeHeader(unix.AF_INET, 0, unix.RT_TABLE_MAIN, protocolBGP)),
			[]kernelNotice{{deleted: true, key: at(MainTable, netip.MustParsePrefix("0.0.0.0/0"), 0), protocol: protocolBGP}},
		},
		"another family": {message(unix.RTM_DELROUTE, routeHeader(unix.AF_MPLS, 20, 0, 0)), nil},
	} {
		got, err := noticesOf(tc.msg)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}

	// One that cannot be read may be the loss of a route: an error, which
	// leads to a comparison.
	header := routeHeader(unix.AF_INET, 16, unix.RT_TABLE_MAIN, protocolBGP)
	cut := message(unix.RTM_DELROUTE, header, nl.NewRtAttr(unix.RTA_PRIORITY, number(1)))
	// The length the attribute claims is more than there is.
	cut[unix.SizeofNlMsghdr+unix.SizeofRtMsg] = 0xff
	for name, msg := range map[string][]byte{
		"a cut datagram":        message(unix.RTM_DELROUTE, header)[:20],
		"a cut attribute":       cut,
		"a short link":          message(unix.RTM_NEWLINK, nl.NewRtAttr(unix.RTA_DST, nil)),
		"a short route":         message(unix.RTM_DELROUTE, nl.NewRtAttr(unix.RTA_DST, nil)),
		"a destination of IPv6": message(unix.RTM_DELROUTE, header, nl.NewRtAttr(unix.RTA_DST, v6.Addr().AsSlice())),
		"a metric of one byte":  message(unix.RTM_DELROUTE, header, nl.NewRtAttr(unix.RTA_PRIORITY, []byte{1})),
	} {
		_, err := noticesOf(msg)
		assert.Error(t, err, name)
	}
}

// TestWatch_KernelSocket subscribes to this host's own notifications, which
// takes no privilege.
func TestWatch_KernelSocket(t *testing.T) {
	watch, err := kernelHandle{}.watch()
	require.NoError(t, err)
	// Other programs may change routes meanwhile; the queue still empties.
	for err == nil {
		_, err = watch.receive()
	}
	require.ErrorIs(t, err, errWatchDrained)

	ended := make(chan error, 1)
	go func() {
		var err error
		for err == nil {
			if err = watch.wait(); err == nil {
				_, _ = watch.receive()
			}
		}
		ended <- err
	}()
	watch.close()
	require.ErrorIs(t, <-ended, errWatchClosed)
	_, err = watch.receive()
	require.ErrorIs(t, err, errWatchClosed)
}

// waitingConn closes waiting once a call of Read has found nothing. That call
// keeps the read lock of the descriptor until there is something to read.
type waitingConn struct {
	syscall.RawConn
	waiting chan struct{}
	once    sync.Once
}

func (c *waitingConn) Read(done func(fd uintptr) bool) error {
	return c.RawConn.Read(func(fd uintptr) bool {
		if done(fd) {
			return true
		}
		c.once.Do(func() { close(c.waiting) })
		return false
	})
}

// waitOnKernel opens the kernel's notifications, makes them silent and returns
// once a goroutine waits for one. What its wait returns is on the channel.
func waitOnKernel(t *testing.T) (*notificationSocket, <-chan error) {
	t.Helper()
	watch, err := kernelHandle{}.watch()
	require.NoError(t, err)
	t.Cleanup(watch.close)
	socket := watch.(*notificationSocket)
	// Without its groups, no change another program makes ends the wait.
	require.NoError(t, socket.conn.Control(func(fd uintptr) {
		for _, group := range []int{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE} {
			assert.NoError(t, unix.SetsockoptInt(int(fd), unix.SOL_NETLINK, unix.NETLINK_DROP_MEMBERSHIP, group))
		}
	}))
	for err == nil {
		_, err = socket.receive()
	}
	require.ErrorIs(t, err, errWatchDrained)

	conn := &waitingConn{RawConn: socket.conn, waiting: make(chan struct{})}
	socket.conn = conn
	ended := make(chan error, 1)
	go func() { ended <- socket.wait() }()
	<-conn.waiting
	return socket, ended
}

// TestWatch_KernelSocketReceivesWhileAnotherWaits: a registration empties the
// queue under RIB.mu while the watcher waits for the next notification.
func TestWatch_KernelSocketReceivesWhileAnotherWaits(t *testing.T) {
	socket, _ := waitOnKernel(t)
	answer := make(chan error, 1)
	go func() {
		_, err := socket.receive()
		answer <- err
	}()
	select {
	case err := <-answer:
		require.ErrorIs(t, err, errWatchDrained)
	case <-time.After(time.Minute):
		t.Fatal("receive waits for the kernel's next notification")
	}
}

func TestWatch_KernelSocketClosesWhileAnotherWaits(t *testing.T) {
	socket, ended := waitOnKernel(t)
	// A receive that the close meets ends like one after it.
	received := make(chan error, 1)
	go func() {
		err := errWatchDrained
		for err == nil || errors.Is(err, errWatchDrained) {
			_, err = socket.receive()
		}
		received <- err
	}()
	socket.close()
	require.ErrorIs(t, <-ended, errWatchClosed)
	require.ErrorIs(t, <-received, errWatchClosed)
	_, err := socket.receive()
	require.ErrorIs(t, err, errWatchClosed)
}
