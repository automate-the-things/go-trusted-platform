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
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The kernel's notifications tell rib when to look, never what it finds: they
// arrive late, rib's own writes are among them, and some losses have none. A
// deleted link, for one, takes its IPv4 routes without a message for each. So
// a notification that could mean the loss of a route rib installed leads to a
// comparison of what rib installed with what the kernel holds.

// flushWait is the time after which the kernel's routes are compared once
// more when a link or an address went: the kernel sends that notification
// before it removes the routes.
const flushWait = time.Second

// receiveBufferSize holds the largest notification of a route.
const receiveBufferSize = 64 << 10

// reasonLost is why a route rib had installed is no longer installed.
const reasonLost = "the kernel no longer has the route"

var (
	errWatchClosed  = errors.New("rib: the kernel's notifications are closed")
	errWatchDrained = errors.New("rib: no notification is waiting")
)

// kernelNotice is what rib reads from one notification.
type kernelNotice struct {
	// linkLost: a link or an address went, with any number of routes. Of the
	// other fields only link and source are set.
	linkLost bool
	// link is the index of that link, 0 if the notification does not say.
	link int
	// source is the address that went.
	source netip.Addr
	// deleted tells a deleted route from an added or a replaced one.
	deleted  bool
	key      kernelKey
	protocol int
}

// kernelWatch is a subscription to the kernel's notifications.
type kernelWatch interface {
	// receive returns the next notifications. With nothing there it waits,
	// or returns errWatchDrained if wait is false. After close it returns
	// errWatchClosed; every other error means that notifications are lost.
	receive(wait bool) ([]kernelNotice, error)
	close()
}

// kernelHandle is the kernel itself.
type kernelHandle struct{ *netlink.Handle }

// watch subscribes in the network namespace of the calling thread, the one
// the handle was opened in.
func (kernelHandle) watch() (kernelWatch, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "rib-notifications")
	groups := uint32(0)
	for _, group := range []uint{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE} {
		groups |= 1 << (group - 1)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return &notificationSocket{file: file, conn: conn, buf: make([]byte, receiveBufferSize)}, nil
}

type notificationSocket struct {
	file *os.File
	conn syscall.RawConn
	buf  []byte
}

func (s *notificationSocket) close() { _ = s.file.Close() }

func (s *notificationSocket) receive(wait bool) ([]kernelNotice, error) {
	var (
		n       int
		from    unix.Sockaddr
		recvErr error
	)
	if err := s.conn.Read(func(fd uintptr) bool {
		n, from, recvErr = unix.Recvfrom(int(fd), s.buf, unix.MSG_TRUNC)
		return !wait || !errors.Is(recvErr, unix.EAGAIN)
	}); err != nil {
		// Without a read deadline, only a closed file ends the wait.
		return nil, errWatchClosed
	}
	switch {
	case errors.Is(recvErr, unix.EAGAIN):
		return nil, errWatchDrained
	case recvErr != nil:
		return nil, recvErr
	case n > len(s.buf):
		return nil, fmt.Errorf("a notification of %d bytes is cut off", n)
	}
	if sender, ok := from.(*unix.SockaddrNetlink); !ok || sender.Pid != 0 {
		// Not the kernel's.
		return nil, nil
	}
	return noticesOf(s.buf[:n])
}

// noticesOf reads the notifications in one datagram and leaves out those that
// say nothing about a route or its link.
func noticesOf(datagram []byte) ([]kernelNotice, error) {
	msgs, err := syscall.ParseNetlinkMessage(datagram)
	if err != nil {
		return nil, fmt.Errorf("notification: %w", err)
	}
	var out []kernelNotice
	for i := range msgs {
		notice, relevant, err := noticeOf(&msgs[i])
		if err != nil {
			return nil, err
		}
		if relevant {
			out = append(out, notice)
		}
	}
	return out, nil
}

func noticeOf(msg *syscall.NetlinkMessage) (notice kernelNotice, relevant bool, err error) {
	switch msg.Header.Type {
	case unix.RTM_DELLINK:
		notice = kernelNotice{linkLost: true}
		if len(msg.Data) >= unix.SizeofIfInfomsg {
			notice.link = int(nl.DeserializeIfInfomsg(msg.Data).Index)
		}
		return notice, true, nil
	case unix.RTM_DELADDR:
		return addressNoticeOf(msg), true, nil
	case unix.RTM_NEWLINK:
		if len(msg.Data) < unix.SizeofIfInfomsg {
			return kernelNotice{}, false, errors.New("notification: a short link message")
		}
		info := nl.DeserializeIfInfomsg(msg.Data)
		if info.Flags&unix.IFF_UP != 0 {
			return kernelNotice{}, false, nil
		}
		return kernelNotice{linkLost: true, link: int(info.Index)}, true, nil
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		return routeNoticeOf(msg)
	default:
		return kernelNotice{}, false, nil
	}
}

// addressNoticeOf names the link and the address, or neither if the message
// cannot be read.
func addressNoticeOf(msg *syscall.NetlinkMessage) kernelNotice {
	unknown := kernelNotice{linkLost: true}
	if len(msg.Data) < unix.SizeofIfAddrmsg {
		return unknown
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(msg)
	if err != nil {
		return unknown
	}
	notice := kernelNotice{linkLost: true, link: int(nl.DeserializeIfAddrmsg(msg.Data).Index)}
	for _, attr := range attrs {
		if attr.Attr.Type == unix.IFA_LOCAL {
			source, ok := netip.AddrFromSlice(attr.Value)
			if !ok {
				return unknown
			}
			notice.source = source
		}
	}
	return notice
}

func routeNoticeOf(msg *syscall.NetlinkMessage) (notice kernelNotice, relevant bool, err error) {
	if len(msg.Data) < unix.SizeofRtMsg {
		return kernelNotice{}, false, errors.New("notification: a short route message")
	}
	header := nl.DeserializeRtMsg(msg.Data)
	var addr netip.Addr
	switch header.Family {
	case unix.AF_INET:
		addr = netip.IPv4Unspecified()
	case unix.AF_INET6:
		addr = netip.IPv6Unspecified()
	default:
		return kernelNotice{}, false, nil
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(msg)
	if err != nil {
		return kernelNotice{}, false, fmt.Errorf("notification: route attributes: %w", err)
	}
	key := kernelKey{RouteKey: RouteKey{Table: int(header.Table)}}
	for _, attr := range attrs {
		switch attr.Attr.Type {
		case unix.RTA_DST:
			dst, ok := netip.AddrFromSlice(attr.Value)
			if !ok || dst.BitLen() != addr.BitLen() {
				return kernelNotice{}, false, errors.New("notification: a route destination of another family")
			}
			addr = dst
		case unix.RTA_TABLE, unix.RTA_PRIORITY:
			if len(attr.Value) != 4 {
				return kernelNotice{}, false, errors.New("notification: a route number that is not 4 bytes")
			}
			number := int(nl.NativeEndian().Uint32(attr.Value))
			if attr.Attr.Type == unix.RTA_TABLE {
				key.Table = number
			} else {
				key.metric = number
			}
		}
	}
	key.Prefix = netip.PrefixFrom(addr, int(header.Dst_len))
	return kernelNotice{
		deleted: msg.Header.Type == unix.RTM_DELROUTE, key: key, protocol: int(header.Protocol),
	}, true, nil
}

// watchKernel compares after every notification that could mean a lost route,
// until the watch is closed. It first reads what is waiting, so one comparison
// serves a burst. After lost notifications that is also what makes it whole:
// the kernel says once that it dropped some, and drops more without a word
// until the queue is empty.
func (r *RIB) watchKernel(watch kernelWatch) {
	compare, linkLost := false, false
	for {
		notices, err := watch.receive(!compare)
		switch {
		case errors.Is(err, errWatchClosed):
			return
		case errors.Is(err, errWatchDrained):
			r.compare(linkLost)
			compare, linkLost = false, false
		case err != nil:
			r.logger.Warn("rib: kernel notifications lost, comparing the routes", slog.Any("error", err))
			r.witnessGap()
			compare, linkLost = true, true
		default:
			r.witness(notices)
			if !linkLost {
				// With linkLost set, the comparison to come covers the rest.
				lost, link := r.suspect(notices)
				compare, linkLost = compare || lost, link
			}
		}
	}
}

// suspect reports whether a route rib installed may be gone, and whether a
// link or an address may have taken it.
func (r *RIB) suspect(notices []kernelNotice) (lost, linkLost bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range notices {
		if n.linkLost {
			if len(r.installed) > 0 {
				return true, true
			}
			continue
		}
		p, ok := r.installed[n.key.RouteKey][n.key.metric]
		// A replace by another program deletes without a message.
		if ok && n.deleted == (n.protocol == p.protocol()) {
			lost = true
		}
	}
	return lost, false
}

// compare finds the installed routes the kernel no longer has. A link that
// went gives a second comparison after flushWait.
func (r *RIB) compare(linkLost bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishLocked()
	if !r.started {
		return
	}
	// A second comparison that is still to come stays due.
	r.compareAgain = r.compareAgain || linkLost || r.uncompared
	r.uncompared, r.compareAt = true, r.clock.now()
	r.settleLocked()
}

// compareDueLocked runs the comparison that is due. It reports false if the
// kernel could not be read.
func (r *RIB) compareDueLocked(now time.Duration) bool {
	if !r.uncompared || now < r.compareAt {
		return true
	}
	if err := r.compareLocked(); err != nil {
		r.logger.Error("rib: routes not compared with the kernel's, trying again", slog.Any("error", err))
		return false
	}
	r.uncompared, r.compareAgain = r.compareAgain, false
	r.compareAt = now + flushWait
	return true
}

// compareLocked drops the installed routes the kernel no longer has. The next
// best route of the prefix takes the place of a lost one.
func (r *RIB) compareLocked() error {
	kernel := &kernelView{rib: r}
	if err := kernel.read(); err != nil {
		return err
	}
	var touched []RouteKey
	for key, held := range r.installed {
		before := len(held)
		for metric, p := range held {
			if kernel.holds(kernelKey{RouteKey: key, metric: metric}, p) {
				continue
			}
			delete(held, metric)
			if e, ok := r.routes[key][p]; ok && p.distance(e.route.Internal) == metric {
				e.lost, e.reason = true, reasonLost
			}
			r.logger.Warn("rib: the kernel lost a route", slog.String("producer", string(p)),
				slog.String("prefix", key.Prefix.String()), slog.Int("table", key.Table))
		}
		if len(held) != before {
			r.changedLocked(key)
			touched = append(touched, key)
		}
	}
	for _, key := range touched {
		if err := r.reconcileLocked(key, kernel); err != nil {
			r.logger.Error("rib: routes behind a lost one not removed", slog.String("prefix", key.Prefix.String()),
				slog.Int("table", key.Table), slog.Any("error", err))
		}
	}
	return nil
}
