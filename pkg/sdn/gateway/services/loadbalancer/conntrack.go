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

package loadbalancer

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// ErrNilConntrack is returned when Deps lacks the conntrack table.
var ErrNilConntrack = errors.New("loadbalancer: conntrack table is nil")

// ErrUnboundedEntryMatch is returned for an EntryMatch without a zone, a
// protocol or an original destination: it would select connections that are
// not the caller's.
var ErrUnboundedEntryMatch = errors.New("loadbalancer: conntrack entry match must name a zone, a protocol and an original destination")

// Conntrack removes entries from the connection tracking table the datapath
// uses.
type Conntrack interface {
	// DeleteEntries removes every entry that one of the matches selects. The
	// destinations of all matches are of one IP version. That nothing matches
	// is no error, so a call that failed can be repeated.
	DeleteEntries(ctx context.Context, matches []EntryMatch) error
}

// EntryMatch selects conntrack entries. An entry has to meet every field
// that is set; Zone, Protocol and OrigDst are required.
type EntryMatch struct {
	// Zone is the conntrack zone.
	Zone uint16

	// Protocol is the IP protocol number.
	Protocol uint8

	// OrigDst is the destination of the connection's first packet, before
	// any translation.
	OrigDst netip.AddrPort

	// ReplySrc is the source of the replies: the destination after
	// destination NAT. The zero value is any.
	ReplySrc netip.AddrPort

	// ReplyDst is the destination address of the replies: the source after
	// source NAT. The zero value is any.
	ReplyDst netip.Addr
}

// validate refuses a match that is not bound to one service.
func (m EntryMatch) validate() error {
	if m.Zone == 0 || m.Protocol == 0 || !m.OrigDst.IsValid() || m.OrigDst.Port() == 0 {
		return ErrUnboundedEntryMatch
	}
	return nil
}

// MatchConntrackFlow reports whether the match selects the entry. It
// implements netlink.CustomConntrackFilter.
func (m EntryMatch) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if flow.Zone != m.Zone || flow.Forward.Protocol != m.Protocol {
		return false
	}
	if tupleEnd(flow.Forward.DstIP, flow.Forward.DstPort) != m.OrigDst {
		return false
	}
	if m.ReplySrc.IsValid() && tupleEnd(flow.Reverse.SrcIP, flow.Reverse.SrcPort) != m.ReplySrc {
		return false
	}
	return !m.ReplyDst.IsValid() || tupleEnd(flow.Reverse.DstIP, 0).Addr() == m.ReplyDst
}

// tupleEnd is one end of a conntrack tuple. An address that is none gives
// the zero Addr, which equals no address of a match.
func tupleEnd(ip net.IP, port uint16) netip.AddrPort {
	addr, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(addr.Unmap(), port)
}

// maxConntrackDumps bounds how often DeleteEntries reads the table when it
// changes under the read.
const maxConntrackDumps = 5

// kernelConntrack is the connection tracking table of the kernel, in the
// network namespace of the process.
type kernelConntrack struct {
	// deleteFilters is netlink.ConntrackDeleteFilters, or a test's.
	deleteFilters func(netlink.ConntrackTableType, netlink.InetFamily, ...netlink.CustomConntrackFilter) (uint, error)
}

// NewKernelConntrack returns the kernel's connection tracking table, which
// the Open vSwitch kernel datapath uses. The process needs CAP_NET_ADMIN.
func NewKernelConntrack() Conntrack {
	return &kernelConntrack{deleteFilters: netlink.ConntrackDeleteFilters}
}

// DeleteEntries implements Conntrack. It reads the table of the IP version
// once for all matches, and again when the kernel says that the table changed
// under the read, which may have hidden an entry.
func (k *kernelConntrack) DeleteEntries(ctx context.Context, matches []EntryMatch) error {
	if len(matches) == 0 {
		return nil
	}
	filters := make([]netlink.CustomConntrackFilter, 0, len(matches))
	for _, match := range matches {
		if err := match.validate(); err != nil {
			return err
		}
		filters = append(filters, match)
	}
	family := netlink.InetFamily(netlink.FAMILY_V4)
	if matches[0].OrigDst.Addr().Is6() {
		family = netlink.InetFamily(netlink.FAMILY_V6)
	}
	var err error
	for range maxConntrackDumps {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if _, err = k.deleteFilters(netlink.ConntrackTable, family, filters...); !errors.Is(err, netlink.ErrDumpInterrupted) {
			return err
		}
	}
	return err
}

// vipEntries selects every connection of the VIP key: in the connection zone
// those opened to it, and in the hairpin zone the source NAT of those that
// went to one of the given backends. An entry of the hairpin zone does not
// name the VIP's port, but a backend's address and port serve one VIP of a
// protocol only.
func (s *Service) vipEntries(key vipKey, backends []netip.AddrPort) []EntryMatch {
	matches := []EntryMatch{{
		Zone:     s.connectionZone,
		Protocol: ipProtocols[key.proto],
		OrigDst:  netip.AddrPortFrom(key.addr, key.port),
	}}
	for _, backend := range backends {
		matches = append(matches, s.hairpinEntries(key, backend))
	}
	return matches
}

// backendEntries selects the connections of the VIP key that were translated
// to one of the given backends, in both zones.
func (s *Service) backendEntries(key vipKey, backends []netip.AddrPort) []EntryMatch {
	matches := make([]EntryMatch, 0, 2*len(backends))
	for _, backend := range backends {
		matches = append(matches, EntryMatch{
			Zone:     s.connectionZone,
			Protocol: ipProtocols[key.proto],
			OrigDst:  netip.AddrPortFrom(key.addr, key.port),
			ReplySrc: backend,
		}, s.hairpinEntries(key, backend))
	}
	return matches
}

// hairpinEntries selects the source NAT of the connections of the VIP key to
// a backend.
func (s *Service) hairpinEntries(key vipKey, backend netip.AddrPort) EntryMatch {
	return EntryMatch{
		Zone:     s.hairpinZone,
		Protocol: ipProtocols[key.proto],
		OrigDst:  backend,
		ReplyDst: key.addr,
	}
}
