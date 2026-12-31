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

package servicevip

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

// Priorities in the Dispatch table. The tracked ones take a packet the
// service's conntrack zone has already tracked, so they outrank the lookup
// that sends it there.
const (
	// prioTracked takes new and established connections of the service.
	prioTracked = 400

	// prioTrackedDNAT takes a new packet that lookup already translated:
	// a request sent again before any reply. It no longer has the service
	// address prioTracked matches on.
	prioTrackedDNAT = 395

	// prioTrackedMiss drops every other packet the zone tracked: it is
	// neither balanced nor sent through the lookup again.
	prioTrackedMiss = 390

	// prioLookup sends a packet for the service through conntrack, or
	// drops it when the service has no endpoint.
	prioLookup = 200

	// prioHairpinReply takes a packet an endpoint sends to the service
	// address from its target port. It is below the lookup: one sent to a
	// service port is a request, as no hairpin reply is sent to one.
	prioHairpinReply = 150

	// prioReply sends an endpoint's packet through conntrack. It is below
	// the lookup, so an endpoint can be a client of another service.
	prioReply = 100
)

// Priorities in the Hairpin and Reply tables.
const (
	// prioHairpin takes a request an endpoint was balanced to itself, and
	// a packet the hairpin zone was asked about.
	prioHairpin = 200

	// prioPass hands a packet to the next table unchanged.
	prioPass = 100
)

// The source ports a hairpin connection can get.
const (
	minSourcePort = 1024
	maxSourcePort = 65535
)

// ipProtocols are the IP protocol numbers of the supported protocols.
var ipProtocols = map[Protocol]uint8{
	ProtocolTCP: 6,
	ProtocolUDP: 17,
}

// family is how an address family is written in flows.
type family struct {
	ethType  string
	srcMatch string
	dstMatch string

	// origDstMatch is the destination a connection was opened to, before
	// conntrack translated it.
	origDstMatch string
}

var (
	ipv4 = family{
		ethType: "0x0800", srcMatch: "nw_src", dstMatch: "nw_dst",
		origDstMatch: "ct_nw_dst",
	}
	ipv6 = family{
		ethType: "0x86dd", srcMatch: "ipv6_src", dstMatch: "ipv6_dst",
		origDstMatch: "ct_ipv6_dst",
	}
)

// familyOf returns the family of an unmapped address.
func familyOf(addr netip.Addr) family {
	if addr.Is4() {
		return ipv4
	}
	return ipv6
}

// Rules builds the flows and select groups of one service in one VRF. It
// reads only its arguments and changes nothing. The caller sets the cookie.
//
// A new connection to the service address is looked up in the VRF's
// conntrack zone and balanced by the port's select group, which commits it
// there with a destination NAT to an endpoint. Later packets, and the replies
// on their way back, are translated by the same zone. A connection balanced back to
// the endpoint that opened it also gets the service address as its source,
// or the endpoint would answer itself directly and drop the answer. The
// VRF's hairpin zone holds that second translation, so an answer is told
// from a new request by a committed connection. The source port it gets is
// never a port of the service: a packet to one of those is always a request.
//
// Port i of the service uses group ID groupID+i, so the caller reserves
// len(svc.Ports) IDs. An endpoint's replies are found by its address and
// target port alone, so services of a VRF that share an endpoint and a
// target port share those flows: the caller installs a flow two services
// return once, and removes it with the last of them.
//
// A service with no endpoint gets a drop per port and no group. A headless
// service gets nothing. A service with more endpoints than one group message
// holds (1023 IPv4, 818 IPv6) is refused whole with ErrTooManyEndpoints.
func Rules(cfg Config, vrf VRF, svc Service, groupID uint32) ([]zoneflows.FlowRule, []*openflow.GroupMod, error) {
	switch svc.Kind {
	case KindCluster:
	case KindHeadless:
		return nil, nil, nil
	default:
		return nil, nil, fmt.Errorf("%w: %q", ErrKind, svc.Kind)
	}

	if vrf.Zone == 0 || vrf.HairpinZone == 0 || vrf.Zone == vrf.HairpinZone {
		return nil, nil, fmt.Errorf("%w: %d and %d of VRF %d", ErrZone, vrf.Zone, vrf.HairpinZone, vrf.Number)
	}
	b := builder{cfg: cfg, zone: vrf.Zone, hairpinZone: vrf.HairpinZone, vip: svc.Address.Unmap()}
	if !b.vip.IsValid() {
		return nil, nil, fmt.Errorf("%w: service %s/%s/%s",
			ErrNoAddress, svc.Key.Tenant, svc.Key.Namespace, svc.Key.Name)
	}
	b.fam = familyOf(b.vip)
	if cfg.VRFMatch != nil {
		b.vrf = cfg.VRFMatch(vrf.Number)
	}
	if b.vrf == "" {
		return nil, nil, fmt.Errorf("%w: %d", ErrUnknownVRF, vrf.Number)
	}
	for _, port := range svc.Ports {
		if _, ok := ipProtocols[port.Protocol]; !ok {
			return nil, nil, fmt.Errorf("%w: %q of port %q", ErrProtocol, port.Protocol, port.Name)
		}
	}
	endpoints, err := b.endpointAddresses(svc.Endpoints)
	if err != nil {
		return nil, nil, err
	}

	if len(endpoints) == 0 {
		for _, port := range svc.Ports {
			b.add(cfg.Tables.Dispatch, prioLookup, b.serviceMatch(port), "drop")
		}
		return b.rules, nil, nil
	}

	b.addZoneRules()
	groups := make([]*openflow.GroupMod, 0, len(svc.Ports))
	for i, port := range svc.Ports {
		id := groupID + uint32(i)
		b.addPortRules(port, id)
		first, last, err := freeSourcePorts(svc.Ports, port.Protocol)
		if err != nil {
			return nil, nil, err
		}
		masquerade := fmt.Sprintf("ct(commit,table=%d,zone=%d,nat(src=%s-%d))",
			cfg.Tables.Next, b.hairpinZone, netip.AddrPortFrom(b.vip, first), last)
		for _, endpoint := range endpoints {
			b.addEndpointRules(port, endpoint, masquerade)
		}
		group := b.group(port, id, endpoints)
		if _, err := group.MarshalBinary(); errors.Is(err, openflow.ErrMessageTooLong) {
			return nil, nil, fmt.Errorf("%w: port %q has %d: %w", ErrTooManyEndpoints, port.Name, len(endpoints), err)
		} else if err != nil {
			return nil, nil, fmt.Errorf("servicevip: group of port %q: %w", port.Name, err)
		}
		groups = append(groups, group)
	}
	return b.rules, groups, nil
}

// builder collects the flows of one service.
type builder struct {
	cfg         Config
	zone        uint16
	hairpinZone uint16
	vip         netip.Addr
	fam         family
	vrf         string
	rules       []zoneflows.FlowRule
}

// endpointAddresses returns the endpoints' addresses in address order, so
// that one set of endpoints always gives the same flows and buckets.
func (b *builder) endpointAddresses(endpoints []Endpoint) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(endpoints))
	for _, endpoint := range endpoints {
		addr := endpoint.Address.Unmap()
		if !addr.IsValid() || addr.Is4() != b.vip.Is4() {
			return nil, fmt.Errorf("%w: instance %q has %q, service address %s",
				ErrNoAddress, endpoint.Instance, endpoint.Address, b.vip)
		}
		addrs = append(addrs, addr)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return addrs, nil
}

// add appends a flow once: ports that share a target port share the flows
// of their endpoints.
func (b *builder) add(table uint8, priority int, match, actions string) {
	rule := zoneflows.FlowRule{Table: int(table), Priority: priority, Match: match, Actions: actions}
	if !slices.Contains(b.rules, rule) {
		b.rules = append(b.rules, rule)
	}
}

// protoMatch is the match of the VRF, the family and the port's protocol.
func (b *builder) protoMatch(port Port) string {
	return fmt.Sprintf("%s,%s", b.vrf, b.transport(port))
}

// transport is the match of the family and the port's protocol.
func (b *builder) transport(port Port) string {
	return fmt.Sprintf("dl_type=%s,nw_proto=%d", b.fam.ethType, ipProtocols[port.Protocol])
}

// serviceMatch is the match of a packet sent to a port of the service.
func (b *builder) serviceMatch(port Port) string {
	return fmt.Sprintf("%s,%s=%s,tp_dst=%d", b.protoMatch(port), b.fam.dstMatch, b.vip, port.Port)
}

// zoneMatch is the match of a packet the service's zone has tracked.
func (b *builder) zoneMatch() string {
	return fmt.Sprintf("%s,ct_zone=%d", b.vrf, b.zone)
}

// lookup is the action that tracks a packet in a zone, applies the
// translation of its connection and continues in table.
func lookup(zone uint16, table uint8) string {
	return fmt.Sprintf("ct(table=%d,zone=%d,nat)", table, zone)
}

// freeSourcePorts returns the largest range of source ports with no service
// port of the protocol in it. A NAT action takes one range only.
func freeSourcePorts(ports []Port, protocol Protocol) (first, last uint16, err error) {
	used := []int{maxSourcePort + 1}
	for _, port := range ports {
		if port.Protocol == protocol {
			used = append(used, int(port.Port))
		}
	}
	slices.Sort(used)
	start, size, next := 0, 0, minSourcePort
	for _, port := range used {
		if port-next > size {
			start, size = next, port-next
		}
		next = max(next, port+1)
	}
	if size == 0 {
		return 0, 0, fmt.Errorf("%w: %s", ErrNoSourcePort, protocol)
	}
	return uint16(start), uint16(start + size - 1), nil
}

// addZoneRules adds the flows that depend on the zones and, for the hairpin
// lookup, on the IP family alone.
func (b *builder) addZoneRules() {
	tables := b.cfg.Tables
	next := fmt.Sprintf("goto_table:%d", tables.Next)
	hairpin := fmt.Sprintf("goto_table:%d", tables.Hairpin)
	b.add(tables.Dispatch, prioTracked, b.zoneMatch()+",ct_state=+est+trk", hairpin)
	b.add(tables.Dispatch, prioTrackedDNAT, b.zoneMatch()+",ct_state=+new+trk+dnat", hairpin)
	b.add(tables.Dispatch, prioTrackedMiss, b.zoneMatch()+",ct_state=+trk", "drop")
	b.add(tables.Hairpin, prioPass, b.zoneMatch(), next)
	// Every conntrack state passes: a packet that is no reply of the
	// service is the endpoint's own traffic, left untranslated.
	b.add(tables.Reply, prioPass, b.zoneMatch(), next)
	// After the hairpin zone a reply is from the endpoint to itself again,
	// and the service's zone does the rest. A packet that is no reply is
	// unchanged, and is treated as any other the endpoint sends.
	// The match names the family because the switch refuses a ct action on a
	// packet that is not known to be IP.
	b.add(tables.Reply, prioHairpin,
		fmt.Sprintf("%s,ct_zone=%d,dl_type=%s", b.vrf, b.hairpinZone, b.fam.ethType),
		lookup(b.zone, tables.Reply))
}

// addPortRules adds the lookup and the balancing of one service port.
func (b *builder) addPortRules(port Port, groupID uint32) {
	table := b.cfg.Tables.Dispatch
	match := b.serviceMatch(port)
	b.add(table, prioLookup, match, lookup(b.zone, table))
	b.add(table, prioTracked, fmt.Sprintf("ct_zone=%d,ct_state=+new+trk,%s", b.zone, match),
		fmt.Sprintf("group:%d", groupID))
}

// addEndpointRules adds the reply and hairpin flows of one endpoint.
// masquerade is the action that gives a hairpin request the service address
// as its source.
func (b *builder) addEndpointRules(port Port, endpoint netip.Addr, masquerade string) {
	tables := b.cfg.Tables
	source := fmt.Sprintf("%s,%s=%s", b.protoMatch(port), b.fam.srcMatch, endpoint)
	b.add(tables.Dispatch, prioReply,
		fmt.Sprintf("%s,tp_src=%d", source, port.TargetPort),
		lookup(b.zone, tables.Reply))
	b.add(tables.Dispatch, prioHairpinReply,
		fmt.Sprintf("%s,%s=%s,tp_src=%d", source, b.fam.dstMatch, b.vip, port.TargetPort),
		lookup(b.hairpinZone, tables.Reply))
	b.add(tables.Hairpin, prioHairpin,
		// Services can share the endpoint, so the match has the address the
		// connection was opened to. That field needs a valid ct_state.
		fmt.Sprintf("%s,ct_state=-inv+trk,%s,%s=%s,%s=%s,%s=%s,tp_dst=%d", b.zoneMatch(), b.transport(port),
			b.fam.srcMatch, endpoint, b.fam.dstMatch, endpoint, b.fam.origDstMatch, b.vip, port.TargetPort),
		masquerade)
}

// group is the select group of one port: one bucket per endpoint, each
// committing the connection with a destination NAT to the endpoint.
func (b *builder) group(port Port, id uint32, endpoints []netip.Addr) *openflow.GroupMod {
	group := openflow.NewGroupMod(openflow.OFPGCAdd, openflow.OFPGTSelect, id)
	for _, endpoint := range endpoints {
		group.AddBucket(1, openflow.NewActionCT(openflow.NXCTFCommit, b.zone, b.cfg.Tables.Hairpin,
			openflow.NewActionNATDst(endpoint, port.TargetPort)))
	}
	return group
}
