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
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

// tuple is the addresses and ports of a packet.
type tuple struct {
	src, dst netip.AddrPort
}

func (tp tuple) reversed() tuple { return tuple{src: tp.dst, dst: tp.src} }

func (tp tuple) String() string { return fmt.Sprintf("%s>%s", tp.src, tp.dst) }

// conn is a tracked connection: orig is the first packet as it came, reply
// is a packet of the other direction before it is translated back.
type conn struct {
	orig, reply tuple
	seenReply   bool
	nat         []string // "snat", "dnat"
}

// packet is a packet in the pipeline with its conntrack metadata.
type packet struct {
	tuple
	state  []string
	zone   uint16
	ctOrig tuple
}

// datapath runs packets of one VRF and protocol through built rules and
// groups with a model of Open vSwitch conntrack.
type datapath struct {
	t      *testing.T
	cfg    Config
	proto  Protocol
	rules  []zoneflows.FlowRule
	groups map[uint32]*openflow.GroupMod
	conns  map[uint16][]*conn

	// bucket picks the bucket of a select group.
	bucket int

	// natOnNew is whether a lookup with a bare nat translates a packet of
	// a committed connection no reply was seen of. The userspace datapath
	// does; the kernel leaves it for the committing action to do.
	natOnNew bool
}

func newDatapath(t *testing.T, cfg Config, proto Protocol) *datapath {
	return &datapath{
		t: t, cfg: cfg, proto: proto,
		groups: map[uint32]*openflow.GroupMod{}, conns: map[uint16][]*conn{},
	}
}

// install adds the flows and groups of a service. Two services may share a
// flow, but not a match with different actions: a switch keeps only one.
func (d *datapath) install(rules []zoneflows.FlowRule, groups []*openflow.GroupMod) {
	d.t.Helper()
	requireInstallable(d.t, rules)
	for _, r := range rules {
		if !slices.Contains(d.rules, r) {
			d.rules = append(d.rules, r)
		}
	}
	requireNoConflicts(d.t, d.rules)
	for _, g := range groups {
		require.NotContains(d.t, d.groups, g.GroupID)
		d.groups[g.GroupID] = g
	}
}

// send runs a packet from the start and returns it as it reaches the next
// table, or false when it is dropped.
func (d *datapath) send(tp tuple) (tuple, bool) {
	d.t.Helper()
	pkt := &packet{tuple: tp}
	table := int(d.cfg.Tables.Dispatch)
	for range 16 {
		if table == int(d.cfg.Tables.Next) {
			return pkt.tuple, true
		}
		var best *zoneflows.FlowRule
		for i := range d.rules {
			r := &d.rules[i]
			if r.Table != table || best != nil && r.Priority < best.Priority || !d.matches(pkt, r.Match) {
				continue
			}
			require.False(d.t, best != nil && r.Priority == best.Priority, "ambiguous for %s: %+v and %+v", pkt, best, r)
			best = r
		}
		require.NotNil(d.t, best, "table %d has no flow for %s", table, pkt)
		if table = d.apply(pkt, best.Actions); table < 0 {
			return tuple{}, false
		}
	}
	require.Fail(d.t, "packet loops", "%s", pkt)
	return tuple{}, false
}

func (d *datapath) matches(pkt *packet, match string) bool {
	for _, term := range strings.Split(match, ",") {
		key, value, _ := strings.Cut(term, "=")
		ok := false
		switch key {
		case "reg5":
			ok = value == strconv.Itoa(int(testVRF.Number))
		case "dl_type":
			ok = value == familyOf(pkt.src.Addr()).ethType
		case "nw_proto":
			ok = value == strconv.Itoa(int(ipProtocols[d.proto]))
		case "nw_src", "ipv6_src":
			ok = value == pkt.src.Addr().String()
		case "nw_dst", "ipv6_dst":
			ok = value == pkt.dst.Addr().String()
		case "tp_src":
			ok = value == strconv.Itoa(int(pkt.src.Port()))
		case "tp_dst":
			ok = value == strconv.Itoa(int(pkt.dst.Port()))
		case "ct_zone":
			ok = value == strconv.Itoa(int(pkt.zone))
		case "ct_nw_dst", "ct_ipv6_dst":
			ok = pkt.ctOrig.dst.IsValid() && value == pkt.ctOrig.dst.Addr().String()
		case "ct_state":
			ok = true
			for value != "" {
				ok = ok && slices.Contains(pkt.state, value[1:4]) == (value[0] == '+')
				// dnat and snat are the four-letter flags.
				value = strings.TrimLeft(value[4:], "t")
			}
		default:
			require.Fail(d.t, "unknown match", "%s", term)
		}
		if !ok {
			return false
		}
	}
	return true
}

// apply runs the actions of a flow and returns the next table, or -1.
func (d *datapath) apply(pkt *packet, actions string) int {
	d.t.Helper()
	name, arg, _ := strings.Cut(actions, ":")
	switch {
	case actions == "drop":
		return -1
	case name == "goto_table":
		table, err := strconv.Atoi(arg)
		require.NoError(d.t, err)
		return table
	case name == "group":
		id, err := strconv.ParseUint(arg, 10, 32)
		require.NoError(d.t, err)
		group := d.groups[uint32(id)]
		require.NotNil(d.t, group, actions)
		ct := group.Buckets[d.bucket%len(group.Buckets)].Actions[0].(*openflow.ActionCT)
		nat := ct.Actions[0].(*openflow.ActionNAT)
		return d.track(pkt, true, ct.Zone, int(ct.RecircTable), nat)
	case strings.HasPrefix(actions, "ct("):
		var commit bool
		var zone, table int
		var nat *openflow.ActionNAT
		inner := strings.TrimSuffix(strings.TrimPrefix(actions, "ct("), ")")
		for _, term := range strings.Split(inner, ",") {
			key, value, _ := strings.Cut(term, "=")
			var err error
			switch key {
			case "commit":
				commit = true
			case "zone":
				zone, err = strconv.Atoi(value)
			case "table":
				table, err = strconv.Atoi(value)
			case "nat":
				nat = &openflow.ActionNAT{}
			case "nat(src":
				first, last, ok := strings.Cut(strings.TrimSuffix(value, ")"), "-")
				require.True(d.t, ok, actions)
				low := netip.MustParseAddrPort(first)
				high, perr := strconv.ParseUint(last, 10, 16)
				require.NoError(d.t, perr)
				nat = openflow.NewActionNATSrc(low.Addr(), netip.Addr{}, low.Port(), uint16(high))
			default:
				require.Fail(d.t, "unknown ct argument", "%s", term)
			}
			require.NoError(d.t, err, term)
		}
		return d.track(pkt, commit, uint16(zone), table, nat)
	}
	require.Fail(d.t, "unknown action", "%s", actions)
	return -1
}

// track is the ct action: it looks the packet up in the zone, commits it if
// asked, translates it and records its conntrack metadata.
func (d *datapath) track(pkt *packet, commit bool, zone uint16, table int, nat *openflow.ActionNAT) int {
	found, isReply := d.lookup(zone, pkt.tuple)
	pkt.zone = zone
	pkt.state = []string{"trk"}
	switch {
	case isReply:
		found.seenReply = true
		pkt.state = append(pkt.state, "est", "rpl")
	case found != nil && found.seenReply:
		pkt.state = append(pkt.state, "est")
	default:
		pkt.state = append(pkt.state, "new")
	}
	if found == nil && commit {
		found = d.commit(zone, pkt.tuple, nat)
	}
	pkt.ctOrig = pkt.tuple
	if found == nil {
		return table
	}
	pkt.ctOrig = found.orig
	for _, flag := range found.nat {
		pkt.state = append(pkt.state, flag[:3])
	}
	switch {
	case nat == nil:
	case isReply:
		pkt.tuple = found.orig.reversed()
	case found.seenReply || commit || d.natOnNew:
		pkt.tuple = found.reply.reversed()
	}
	return table
}

func (d *datapath) lookup(zone uint16, tp tuple) (*conn, bool) {
	for _, c := range d.conns[zone] {
		if c.orig == tp {
			return c, false
		}
		if c.reply == tp {
			return c, true
		}
	}
	return nil, false
}

// commit creates the connection. Its reply must be told from every other of
// the zone, so a clash moves the source port, as the kernel does.
func (d *datapath) commit(zone uint16, tp tuple, nat *openflow.ActionNAT) *conn {
	d.t.Helper()
	c := &conn{orig: tp}
	low, high := uint16(1024), uint16(65535)
	to := tp
	switch {
	case nat.Flags&openflow.NXNATFDst != 0:
		c.nat = []string{"dnat"}
		to.dst = netip.AddrPortFrom(nat.AddrMin, nat.ProtoMin)
	case nat.Flags&openflow.NXNATFSrc != 0:
		c.nat = []string{"snat"}
		low, high = nat.ProtoMin, nat.ProtoMax
		to.src = netip.AddrPortFrom(nat.AddrMin, min(max(tp.src.Port(), low), high))
	}
	for port := int(low); ; port++ {
		if used, _ := d.lookup(zone, to.reversed()); used == nil {
			break
		}
		require.LessOrEqual(d.t, port, int(high), "no free source port")
		to.src = netip.AddrPortFrom(to.src.Addr(), uint16(port))
	}
	c.reply = to.reversed()
	d.conns[zone] = append(d.conns[zone], c)
	return c
}

// mustSend is send for a packet that must not be dropped.
func (d *datapath) mustSend(src, dst string) tuple {
	d.t.Helper()
	tp := tuple{src: netip.MustParseAddrPort(src), dst: netip.MustParseAddrPort(dst)}
	got, ok := d.send(tp)
	require.True(d.t, ok, "%s is dropped", tp)
	return got
}

// eachNATBehaviour runs a test with both ways a datapath can translate a
// connection no reply was seen of.
func eachNATBehaviour(t *testing.T, test func(t *testing.T, natOnNew bool)) {
	for name, natOnNew := range map[string]bool{"kernel": false, "userspace": true} {
		t.Run(name, func(t *testing.T) { test(t, natOnNew) })
	}
}

// TestDatapath_RetriedRequestReachesEndpoint sends a request again before
// any reply was seen: the first answer was lost.
func TestDatapath_RetriedRequestReachesEndpoint(t *testing.T) {
	eachNATBehaviour(t, func(t *testing.T, natOnNew bool) {
		cfg := testConfig()
		rules, groups, err := Rules(cfg, testVRF, testService(), testGroup)
		require.NoError(t, err)
		d := newDatapath(t, cfg, ProtocolTCP)
		d.natOnNew = natOnNew
		d.install(rules, groups)

		const client, vip = "203.0.113.5:40000", "198.51.100.10:80"
		first := d.mustSend(client, vip)
		assert.Equal(t, "203.0.113.5:40000>192.0.2.11:8080", first.String())
		// A bucket chosen now would be another one; the connection keeps its own.
		d.bucket = 1
		assert.Equal(t, first, d.mustSend(client, vip))

		reply := d.mustSend(first.dst.String(), first.src.String())
		assert.Equal(t, vip+">"+client, reply.String())
		assert.Equal(t, first, d.mustSend(client, vip))
	})
}

// addressPlan is the addresses of two services with the same endpoints.
type addressPlan struct {
	vips      [2]string
	endpoints [2]string
	client    string
}

var addressPlans = map[string]addressPlan{
	"IPv4": {
		vips:      [2]string{"198.51.100.10", "198.51.100.20"},
		endpoints: [2]string{"192.0.2.11", "192.0.2.12"},
		client:    "203.0.113.5",
	},
	"IPv6": {
		vips:      [2]string{"2001:db8::10", "2001:db8::20"},
		endpoints: [2]string{"2001:db8:1::11", "2001:db8:1::12"},
		client:    "2001:db8:2::5",
	},
}

// services returns the two services: ports 80 and 8443 on the same
// target ports.
func (p addressPlan) services() [2]Service {
	var services [2]Service
	for i, vip := range p.vips {
		services[i] = Service{
			Key: Key{Tenant: "acme", Namespace: "shop", Name: fmt.Sprintf("web-%d", i)}, Kind: KindCluster,
			Address: netip.MustParseAddr(vip),
			Ports: []Port{
				{Name: "http", Protocol: ProtocolTCP, Port: 80, TargetPort: 8080},
				{Name: "https", Protocol: ProtocolTCP, Port: 8443, TargetPort: 9443},
			},
		}
		for _, endpoint := range p.endpoints {
			services[i].Endpoints = append(services[i].Endpoints, Endpoint{Address: netip.MustParseAddr(endpoint)})
		}
	}
	return services
}

// at writes an address and port.
func at(addr string, port int) string {
	return netip.AddrPortFrom(netip.MustParseAddr(addr), uint16(port)).String()
}

// eachSharedDatapath runs a test on a datapath with both services of each
// address plan installed.
func eachSharedDatapath(t *testing.T, test func(t *testing.T, d *datapath, p addressPlan)) {
	for name, p := range addressPlans {
		t.Run(name, func(t *testing.T) {
			eachNATBehaviour(t, func(t *testing.T, natOnNew bool) {
				d := newDatapath(t, testConfig(), ProtocolTCP)
				d.natOnNew = natOnNew
				for i, svc := range p.services() {
					rules, groups, err := Rules(d.cfg, testVRF, svc, testGroup+uint32(i)*16)
					require.NoError(t, err)
					d.install(rules, groups)
				}
				test(t, d, p)
			})
		})
	}
}

// TestDatapath_SharedEndpointKeepsServiceAddress connects one client port to
// two services that have the same endpoints: each answer must come from the
// address the client asked.
func TestDatapath_SharedEndpointKeepsServiceAddress(t *testing.T) {
	eachSharedDatapath(t, func(t *testing.T, d *datapath, p addressPlan) {
		client := at(p.client, 40000)
		var got [2]tuple
		for i, vip := range p.vips {
			got[i] = d.mustSend(client, at(vip, 80))
			assert.Equal(t, at(p.endpoints[0], 8080), got[i].dst.String())
		}
		for i, vip := range p.vips {
			reply := d.mustSend(got[i].dst.String(), got[i].src.String())
			assert.Equal(t, at(vip, 80)+">"+client, reply.String())
		}
	})
}

// TestDatapath_SelfConnectionKeepsServiceAddress has an endpoint connect to
// itself through two services: it must see each service as its peer.
func TestDatapath_SelfConnectionKeepsServiceAddress(t *testing.T) {
	eachSharedDatapath(t, func(t *testing.T, d *datapath, p addressPlan) {
		client := at(p.endpoints[0], 40000)
		var got [2]tuple
		for i, vip := range p.vips {
			got[i] = d.mustSend(client, at(vip, 80))
			assert.Equal(t, at(p.endpoints[0], 8080), got[i].dst.String())
			assert.Equal(t, vip, got[i].src.Addr().String())
		}
		for i, vip := range p.vips {
			// The second round is of an established connection.
			for range 2 {
				reply := d.mustSend(got[i].dst.String(), got[i].src.String())
				assert.Equal(t, at(vip, 80)+">"+client, reply.String())
				assert.Equal(t, got[i], d.mustSend(client, at(vip, 80)))
			}
		}
	})
}

// TestDatapath_RequestFromListeningPort has an endpoint open a connection to
// its own service from the port it listens on. It looks like its answer to
// itself, but is a request, and must be balanced like any other.
func TestDatapath_RequestFromListeningPort(t *testing.T) {
	eachSharedDatapath(t, func(t *testing.T, d *datapath, p addressPlan) {
		// The endpoint is connected to itself already, so the hairpin zone
		// has a connection of the same endpoint and port.
		self := d.mustSend(at(p.endpoints[0], 40000), at(p.vips[0], 80))

		for bucket, endpoint := range p.endpoints {
			d.bucket = bucket
			// Each round has its own service, as one port can open one
			// connection to one address.
			vip := at(p.vips[bucket], 80)
			client := at(p.endpoints[0], 8080)
			got := d.mustSend(client, vip)
			assert.Equal(t, at(endpoint, 8080), got.dst.String())
			assert.Equal(t, got, d.mustSend(client, vip), "sent again")
			reply := d.mustSend(got.dst.String(), got.src.String())
			assert.Equal(t, vip+">"+client, reply.String())
			assert.Equal(t, got, d.mustSend(client, vip), "established")
		}

		reply := d.mustSend(self.dst.String(), self.src.String())
		assert.Equal(t, at(p.vips[0], 80)+">"+at(p.endpoints[0], 40000), reply.String())

		// Nothing was committed for this one and no port of the service is
		// addressed: it leaves as it came.
		stray := d.mustSend(at(p.endpoints[0], 8080), at(p.vips[0], 9999))
		assert.Equal(t, at(p.endpoints[0], 8080)+">"+at(p.vips[0], 9999), stray.String())
	})
}

// TestDatapath_SelfConnectionFromServicePort has an endpoint connect to
// itself from a port that is also a port of the service: the answer must not
// be taken for a request to that port.
func TestDatapath_SelfConnectionFromServicePort(t *testing.T) {
	eachSharedDatapath(t, func(t *testing.T, d *datapath, p addressPlan) {
		client, vip := at(p.endpoints[0], 8443), at(p.vips[0], 80)
		got := d.mustSend(client, vip)
		assert.Equal(t, p.vips[0], got.src.Addr().String())
		assert.NotEqual(t, uint16(8443), got.src.Port())
		reply := d.mustSend(got.dst.String(), got.src.String())
		assert.Equal(t, vip+">"+client, reply.String())
	})
}
