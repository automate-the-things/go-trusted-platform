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

// Package loadbalancer implements the OVS-native L4 load balancer gateway
// service. VIP traffic is diverted from the conntrack gate (table 20) into
// the load balancer dispatch table (table 26), where new connections are
// spread across an OpenFlow select group whose buckets DNAT to the healthy
// backends via ct(commit,zone=Z,nat(dst=...),table=28). Table 28 also
// source-NATs a connection to the VIP, in a second (hairpin) zone, when the
// client is on a hairpin prefix. A backend's replies are steered by their
// source address:port back through ct(nat) in the hairpin zone and then in
// the connection zone (table 29), which reverses both translations, so the
// client hears from the VIP it addressed. An ICMP error about a connection
// takes the same zones and is translated with it (icmp.go). The two zones
// serve every VIP. Selection is hash-based (OVS dp_hash) and per-connection
// sticky through conntrack. See docs/gateway/engineering.md ("The load
// balancer datapath") for the table design.
package loadbalancer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/modes"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

// Flow cookie identifying load-balancer-owned flows. The high 32 bits are
// the owner prefix used with CookieMask for bulk deletion, following the
// firewall (0xF1BE0001) and NAT (0xF1BE0002) conventions. The low 32 bits
// carry the flow generation each Start stamps (ovs.NewGenerationCookie).
const (
	// CookieLoadBalancer tags every flow installed by the Service.
	CookieLoadBalancer uint64 = 0xF1BE000300000000

	// CookieMask selects the owner prefix of CookieLoadBalancer.
	CookieMask = ovs.OwnerCookieMask
)

// Table-10 gate priority. The firewall gate uses priority 2 and the NAT
// gate priority 1; the load balancer claims priority 3 so all three gates
// remain distinct flows in OVS and tear down independently (identical
// match+priority would make OFPFC_ADD replace a sibling's gate).
const lbGatePriority = 3

// Load balancer pipeline priorities.
const (
	// prioLBDivert diverts VIP traffic in table 20 into the load balancer
	// conntrack zone. It outranks the NAT DNAT divert (200) so a VIP takes
	// precedence over an overlapping DNAT binding.
	prioLBDivert = 250

	// prioLBInvalid drops invalid tracked connections in table 26.
	prioLBInvalid = 400

	// prioLBEstRel fast-paths established/related connections in table 26
	// (NAT is applied by the bare nat argument on the table 20 divert).
	prioLBEstRel = 300

	// prioLBDispatch sends new connections to the VIP's select group.
	prioLBDispatch = 200

	// prioLBMissT26 drops table 26 misses: VIP traffic must never leak
	// unbalanced past the dispatch table.
	prioLBMissT26 = 0

	// prioLBReplyDivert steers a backend's packets (by source address and
	// port) through the hairpin and connection zones in table 20 so a
	// reply is reverse-translated. It outranks the VIP divert so a packet
	// that matches both is classified as a reply.
	prioLBReplyDivert = 260

	// prioLBHairpin source-NATs a connection from a hairpin prefix to the
	// VIP in table 28.
	prioLBHairpin = 200

	// prioLBMissHairpin continues every other connection to table 30.
	prioLBMissHairpin = 0

	// prioLBReplyUnDNAT takes a backend reply, back from the hairpin zone,
	// through ct(nat) in the connection zone, in table 29: one flow per
	// backend. It matches ct_zone, so a packet already back from the
	// connection zone falls through to the verdicts below.
	prioLBReplyUnDNAT = 200

	// prioLBReplyEst forwards a reply of a VIP connection in table 29.
	prioLBReplyEst = 100

	// prioLBReplyMiss hands every other backend-sourced packet back to the
	// table 20 conntrack gate.
	prioLBReplyMiss = 0
)

// The reply mark is register 1 bit 0. The table 20 reply divert sets it
// before the conntrack lookup and only matches packets that do not carry
// it, so a backend packet that is not part of a VIP connection — the
// backend's own traffic from its service port — can be resubmitted to
// table 20 and pass through the firewall and NAT gates exactly as if the
// load balancer were not there. The NAT service owns register 0.
const (
	replyMarkClear = "reg1=0/0x1"
	replyMarkSet   = "load:1->NXM_NX_REG1[0]"
)

// The upper half of register 1 names the VIP of a request. The table 20
// request divert puts the VIP's mark there, and the table 28 hairpin flows
// match it: after the DNAT the packet's destination is the backend, and the
// conntrack zone is the same for every VIP.
const (
	// vipMarkField is the register range that holds the mark.
	vipMarkField = "NXM_NX_REG1[16..31]"

	// vipMarkShift is the position of the mark in register 1.
	vipMarkShift = 16

	// vipMarkMask selects the mark in a match on register 1.
	vipMarkMask uint32 = 0xFFFF0000
)

// vipMark returns the mark of the VIP that owns groupID: the low half of the
// ID. The high half is GroupIDBase for every VIP and groupIDFor gives no ID
// out twice, so two installed VIPs never share a mark.
func vipMark(groupID uint32) uint32 {
	return groupID &^ GroupIDMask
}

// AllocatorOwnerLB is the ct.ZoneAllocator owner name of the load balancer's
// conntrack zones. It holds exactly two, for any number of VIPs.
const AllocatorOwnerLB = "lb"

const (
	// connectionZoneKey is the AllocatorOwnerLB key of the conntrack zone
	// that holds the connections of every VIP.
	connectionZoneKey = "connections"

	// hairpinZoneKey is the AllocatorOwnerLB key of the conntrack zone that
	// holds the source NAT of the hairpin connections of every VIP.
	hairpinZoneKey = "hairpin"
)

// zoneKeys are the AllocatorOwnerLB keys the service uses.
var zoneKeys = []string{hairpinZoneKey, connectionZoneKey}

// OpenFlow group ID range owned by the load balancer. Group IDs carry no
// cookie, so the service claims a dedicated range ("LB" = 0x4C42) and
// derives IDs deterministically from the VIP key; Start reconciles the
// range against the configured VIPs via GetGroupDesc.
const (
	// GroupIDBase is the first group ID in the load balancer range.
	GroupIDBase uint32 = 0x4C420000

	// GroupIDMask selects the load balancer range prefix.
	GroupIDMask uint32 = 0xFFFF0000
)

// groupIDSpace is the number of IDs in the load balancer group range.
const groupIDSpace = 1 << 16

// Deps carries the load balancer service dependencies.
type Deps struct {
	// Controller installs flows (the shared policy flow path).
	Controller policy.FlowController

	// OVS provides cookie-scoped and strict flow deletion.
	OVS ovs.ClientInterface

	// Groups programs OpenFlow select groups.
	Groups ovs.GroupClient

	// Conntrack removes the connections of a VIP or a backend that is gone.
	Conntrack Conntrack

	// Config is the load balancer configuration.
	Config Config

	// Allocator hands out conntrack zone IDs.
	Allocator *ct.ZoneAllocator

	// Logger receives service lifecycle logs. Defaults to slog.Default.
	Logger *slog.Logger
}

// validate checks that every required dependency is present.
func (d *Deps) validate() error {
	if d.Controller == nil {
		return ErrNilController
	}
	if d.OVS == nil {
		return ErrNilOVSClient
	}
	if d.Groups == nil {
		return ErrNilGroupClient
	}
	if d.Conntrack == nil {
		return ErrNilConntrack
	}
	if d.Allocator == nil {
		return ErrNilAllocator
	}
	return d.Config.Validate()
}

// vipState is the installed state of one VIP.
type vipState struct {
	vip     VIP
	groupID uint32
	healthy map[netip.AddrPort]bool
	flows   []zoneflows.FlowRule

	// retired are the backends that no longer serve the VIP and whose
	// conntrack entries are not removed yet, and staleFlows the flows that
	// go before them. Both are empty unless a removal is running or failed.
	retired    []netip.AddrPort
	staleFlows []zoneflows.FlowRule

	// removing says that the removal of the whole VIP has begun. Such a VIP
	// has no backend but retired ones, and only its removal is left to do.
	removing bool
}

// removalPending reports whether a removal has steps left.
func (s *vipState) removalPending() bool {
	return s.removing || len(s.retired) > 0 || len(s.staleFlows) > 0
}

// retire takes every backend that is not in keep out of the VIP's healthy
// set and notes it for the removal of its entries; a retired backend that is
// in keep serves the VIP again.
func (s *vipState) retire(keep map[netip.AddrPort]bool) {
	retired := slices.DeleteFunc(s.retired, func(backend netip.AddrPort) bool {
		_, kept := keep[backend]
		return kept
	})
	for backend := range s.healthy {
		if _, kept := keep[backend]; !kept {
			retired = append(retired, backend)
		}
	}
	slices.SortFunc(retired, netip.AddrPort.Compare)
	s.retired = retired
	s.healthy = keep
}

// healthyBackends returns the backends currently marked healthy.
func (s *vipState) healthyBackends() []Backend {
	out := make([]Backend, 0, len(s.vip.Backends))
	for _, b := range s.vip.Backends {
		if s.healthy[b.addrPort()] {
			out = append(out, b)
		}
	}
	return out
}

// Service is the OVS-native L4 load balancer. Start installs the dispatch
// pipeline (tables 20/26), one select group per VIP, and the table 10 gate,
// then begins health probing; Stop removes the gate first and then every
// load-balancer-owned flow and group.
type Service struct {
	deps   Deps
	cfg    Config
	cookie string
	prober *prober

	mu             sync.Mutex
	active         bool
	vips           map[vipKey]*vipState
	connectionZone uint16
	hairpinZone    uint16
	lastReconcile  time.Time

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New creates a load balancer Service, validating every dependency.
func New(deps Deps) (*Service, error) {
	if err := deps.validate(); err != nil {
		return nil, err
	}
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	cfg := deps.Config.withDefaults()
	s := &Service{
		deps:   deps,
		cfg:    cfg,
		cookie: fmt.Sprintf("0x%x", CookieLoadBalancer),
		vips:   make(map[vipKey]*vipState),
	}
	s.prober = newProber(proberConfig{
		Interval: cfg.HealthCheckInterval,
		Timeout:  cfg.HealthCheckTimeout,
		Rise:     cfg.Rise,
		Fall:     cfg.Fall,
		Logger:   deps.Logger,
	}, s.probeTargets, s.applyProbeResult)
	return s, nil
}

// stamp sets the load balancer cookie on every rule and returns the slice.
func (s *Service) stamp(rules []zoneflows.FlowRule) []zoneflows.FlowRule {
	for i := range rules {
		rules[i].Cookie = s.cookie
	}
	return rules
}

// gateRule is the table 10 flow diverting traffic into the conntrack gate
// (table 20).
func (s *Service) gateRule() zoneflows.FlowRule {
	return zoneflows.FlowRule{
		Table:    int(modes.TableVXLANDecap),
		Priority: lbGatePriority,
		Actions:  fmt.Sprintf("goto_table:%d", modes.TableCTGate),
		Cookie:   s.cookie,
	}
}

// baseRules returns the table 26 conntrack verdicts, the table 28 miss, the
// table 29 reply verdicts and the ICMP error flows. Non-VIP traffic that the
// gate admitted to table 20 continues to table 30 through the pipeline's own
// table-20 miss, which no service installs (#614).
func (s *Service) baseRules() []zoneflows.FlowRule {
	resubmitToGate := fmt.Sprintf("resubmit(,%d)", modes.TableCTGate)
	rules := []zoneflows.FlowRule{
		{
			Table:    int(modes.TableLoadBalancer),
			Priority: prioLBInvalid,
			Match:    "ct_state=+inv+trk",
			Actions:  "drop",
		},
		{
			// Established and related request packets pass the hairpin
			// stage too: a hairpin connection's source NAT is applied per
			// packet, not only at commit.
			Table:    int(modes.TableLoadBalancer),
			Priority: prioLBEstRel,
			Match:    "ct_state=+est+trk",
			Actions:  fmt.Sprintf("goto_table:%d", modes.TableLBHairpin),
		},
		{
			Table:    int(modes.TableLoadBalancer),
			Priority: prioLBEstRel,
			Match:    "ct_state=+rel+trk",
			Actions:  fmt.Sprintf("goto_table:%d", modes.TableLBHairpin),
		},
		{
			Table:    int(modes.TableLoadBalancer),
			Priority: prioLBMissT26,
			Actions:  "drop",
		},
		{
			Table:    int(modes.TableLBHairpin),
			Priority: prioLBMissHairpin,
			Actions:  fmt.Sprintf("goto_table:%d", modes.TableMACLearning),
		},
		{
			// A reply of a committed VIP connection: both translations
			// have been reversed.
			Table:    int(modes.TableLBReply),
			Priority: prioLBReplyEst,
			Match:    "ct_state=+est+rpl+trk",
			Actions:  fmt.Sprintf("goto_table:%d", modes.TableMACLearning),
		},
		{
			// Anything else from a backend's address:port — its own
			// traffic, not a VIP reply — goes back to the gate, marked so
			// the reply divert does not take it again.
			Table:    int(modes.TableLBReply),
			Priority: prioLBReplyMiss,
			Actions:  resubmitToGate,
		},
	}
	return s.stamp(append(rules, s.icmpErrorRules()...))
}

// vipFlowRules builds every flow one VIP owns:
//
//   - table 20: the request divert into the connection zone, which also
//     puts the VIP's mark into register 1;
//   - table 26: the dispatch of new connections to the select group;
//   - table 28: per hairpin prefix, the source NAT to the VIP in the
//     hairpin zone (committed on the first packet, applied to the rest);
//   - table 20: per backend, the reply divert matching the backend's
//     source address:port, through ct(nat) in the hairpin zone, which
//     reverses a hairpin connection's source NAT;
//   - table 29: per backend, for a packet back from the hairpin zone,
//     ct(nat) in the connection zone, which reverses the DNAT so the
//     reply's source is the VIP;
//   - table 29: for IPv4, the drop of an ICMP error sent to the VIP's address
//     about no known connection, which VIPs on one address share.
//
// The hairpin flows match the mark: after the DNAT the packet's destination
// is the backend, so the mark is what still says which VIP it is for. Both
// zones are shared by every VIP. A connection's request names the VIP and
// its port, and its reply the backend's address and port, which belong to
// one VIP only, so the connections of two VIPs stay apart.
func (s *Service) vipFlowRules(vip VIP, groupID uint32) []zoneflows.FlowRule {
	proto := ipProtocols[vip.Protocol]
	family := familyOf(vip.Address)
	match := fmt.Sprintf("dl_type=%s,nw_proto=%d,%s=%s,tp_dst=%d",
		family.ethType, proto, family.destination, vip.Address, vip.Port)
	rules := []zoneflows.FlowRule{
		{
			Table:    int(modes.TableCTGate),
			Priority: prioLBDivert,
			Match:    match,
			Actions: fmt.Sprintf("load:0x%x->%s,ct(table=%d,zone=%d,nat)",
				vipMark(groupID), vipMarkField, modes.TableLoadBalancer, s.connectionZone),
		},
		{
			Table:    int(modes.TableLoadBalancer),
			Priority: prioLBDispatch,
			Match:    "ct_state=+new+trk," + match,
			Actions:  fmt.Sprintf("group:%d", groupID),
		},
	}
	for _, prefix := range s.cfg.HairpinPrefixes {
		if familyOf(prefix.Addr()) != family {
			continue
		}
		source := fmt.Sprintf("reg1=0x%x/0x%x,dl_type=%s,%s=%s",
			vipMark(groupID)<<vipMarkShift, vipMarkMask, family.ethType, family.source, prefix.Masked())
		rules = append(rules,
			zoneflows.FlowRule{
				Table:    int(modes.TableLBHairpin),
				Priority: prioLBHairpin,
				Match:    "ct_state=+new+trk," + source,
				Actions: fmt.Sprintf("ct(commit,zone=%d,nat(src=%s),table=%d)",
					s.hairpinZone, natAddress(vip.Address), modes.TableMACLearning),
			},
			zoneflows.FlowRule{
				Table:    int(modes.TableLBHairpin),
				Priority: prioLBHairpin,
				Match:    "ct_state=+est+trk," + source,
				Actions:  fmt.Sprintf("ct(zone=%d,nat,table=%d)", s.hairpinZone, modes.TableMACLearning),
			},
		)
	}
	for _, b := range vip.Backends {
		source := fmt.Sprintf("dl_type=%s,nw_proto=%d,%s=%s,tp_src=%d",
			family.ethType, proto, family.source, b.Address, b.Port)
		rules = append(rules,
			zoneflows.FlowRule{
				Table:    int(modes.TableCTGate),
				Priority: prioLBReplyDivert,
				Match:    replyMarkClear + "," + source,
				Actions: fmt.Sprintf("%s,ct(table=%d,zone=%d,nat)",
					replyMarkSet, modes.TableLBReply, s.hairpinZone),
			},
			zoneflows.FlowRule{
				Table:    int(modes.TableLBReply),
				Priority: prioLBReplyUnDNAT,
				Match:    fmt.Sprintf("ct_zone=%d,%s", s.hairpinZone, source),
				Actions:  fmt.Sprintf("ct(table=%d,zone=%d,nat)", modes.TableLBReply, s.connectionZone),
			},
		)
	}
	// The ICMP error flows are for IPv4.
	if family == familyIPv4 {
		rules = append(rules, s.icmpErrorDropRule(vip.Address))
	}
	return s.stamp(rules)
}

// groupMod builds the select group for a VIP from its healthy backends.
// Each bucket commits the connection into the connection zone, DNATs
// to the backend, and recirculates into the hairpin stage (table 28) —
// ct(commit,zone=Z,nat(dst=B:P),table=28). Zero healthy backends produce a
// bucketless group: new connections are dropped (fail closed) while
// established connections continue through conntrack.
func (s *Service) groupMod(state *vipState) *openflow.GroupMod {
	g := openflow.NewGroupMod(openflow.OFPGCAdd, openflow.OFPGTSelect, state.groupID)
	for _, b := range state.healthyBackends() {
		g.AddBucket(b.weight(), openflow.NewActionCT(
			openflow.NXCTFCommit,
			s.connectionZone,
			modes.TableLBHairpin,
			openflow.NewActionNATDst(b.Address, b.Port),
		))
	}
	return g
}

// checkBackendsFreeLocked refuses backends any other VIP of the same
// protocol already serves: a backend's replies are matched to their VIP by
// source address:port alone. A retired backend is free once its entries are
// gone. The caller holds s.mu.
func (s *Service) checkBackendsFreeLocked(self vipKey, protocol string, backends []Backend) error {
	for key, state := range s.vips {
		if key == self || key.proto != protocol {
			continue
		}
		for _, b := range backends {
			if _, serves := state.healthy[b.addrPort()]; serves || slices.Contains(state.retired, b.addrPort()) {
				return ErrBackendInUse
			}
		}
	}
	return nil
}

// groupIDFor derives the deterministic group ID for a key: the low 16 bits
// of the key hash inside the load balancer range, linearly probed past IDs
// already claimed by other VIPs.
func (s *Service) groupIDFor(key vipKey) (uint32, error) {
	inUse := make(map[uint32]struct{}, len(s.vips))
	for _, state := range s.vips {
		inUse[state.groupID] = struct{}{}
	}
	slot := uint32(xxhash.Sum64String(key.String()) & 0xFFFF)
	for i := 0; i < groupIDSpace; i++ {
		id := GroupIDBase | ((slot + uint32(i)) & 0xFFFF)
		if _, taken := inUse[id]; !taken {
			return id, nil
		}
	}
	return 0, ErrGroupIDExhausted
}

// effectiveAlgorithm resolves a VIP's algorithm against the service default.
func (s *Service) effectiveAlgorithm(vip VIP) string {
	if vip.Algorithm != "" {
		return vip.Algorithm
	}
	return s.cfg.Algorithm
}

// installVIPLocked allocates the VIP's group ID, programs the select group,
// and installs the VIP flows. existingGroups
// lists group IDs already present on the bridge (from Start recovery) so
// the group is modified instead of re-added. A VIP whose removal has begun is
// removed first. The caller holds s.mu.
func (s *Service) installVIPLocked(ctx context.Context, vip VIP, existingGroups map[uint32]struct{}) (err error) {
	key := vip.key()
	if state, exists := s.vips[key]; exists {
		if !state.removing {
			return ErrVIPExists
		}
		if err := s.removeVIPLocked(ctx, key); err != nil {
			return err
		}
	}
	if err := s.checkBackendsFreeLocked(key, vip.Protocol, vip.Backends); err != nil {
		return err
	}

	// A VIP is installed whole or not at all: every step below that fails
	// takes back what the steps before it put on the switch, so nothing is
	// left behind that no VIP state accounts for.
	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		var undoErrs []error
		for i := len(undo) - 1; i >= 0; i-- {
			if undoErr := undo[i](); undoErr != nil {
				undoErrs = append(undoErrs, undoErr)
			}
		}
		if len(undoErrs) > 0 {
			err = errors.Join(err, &OpError{Op: "rollback", Err: errors.Join(undoErrs...)})
		}
	}()

	groupID, err := s.groupIDFor(key)
	if err != nil {
		return err
	}

	state := &vipState{
		vip:     vip,
		groupID: groupID,
		healthy: make(map[netip.AddrPort]bool, len(vip.Backends)),
	}
	// Backends start healthy; the prober demotes unreachable ones after
	// Fall consecutive failures.
	for _, b := range vip.Backends {
		state.healthy[b.addrPort()] = true
	}

	// The openflow client stamps the group mod command (add vs modify),
	// so recovery reuses a surviving group instead of failing OFPGC_ADD.
	program := s.deps.Groups.AddGroup
	if _, present := existingGroups[groupID]; present {
		program = s.deps.Groups.ModifyGroup
	}
	if err := program(ctx, s.cfg.Bridge, s.groupMod(state)); err != nil {
		return &OpError{Op: "group-add", Err: err}
	}
	undo = append(undo, func() error { return s.deps.Groups.DeleteGroup(ctx, s.cfg.Bridge, groupID) })

	flows := s.vipFlowRules(vip, groupID)
	if err := s.deps.Controller.InstallFlows(s.cfg.Bridge, flows); err != nil {
		// A batch that failed may still have installed some of its flows.
		undo = append(undo, func() error { return s.deleteFlowsLocked(ctx, s.withoutSharedDropLocked(key, flows)) })
		return &OpError{Op: "install", Err: err}
	}
	state.flows = flows
	s.vips[key] = state

	if vip.Protocol == ProtocolUDP {
		s.deps.Logger.Warn("load balancer VIP is UDP: backends are not health probed and are treated as always healthy",
			slog.String("vip", key.String()))
	}

	return nil
}

// removeVIPLocked tears down a VIP's flows and group, and then the conntrack
// entries of its connections, which the flows could renew. Each step can be
// repeated: when one fails the VIP stays, without a backend, until another
// call gets to the end. The caller holds s.mu.
func (s *Service) removeVIPLocked(ctx context.Context, key vipKey) error {
	state, exists := s.vips[key]
	if !exists {
		return ErrVIPNotFound
	}
	state.removing = true
	state.vip.Backends = nil
	state.retire(nil)

	if err := s.deleteFlowsLocked(ctx, s.withoutSharedDropLocked(key, slices.Concat(state.flows, state.staleFlows))); err != nil {
		return err
	}

	if err := s.deps.Groups.DeleteGroup(ctx, s.cfg.Bridge, state.groupID); err != nil {
		return &OpError{Op: "group-delete", Err: err}
	}

	if err := s.deps.Conntrack.DeleteEntries(ctx, s.vipEntries(key, state.retired)); err != nil {
		return &OpError{Op: "conntrack", Err: err}
	}

	delete(s.vips, key)
	return nil
}

// finishRetirementLocked removes what is left of the backends that no longer
// serve an installed VIP: their flows, and then the conntrack entries of
// their connections, which the flows could renew. The group must not select
// them any more. The caller holds s.mu.
func (s *Service) finishRetirementLocked(ctx context.Context, key vipKey, state *vipState) error {
	if err := s.deleteFlowsLocked(ctx, state.staleFlows); err != nil {
		return err
	}
	state.staleFlows = nil
	if len(state.retired) == 0 {
		return nil
	}
	if err := s.deps.Conntrack.DeleteEntries(ctx, s.backendEntries(key, state.retired)); err != nil {
		return &OpError{Op: "conntrack", Err: err}
	}
	state.retired = nil
	return nil
}

// allocateZonesLocked takes the service's two conntrack zones, or neither.
// The caller holds s.mu.
func (s *Service) allocateZonesLocked(ctx context.Context) error {
	zones := make(map[string]uint16, len(zoneKeys))
	for _, key := range zoneKeys {
		zone, err := s.deps.Allocator.Allocate(ctx, AllocatorOwnerLB, key)
		if err != nil {
			err = &OpError{Op: "allocate", Err: err}
			if releaseErr := s.releaseZonesLocked(ctx); releaseErr != nil {
				err = errors.Join(err, &OpError{Op: "rollback", Err: releaseErr})
			}
			return err
		}
		zones[key] = zone
	}
	s.hairpinZone = zones[hairpinZoneKey]
	s.connectionZone = zones[connectionZoneKey]
	return nil
}

// releaseZonesLocked gives back whichever of the service's two conntrack
// zones the allocator holds, continuing past a failed release. A refused
// allocation can still hold its zone: the allocator keeps one it could not
// persist. The caller holds s.mu.
func (s *Service) releaseZonesLocked(ctx context.Context) error {
	var errs []error
	for _, key := range zoneKeys {
		if _, held := s.deps.Allocator.Lookup(AllocatorOwnerLB, key); !held {
			continue
		}
		if err := s.deps.Allocator.Release(ctx, AllocatorOwnerLB, key); err != nil {
			errs = append(errs, err)
		}
	}
	s.hairpinZone, s.connectionZone = 0, 0
	return errors.Join(errs...)
}

// releaseUnusedZones gives back every load balancer zone the service does
// not use: earlier versions held one for each VIP, and the allocator
// restores them from the bridge.
func (s *Service) releaseUnusedZones(ctx context.Context) error {
	for name := range s.deps.Allocator.Snapshot() {
		key, owned := strings.CutPrefix(name, AllocatorOwnerLB+"/")
		if !owned || slices.Contains(zoneKeys, key) {
			continue
		}
		if err := s.deps.Allocator.Release(ctx, AllocatorOwnerLB, key); err != nil {
			return &OpError{Op: "release", Err: err}
		}
	}
	return nil
}

// Start programs the load balancer pipeline: per-VIP select groups first
// (flows referencing a group require it to exist), then the scaffolding and
// VIP flows, and the table 10 gate last so packets never enter the pipeline
// before it is complete. Stale groups left in the load balancer range by a
// previous run are removed, and health probing begins.
//
// The flows a previous run left are reconciled the same way (#557): every
// flow this start installs carries a fresh generation under the load
// balancer owner, and after the gate is in place every load balancer flow
// of an older generation is swept.
func (s *Service) Start(ctx context.Context) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active {
		return ErrAlreadyStarted
	}

	cookie, err := ovs.NewGenerationCookie(CookieLoadBalancer)
	if err != nil {
		return &OpError{Op: "generation", Err: err}
	}
	s.cookie = fmt.Sprintf("0x%x", cookie)

	// The zones come first: every VIP's flows and group name them.
	if err := s.allocateZonesLocked(ctx); err != nil {
		return err
	}

	// Start is transactional. The gateway registers the service only when
	// Start succeeds, so a failed Start has no Stop to clean up after it:
	// whatever it programmed or allocated is taken back here instead of
	// being stranded on the bridge.
	defer func() {
		if err == nil {
			return
		}
		if rollbackErr := s.rollbackStartLocked(ctx); rollbackErr != nil {
			err = errors.Join(err, rollbackErr)
		}
	}()

	// Recover the group table: IDs in the LB range from a previous run.
	descs, err := s.deps.Groups.GetGroupDesc(ctx, s.cfg.Bridge)
	if err != nil {
		return &OpError{Op: "group-desc", Err: err}
	}
	existing := make(map[uint32]struct{})
	for _, d := range descs {
		if d.GroupID&GroupIDMask == GroupIDBase {
			existing[d.GroupID] = struct{}{}
		}
	}

	for _, vip := range s.cfg.VIPs {
		if err := s.installVIPLocked(ctx, vip, existing); err != nil {
			return err
		}
	}

	// Delete stale LB-range groups no configured VIP claimed.
	claimed := make(map[uint32]struct{}, len(s.vips))
	for _, state := range s.vips {
		claimed[state.groupID] = struct{}{}
	}
	for id := range existing {
		if _, ok := claimed[id]; ok {
			continue
		}
		if err := s.deps.Groups.DeleteGroup(ctx, s.cfg.Bridge, id); err != nil {
			return &OpError{Op: "group-delete", Err: err}
		}
	}

	if err := s.deps.Controller.InstallFlows(s.cfg.Bridge, s.baseRules()); err != nil {
		return &OpError{Op: "install", Err: err}
	}
	if err := s.deps.Controller.InstallFlows(s.cfg.Bridge, []zoneflows.FlowRule{s.gateRule()}); err != nil {
		return &OpError{Op: "install", Err: err}
	}
	if err := ovs.SweepStaleGenerations(ctx, s.deps.OVS, s.cfg.Bridge, cookie); err != nil {
		return &OpError{Op: "sweep", Err: err}
	}
	// Only now does no flow of an earlier version name these zones.
	if err := s.releaseUnusedZones(ctx); err != nil {
		return err
	}

	proberCtx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.prober.run(proberCtx)
	}()

	s.lastReconcile = time.Now()
	s.active = true

	s.deps.Logger.Info("load balancer service started",
		slog.String("bridge", s.cfg.Bridge),
		slog.String("algorithm", s.cfg.Algorithm),
		slog.Int("vips", len(s.vips)),
	)

	return nil
}

// rollbackStartLocked takes back a failed Start: the gate first, on its own,
// so a failed owner-wide delete cannot leave it steering traffic into flows
// nobody manages; then every load-balancer flow (one cookie-masked delete
// covers the scaffolding and VIP flows), the installed VIPs' groups, and the
// two conntrack zones. It carries on past a failed step so one refusal does
// not strand the rest. The caller holds s.mu.
func (s *Service) rollbackStartLocked(ctx context.Context) error {
	var errs []error
	if err := s.deleteGate(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := s.deps.OVS.DeleteFlowsByCookie(ctx, s.cfg.Bridge, CookieLoadBalancer, CookieMask); err != nil {
		errs = append(errs, err)
	}
	for _, state := range s.vips {
		if err := s.deps.Groups.DeleteGroup(ctx, s.cfg.Bridge, state.groupID); err != nil {
			errs = append(errs, err)
		}
	}
	if err := s.releaseZonesLocked(ctx); err != nil {
		errs = append(errs, err)
	}
	s.vips = make(map[vipKey]*vipState)
	if len(errs) > 0 {
		return &OpError{Op: "rollback", Err: errors.Join(errs...)}
	}
	return nil
}

// deleteGate removes the table 10 gate that diverts traffic into the
// load-balancer tables.
func (s *Service) deleteGate(ctx context.Context) error {
	gate := s.gateRule()
	return s.deps.OVS.DeleteFlowStrict(ctx, s.cfg.Bridge, &ovs.FlowMod{
		Table:    gate.Table,
		Priority: gate.Priority,
		Match:    gate.Match,
		Cookie:   gate.Cookie,
	})
}

// Stop cancels health probing, removes the table 10 gate first (so traffic
// falls back to the base pipeline), deletes every load-balancer-owned flow
// by cookie, removes the select groups, and releases the conntrack zones.
func (s *Service) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.active {
		s.mu.Unlock()
		return ErrNotStarted
	}
	cancel := s.cancel
	s.mu.Unlock()

	cancel()
	s.wg.Wait()

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.deleteGate(ctx); err != nil {
		return &OpError{Op: "delete", Err: err}
	}

	if err := s.deps.OVS.DeleteFlowsByCookie(ctx, s.cfg.Bridge, CookieLoadBalancer, CookieMask); err != nil {
		return &OpError{Op: "delete", Err: err}
	}

	var teardownErrs []error
	for _, state := range s.vips {
		if err := s.deps.Groups.DeleteGroup(ctx, s.cfg.Bridge, state.groupID); err != nil {
			teardownErrs = append(teardownErrs, err)
		}
	}

	if err := s.releaseZonesLocked(ctx); err != nil {
		teardownErrs = append(teardownErrs, err)
	}

	s.vips = make(map[vipKey]*vipState)
	s.active = false
	s.cancel = nil

	s.deps.Logger.Info("load balancer service stopped", slog.String("bridge", s.cfg.Bridge))

	if len(teardownErrs) > 0 {
		return &OpError{Op: "release", Err: errors.Join(teardownErrs...)}
	}
	return nil
}

// AddVIP validates and installs a VIP at runtime.
func (s *Service) AddVIP(ctx context.Context, vip VIP) error {
	if err := vip.Validate(s.cfg.MaxBackends); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return ErrNotStarted
	}
	if err := s.installVIPLocked(ctx, vip, nil); err != nil {
		return err
	}
	s.lastReconcile = time.Now()
	return nil
}

// RemoveVIP tears down the VIP identified by protocol and address:port.
// Established connections lose their divert flow and stop being translated,
// and their conntrack entries are removed, so that no late ICMP error about
// one is forwarded. After an error the VIP is still listed, without a
// backend and with RemovalPending, and another call completes the removal.
func (s *Service) RemoveVIP(ctx context.Context, protocol string, addr netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return ErrNotStarted
	}
	if err := s.removeVIPLocked(ctx, vipKey{proto: protocol, addr: addr.Addr(), port: addr.Port()}); err != nil {
		return err
	}
	s.lastReconcile = time.Now()
	return nil
}

// GetVIP returns the status of one VIP.
func (s *Service) GetVIP(protocol string, addr netip.AddrPort) (VIPStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	state, ok := s.vips[vipKey{proto: protocol, addr: addr.Addr(), port: addr.Port()}]
	if !ok {
		return VIPStatus{}, ErrVIPNotFound
	}
	return s.statusLocked(state), nil
}

// ListVIPs returns the status of every installed VIP.
func (s *Service) ListVIPs() []VIPStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]VIPStatus, 0, len(s.vips))
	for _, state := range s.vips {
		out = append(out, s.statusLocked(state))
	}
	return out
}

// SetBackends replaces the backend set of an installed VIP: the reply
// diverts follow the new set, the select group is rebuilt, and the healthy
// map re-seeded (new backends start healthy; the prober demotes
// unreachable ones). The new flows go in before the group can select a new
// backend, and the flows of removed backends come out after it no longer
// can; a removed backend's established connections stop being translated and
// their conntrack entries are removed, as a removed VIP's are. When only that
// removal fails, the new set serves the VIP and RemovalPending is set; another
// call, or Reconcile, completes it. A VIP whose own removal did not finish is
// removed to the end and installed again with the backends.
func (s *Service) SetBackends(ctx context.Context, protocol string, addr netip.AddrPort, backends []Backend) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return ErrNotStarted
	}
	key := vipKey{proto: protocol, addr: addr.Addr(), port: addr.Port()}
	state, ok := s.vips[key]
	if !ok {
		return ErrVIPNotFound
	}

	candidate := state.vip
	candidate.Backends = backends
	if err := candidate.Validate(s.cfg.MaxBackends); err != nil {
		return err
	}
	if err := s.checkBackendsFreeLocked(key, protocol, backends); err != nil {
		return err
	}
	if state.removing {
		if err := s.installVIPLocked(ctx, candidate, nil); err != nil {
			return err
		}
		s.lastReconcile = time.Now()
		return nil
	}
	flows := s.vipFlowRules(candidate, state.groupID)
	if err := s.deps.Controller.InstallFlows(s.cfg.Bridge, flows); err != nil {
		return &OpError{Op: "install", Err: err}
	}

	healthy := make(map[netip.AddrPort]bool, len(backends))
	for _, b := range backends {
		ap := b.addrPort()
		if prev, seen := state.healthy[ap]; seen {
			healthy[ap] = prev
		} else {
			healthy[ap] = true
		}
	}

	prevVIP, prevHealthy, prevRetired := state.vip, state.healthy, slices.Clone(state.retired)
	state.vip = candidate
	state.retire(healthy)
	if err := s.deps.Groups.ModifyGroup(ctx, s.cfg.Bridge, s.groupMod(state)); err != nil {
		state.vip = prevVIP
		state.healthy = prevHealthy
		state.retired = prevRetired
		// The old backends' flows are all still installed; only the new
		// ones' reply diverts have to come back out.
		if delErr := s.deleteFlowsLocked(ctx, staleFlows(flows, state.flows)); delErr != nil {
			return &OpError{Op: "group-modify", Err: errors.Join(err, delErr)}
		}
		return &OpError{Op: "group-modify", Err: err}
	}
	state.staleFlows = staleFlows(slices.Concat(state.staleFlows, state.flows), flows)
	state.flows = flows
	if err := s.finishRetirementLocked(ctx, key, state); err != nil {
		return err
	}
	s.lastReconcile = time.Now()
	return nil
}

// staleFlows returns the rules in from that keep is not installing again.
// A rule is identified as OVS identifies it for a strict delete: table,
// priority and match.
func staleFlows(from, keep []zoneflows.FlowRule) []zoneflows.FlowRule {
	type identity struct {
		table, priority int
		match           string
	}
	kept := make(map[identity]struct{}, len(keep))
	for _, r := range keep {
		kept[identity{r.Table, r.Priority, r.Match}] = struct{}{}
	}
	var out []zoneflows.FlowRule
	for _, r := range from {
		if _, ok := kept[identity{r.Table, r.Priority, r.Match}]; !ok {
			out = append(out, r)
		}
	}
	return out
}

// deleteFlowsLocked strict-deletes rules. The caller holds s.mu.
func (s *Service) deleteFlowsLocked(ctx context.Context, rules []zoneflows.FlowRule) error {
	for _, rule := range rules {
		if err := s.deps.OVS.DeleteFlowStrict(ctx, s.cfg.Bridge, &ovs.FlowMod{
			Table:    rule.Table,
			Priority: rule.Priority,
			Match:    rule.Match,
			Cookie:   rule.Cookie,
		}); err != nil {
			return &OpError{Op: "delete", Err: err}
		}
	}
	return nil
}

// SetBackendHealth marks a backend healthy or unhealthy and rebuilds the
// VIP's select group from the healthy set. All backends down produces a
// bucketless group: new connections drop (fail closed) while established
// connections continue via conntrack.
func (s *Service) SetBackendHealth(ctx context.Context, protocol string, addr netip.AddrPort, backend netip.AddrPort, healthy bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return ErrNotStarted
	}
	key := vipKey{proto: protocol, addr: addr.Addr(), port: addr.Port()}
	state, ok := s.vips[key]
	if !ok {
		return ErrVIPNotFound
	}
	current, tracked := state.healthy[backend]
	if !tracked {
		return ErrBackendNotFound
	}
	if current == healthy {
		return nil
	}

	state.healthy[backend] = healthy
	if err := s.deps.Groups.ModifyGroup(ctx, s.cfg.Bridge, s.groupMod(state)); err != nil {
		state.healthy[backend] = current
		return &OpError{Op: "group-modify", Err: err}
	}

	s.deps.Logger.Info("load balancer backend health transition",
		slog.String("vip", key.String()),
		slog.String("backend", backend.String()),
		slog.Bool("healthy", healthy),
		slog.Int("healthy_backends", len(state.healthyBackends())),
	)
	return nil
}

// Reconcile re-converges the datapath against the in-memory VIP set:
// scaffolding and VIP flows are re-installed (OFPFC_ADD replaces identical
// match+priority entries) and every select group is rebuilt from its
// current healthy set. A removal of a VIP or a backend that failed before is
// completed after that.
func (s *Service) Reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return ErrNotStarted
	}

	rules := s.baseRules()
	for _, state := range s.vips {
		if !state.removing {
			rules = append(rules, state.flows...)
		}
	}
	rules = append(rules, s.gateRule())
	if err := s.deps.Controller.InstallFlows(s.cfg.Bridge, rules); err != nil {
		return &OpError{Op: "reconcile", Err: err}
	}

	for _, state := range s.vips {
		if state.removing {
			continue
		}
		if err := s.deps.Groups.ModifyGroup(ctx, s.cfg.Bridge, s.groupMod(state)); err != nil {
			return &OpError{Op: "reconcile", Err: err}
		}
	}

	var pending []error
	for key, state := range s.vips {
		var err error
		if state.removing {
			err = s.removeVIPLocked(ctx, key)
		} else {
			err = s.finishRetirementLocked(ctx, key, state)
		}
		if err != nil {
			pending = append(pending, err)
		}
	}
	if len(pending) > 0 {
		return &OpError{Op: "reconcile", Err: errors.Join(pending...)}
	}

	s.lastReconcile = time.Now()
	s.deps.Logger.Info("load balancer service reconciled",
		slog.String("bridge", s.cfg.Bridge),
		slog.Int("vips", len(s.vips)),
	)
	return nil
}

// Active reports whether the service is started.
func (s *Service) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// Health returns a snapshot of the service state.
func (s *Service) Health() Health {
	s.mu.Lock()
	defer s.mu.Unlock()

	h := Health{
		Active:        s.active,
		VIPCount:      len(s.vips),
		LastReconcile: s.lastReconcile,
	}
	for _, state := range s.vips {
		h.TotalBackends += len(state.vip.Backends)
		h.HealthyBackends += len(state.healthyBackends())
	}
	return h
}

// statusLocked builds the status snapshot for a VIP. The caller holds s.mu.
func (s *Service) statusLocked(state *vipState) VIPStatus {
	vip := state.vip
	vip.Algorithm = s.effectiveAlgorithm(vip)
	status := VIPStatus{
		VIP:            vip,
		CTZone:         s.connectionZone,
		GroupID:        state.groupID,
		RemovalPending: state.removalPending(),
		Backends:       make([]BackendStatus, 0, len(state.vip.Backends)),
	}
	for _, b := range state.vip.Backends {
		status.Backends = append(status.Backends, BackendStatus{
			Backend: b,
			Healthy: state.healthy[b.addrPort()],
		})
	}
	return status
}

// probeTargets snapshots the TCP backends of every VIP for the prober. UDP
// VIPs are excluded: they carry no probeable liveness signal and stay
// always healthy.
func (s *Service) probeTargets() []probeTarget {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return nil
	}
	var targets []probeTarget
	for key, state := range s.vips {
		if key.proto != ProtocolTCP {
			continue
		}
		for _, b := range state.vip.Backends {
			targets = append(targets, probeTarget{
				vip:     key,
				backend: b.addrPort(),
			})
		}
	}
	return targets
}

// applyProbeResult is the prober's transition callback: it flips the
// backend's health and rebuilds the VIP group. It returns an error when the
// switch refused the change; a stopped service or a target removed since the
// probe has nothing left to change.
func (s *Service) applyProbeResult(ctx context.Context, target probeTarget, healthy bool) error {
	err := s.SetBackendHealth(ctx, target.vip.proto,
		netip.AddrPortFrom(target.vip.addr, target.vip.port), target.backend, healthy)
	if err == nil || errors.Is(err, ErrNotStarted) || errors.Is(err, ErrVIPNotFound) || errors.Is(err, ErrBackendNotFound) {
		return nil
	}
	s.deps.Logger.Error("load balancer health transition failed",
		slog.String("vip", target.vip.String()),
		slog.String("backend", target.backend.String()),
		slog.Bool("healthy", healthy),
		slog.String("error", err.Error()),
	)
	return err
}
