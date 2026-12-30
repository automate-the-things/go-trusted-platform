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
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

const (
	// CookieServiceVIP is the owner id, in the high 32 bits, of the cookie
	// of every flow the package installs. The low 32 bits are fresh for
	// every install of a service.
	CookieServiceVIP uint64 = 0xF1BE000700000000

	// GroupIDBase is the first of the group IDs the package uses; the low
	// 16 bits number the groups.
	GroupIDBase uint32 = 0x53560000

	// AllocatorOwner is the owner of the package's conntrack zones.
	AllocatorOwner = "servicevip"

	// groupIDMask selects the package's part of a group ID.
	groupIDMask uint32 = 0xFFFF0000

	// groupIDSpace is the number of group IDs the package has.
	groupIDSpace = 1 << 16

	// cleanupTimeout bounds the cleanup that ends a Sync, which goes on
	// when the caller's context has ended.
	cleanupTimeout = 30 * time.Second
)

var (
	// errMissingDependency is returned by NewProgrammer.
	errMissingDependency = errors.New("servicevip: missing dependency")

	// errConflict is returned for a service listed twice, and for a
	// service port whose address, protocol and port another service of
	// the VRF has.
	errConflict = errors.New("servicevip: conflicting services")

	// errGroupIDExhausted is returned when no run of free group IDs is
	// long enough for a service's ports.
	errGroupIDExhausted = errors.New("servicevip: group IDs exhausted")
)

// Deps are what a Programmer works with.
type Deps struct {
	Controller policy.FlowController
	Groups     ovs.GroupClient
	Conntrack  ovs.ConntrackFlusher
	Allocator  *ct.ZoneAllocator
	Config     Config

	// Logger is slog.Default() when nil.
	Logger *slog.Logger
}

// Bound is a service and the number of the VRF its address is in.
type Bound struct {
	VRF     uint32
	Service Service
}

// Programmer keeps the service flows and groups of one bridge.
//
// All services of a VRF share its two conntrack zones: an endpoint's replies
// are found by its address and port alone, so services that share an endpoint
// must share the zones (see VRF).
type Programmer struct {
	deps Deps

	mu       sync.Mutex
	services map[Key]*programmed

	// table is what the programmer last put on the bridge. A flow several
	// services need is there once, under the cookie of one of them.
	table map[flowID]zoneflows.FlowRule

	// started is set by the first Sync that reads the bridge. What it finds
	// there of a previous process is in inherited, until a Sync has replaced
	// all of it.
	started   bool
	inherited *inheritance
}

// inheritance is what a previous process left on the bridge. The programmer
// cannot tell which service a flow of it serves, so it keeps all of it while
// a service that may depend on it is not installed.
type inheritance struct {
	groups map[uint32]struct{}

	// generations are the groups, by cookie, of the installs since: also a
	// failed one may have replaced flows of the previous process.
	generations map[string][]*openflow.GroupMod
}

// programmed is a service that is on the bridge.
type programmed struct {
	cookie   string
	zoneKeys []string
	groupID  uint32
	rules    []zoneflows.FlowRule // without cookie, as Rules built them
	groups   []*openflow.GroupMod
}

// flowID is what the switch tells flows apart by.
type flowID struct {
	table, priority int
	match           string
}

func idOf(rule zoneflows.FlowRule) flowID {
	return flowID{table: rule.Table, priority: rule.Priority, match: rule.Match}
}

// bridgeState is what the bridge holds of the package, read when a Sync
// starts and extended with what the Sync adds.
type bridgeState struct {
	flows  map[string]int // cookie to number of flows
	groups map[uint32]struct{}
}

// NewProgrammer returns a Programmer. It touches no switch: the first Sync
// replaces what a previous process left.
func NewProgrammer(deps Deps) (*Programmer, error) {
	switch {
	case deps.Controller == nil:
		return nil, fmt.Errorf("%w: flow controller", errMissingDependency)
	case deps.Groups == nil:
		return nil, fmt.Errorf("%w: group client", errMissingDependency)
	case deps.Conntrack == nil:
		return nil, fmt.Errorf("%w: conntrack client", errMissingDependency)
	case deps.Allocator == nil:
		return nil, fmt.Errorf("%w: conntrack zone allocator", errMissingDependency)
	case deps.Config.Bridge == "":
		return nil, fmt.Errorf("%w: bridge name", errMissingDependency)
	}
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	return &Programmer{
		deps:     deps,
		services: make(map[Key]*programmed),
		table:    make(map[flowID]zoneflows.FlowRule),
	}, nil
}

// Sync makes the bridge hold exactly the desired services: it installs what
// is new, changed or lost, and removes every other flow, group and conntrack
// zone of the package, those of a previous process included.
//
// A changed service moves to new groups and only then loses the old ones, so
// its traffic sees no gap. A service that fails to install is rolled back to
// what it was before, or to nothing when it is new; the others are installed
// all the same and the error is returned. The next Sync tries again.
//
// The flows of a previous process are removed once the services that replace
// them are installed. While one of them fails at the switch, a Sync takes no
// flow off the bridge. A service that Rules refuses is not waited for.
func (p *Programmer) Sync(ctx context.Context, desired []Bound) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	bridge, err := p.readBridge(ctx)
	if err != nil {
		return err
	}
	lost := p.lostServices(bridge)
	if !p.started {
		p.started = true
		if len(bridge.flows)+len(bridge.groups) > 0 {
			p.inherited = &inheritance{
				groups:      maps.Clone(bridge.groups),
				generations: make(map[string][]*openflow.GroupMod),
			}
		}
	}
	accepted, errs := accept(desired)

	wanted := make(map[Key]struct{}, len(accepted))
	for _, b := range accepted {
		if b.Service.Kind != KindHeadless {
			wanted[b.Service.Key] = struct{}{}
		}
	}
	unfinished := false
	for _, b := range accepted {
		if err := ctx.Err(); err != nil {
			unfinished = true
			errs = append(errs, err)
			break
		}
		if b.Service.Kind == KindHeadless {
			continue
		}
		_, reinstall := lost[b.Service.Key]
		if retry, err := p.install(ctx, b, bridge, reinstall); err != nil {
			unfinished = unfinished || retry
			errs = append(errs, fmt.Errorf("servicevip: service %s: %w", keyName(b.Service.Key), err))
		}
	}
	for key := range p.services {
		if _, ok := wanted[key]; !ok {
			delete(p.services, key)
		}
	}
	if !unfinished {
		p.inherited = nil
	}
	if err := p.cleanup(ctx, bridge); err != nil {
		errs = append(errs, err)
	}

	p.deps.Logger.Debug("service addresses synced",
		slog.String("bridge", p.deps.Config.Bridge),
		slog.Int("services", len(p.services)),
		slog.Int("errors", len(errs)))
	return errors.Join(errs...)
}

// Stop removes every flow, group and conntrack zone of the package. A later
// Sync programs the bridge again.
func (p *Programmer) Stop(ctx context.Context) error {
	return p.Sync(ctx, nil)
}

// accept returns the desired services in key order without those that
// conflict with an earlier one, and an error for each it left out.
func accept(desired []Bound) ([]Bound, []error) {
	type socket struct {
		vrf      uint32
		address  netip.Addr
		protocol Protocol
		port     uint16
	}
	ordered := slices.Clone(desired)
	slices.SortStableFunc(ordered, func(a, b Bound) int {
		x, y := a.Service.Key, b.Service.Key
		return cmp.Or(cmp.Compare(x.Tenant, y.Tenant), cmp.Compare(x.Namespace, y.Namespace), cmp.Compare(x.Name, y.Name))
	})

	var errs []error
	accepted := make([]Bound, 0, len(ordered))
	keys := make(map[Key]struct{}, len(ordered))
	owners := make(map[socket]Key)
next:
	for _, b := range ordered {
		key := b.Service.Key
		if _, dup := keys[key]; dup {
			errs = append(errs, fmt.Errorf("%w: service %s is listed twice", errConflict, keyName(key)))
			continue
		}
		keys[key] = struct{}{}
		if b.Service.Kind != KindHeadless {
			sockets := make(map[socket]Key, len(b.Service.Ports))
			for _, port := range b.Service.Ports {
				s := socket{b.VRF, b.Service.Address.Unmap(), port.Protocol, port.Port}
				owner, taken := owners[s]
				if !taken {
					owner, taken = sockets[s]
				}
				if taken {
					errs = append(errs, fmt.Errorf("%w: service %s: %s port %d of %s in VRF %d is taken by %s",
						errConflict, keyName(key), port.Protocol, port.Port, s.address, b.VRF, keyName(owner)))
					continue next
				}
				sockets[s] = key
			}
			for s := range sockets {
				owners[s] = key
			}
		}
		accepted = append(accepted, b)
	}
	return accepted, errs
}

// readBridge reads what the bridge holds of the package.
func (p *Programmer) readBridge(ctx context.Context) (*bridgeState, error) {
	name := p.deps.Config.Bridge
	descs, err := p.deps.Groups.GetGroupDesc(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("servicevip: list groups of %s: %w", name, err)
	}
	flows, err := p.deps.Controller.ListFlows(name)
	if err != nil {
		return nil, fmt.Errorf("servicevip: list flows of %s: %w", name, err)
	}

	state := &bridgeState{flows: make(map[string]int), groups: make(map[uint32]struct{})}
	for _, desc := range descs {
		if desc.GroupID&groupIDMask == GroupIDBase {
			state.groups[desc.GroupID] = struct{}{}
		}
	}
	for _, flow := range flows {
		for part := range strings.SplitSeq(flow, ",") {
			value, ok := strings.CutPrefix(part, "cookie=")
			if !ok {
				continue
			}
			cookie, err := strconv.ParseUint(value, 0, 64)
			if err != nil {
				return nil, fmt.Errorf("servicevip: flow %q of %s: %w", flow, name, err)
			}
			if cookie&ovs.OwnerCookieMask == CookieServiceVIP {
				state.flows[formatCookie(cookie)]++
			}
			break
		}
	}
	return state, nil
}

// lostServices returns the services of which a flow or a group is missing on
// the bridge.
func (p *Programmer) lostServices(bridge *bridgeState) map[Key]struct{} {
	expected := make(map[string]int)
	for _, rule := range p.table {
		expected[rule.Cookie]++
	}
	lost := make(map[Key]struct{})
	for key, service := range p.services {
		missing := slices.ContainsFunc(service.groups, func(group *openflow.GroupMod) bool {
			_, ok := bridge.groups[group.GroupID]
			return !ok
		}) || slices.ContainsFunc(service.rules, func(rule zoneflows.FlowRule) bool {
			cookie := p.table[idOf(rule)].Cookie
			return bridge.flows[cookie] != expected[cookie]
		})
		if missing {
			lost[key] = struct{}{}
		}
	}
	return lost
}

// install puts one service on the bridge under a new cookie and new groups.
// It does nothing when the service is there unchanged and reinstall is
// false. When it fails, p.services still has what was there before, and
// cleanup removes the rest; retry tells whether the same service can succeed
// in a later Sync.
func (p *Programmer) install(ctx context.Context, b Bound, bridge *bridgeState, reinstall bool) (retry bool, err error) {
	cfg := p.deps.Config
	zoneKeys := vrfZoneKeys(b.VRF)
	vrf := VRF{Number: b.VRF}
	for i, zone := range []*uint16{&vrf.Zone, &vrf.HairpinZone} {
		if *zone, err = p.deps.Allocator.Allocate(ctx, AllocatorOwner, zoneKeys[i]); err != nil {
			return true, err
		}
	}

	if current, ok := p.services[b.Service.Key]; ok && !reinstall {
		rules, groups, err := Rules(cfg, vrf, b.Service, current.groupID)
		if err != nil {
			return false, err
		}
		if reflect.DeepEqual(rules, current.rules) && sameGroups(groups, current.groups) {
			return false, nil
		}
	}

	groupID, err := freeGroupBlock(bridge.groups, len(b.Service.Ports))
	if err != nil {
		return true, err
	}
	rules, groups, err := Rules(cfg, vrf, b.Service, groupID)
	if err != nil {
		return false, err
	}
	generation, err := ovs.NewGenerationCookie(CookieServiceVIP)
	if err != nil {
		return true, err
	}
	cookie := formatCookie(generation)

	// A flow to a group needs the group, so the groups come first. Each is
	// recorded before it is added: a call that fails may have added it.
	for _, group := range groups {
		bridge.groups[group.GroupID] = struct{}{}
		if err := p.deps.Groups.AddGroup(ctx, cfg.Bridge, group); err != nil {
			return true, fmt.Errorf("add group %#x: %w", group.GroupID, err)
		}
	}

	stamped := stamp(rules, cookie)
	bridge.flows[cookie] += len(stamped)
	if p.inherited != nil {
		p.inherited.generations[cookie] = groups
	}
	if err := p.installInOrder(stamped); err != nil {
		err = fmt.Errorf("install flows: %w", err)
		if restoreErr := p.restore(stamped); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore flows: %w", restoreErr))
		}
		return true, err
	}
	for _, rule := range stamped {
		p.table[idOf(rule)] = rule
	}
	p.services[b.Service.Key] = &programmed{
		cookie: cookie, zoneKeys: zoneKeys, groupID: groupID, rules: rules, groups: groups,
	}
	return false, nil
}

// vrfZoneKeys returns the allocator keys of a VRF's service zone and of its
// hairpin zone.
func vrfZoneKeys(vrf uint32) []string {
	key := fmt.Sprintf("vrf-%d", vrf)
	return []string{key, key + "-hairpin"}
}

// installInOrder installs the flows of one service. Those that send new
// connections to a group go in a batch of their own, after the switch has
// confirmed the others: the flows of a batch take effect one by one, and a
// connection that reaches an endpoint before the endpoint's reply flow is
// there gets its answer from the wrong address.
func (p *Programmer) installInOrder(rules []zoneflows.FlowRule) error {
	var first, last []zoneflows.FlowRule
	for _, rule := range rules {
		if strings.HasPrefix(rule.Actions, "group:") {
			last = append(last, rule)
		} else {
			first = append(first, rule)
		}
	}
	if err := p.deps.Controller.InstallFlows(p.deps.Config.Bridge, first); err != nil {
		return err
	}
	return p.deps.Controller.InstallFlows(p.deps.Config.Bridge, last)
}

// restore puts back the flows a failed batch may have replaced.
func (p *Programmer) restore(failed []zoneflows.FlowRule) error {
	var previous []zoneflows.FlowRule
	for _, rule := range failed {
		if old, ok := p.table[idOf(rule)]; ok {
			previous = append(previous, old)
		}
	}
	if len(previous) == 0 {
		return nil
	}
	return p.deps.Controller.InstallFlows(p.deps.Config.Bridge, previous)
}

// cleanup removes every flow, group and zone of the package that no
// programmed service uses. The flows go first: deleting a group deletes the
// flows to it. While the programmer holds an inheritance only the groups of
// failed installs go.
func (p *Programmer) cleanup(ctx context.Context, bridge *bridgeState) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	if p.inherited != nil {
		return p.deleteGroups(ctx, bridge, p.inherited.inUse(bridge))
	}

	cookies := make(map[string]struct{}, len(p.services))
	groups := make(map[uint32]struct{})
	zones := make(map[string]struct{})
	for _, service := range p.services {
		cookies[service.cookie] = struct{}{}
		for _, key := range service.zoneKeys {
			zones[AllocatorOwner+"/"+key] = struct{}{}
		}
		for _, group := range service.groups {
			groups[group.GroupID] = struct{}{}
		}
	}

	if err := p.adoptSharedFlows(cookies); err != nil {
		return err
	}
	for cookie := range bridge.flows {
		if _, used := cookies[cookie]; used {
			continue
		}
		if err := p.deps.Controller.DeleteFlow(p.deps.Config.Bridge, "cookie="+cookie); err != nil {
			return fmt.Errorf("servicevip: delete flows of cookie %s: %w", cookie, err)
		}
	}
	for id, rule := range p.table {
		if _, used := cookies[rule.Cookie]; !used {
			delete(p.table, id)
		}
	}

	var errs []error
	if err := p.deleteGroups(ctx, bridge, groups); err != nil {
		errs = append(errs, err)
	}
	for name, zone := range p.deps.Allocator.Snapshot() {
		key, own := strings.CutPrefix(name, AllocatorOwner+"/")
		if _, used := zones[name]; used || !own {
			continue
		}
		// The next holder of the zone must not find the translations of
		// this one. A zone that was not flushed stays reserved, and the
		// next Sync tries again.
		if err := p.deps.Conntrack.FlushConntrackZone(ctx, p.deps.Config.Bridge, zone); err != nil {
			errs = append(errs, fmt.Errorf("servicevip: flush conntrack zone %d: %w", zone, err))
			continue
		}
		if err := p.deps.Allocator.Release(ctx, AllocatorOwner, key); err != nil {
			errs = append(errs, fmt.Errorf("servicevip: release conntrack zone: %w", err))
		}
	}
	return errors.Join(errs...)
}

// deleteGroups removes the package's groups that are not in used.
func (p *Programmer) deleteGroups(ctx context.Context, bridge *bridgeState, used map[uint32]struct{}) error {
	var errs []error
	for id := range bridge.groups {
		if _, ok := used[id]; ok {
			continue
		}
		if err := p.deps.Groups.DeleteGroup(ctx, p.deps.Config.Bridge, id); err != nil {
			errs = append(errs, fmt.Errorf("servicevip: delete group %#x: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// inUse returns the groups a flow on the bridge may name. It forgets the
// installs of which later ones have replaced every flow, so a service that
// fails again and again does not use up the group IDs.
func (i *inheritance) inUse(bridge *bridgeState) map[uint32]struct{} {
	used := maps.Clone(i.groups)
	for cookie, groups := range i.generations {
		if bridge.flows[cookie] == 0 {
			delete(i.generations, cookie)
			continue
		}
		for _, group := range groups {
			used[group.GroupID] = struct{}{}
		}
	}
	return used
}

// adoptSharedFlows moves the flows that a programmed service needs, but that
// are under a cookie about to be deleted, to the cookie of that service.
func (p *Programmer) adoptSharedFlows(cookies map[string]struct{}) error {
	orphans := make(map[flowID]struct{})
	for id, rule := range p.table {
		if _, used := cookies[rule.Cookie]; !used {
			orphans[id] = struct{}{}
		}
	}
	if len(orphans) == 0 {
		return nil
	}
	var adopted []zoneflows.FlowRule
	for _, service := range p.services {
		for _, rule := range service.rules {
			if _, ok := orphans[idOf(rule)]; ok {
				delete(orphans, idOf(rule))
				rule.Cookie = service.cookie
				adopted = append(adopted, rule)
			}
		}
	}
	if len(adopted) == 0 {
		return nil
	}
	if err := p.deps.Controller.InstallFlows(p.deps.Config.Bridge, adopted); err != nil {
		return fmt.Errorf("servicevip: move shared flows: %w", err)
	}
	for _, rule := range adopted {
		p.table[idOf(rule)] = rule
	}
	return nil
}

// freeGroupBlock returns the first of n successive group IDs that are not
// taken.
func freeGroupBlock(taken map[uint32]struct{}, n int) (uint32, error) {
	run := 0
	for i := range uint32(groupIDSpace) {
		if run == n {
			return GroupIDBase + i - uint32(n), nil
		}
		if _, used := taken[GroupIDBase+i]; used {
			run = 0
			continue
		}
		run++
	}
	if run >= n {
		return GroupIDBase + groupIDSpace - uint32(n), nil
	}
	return 0, errGroupIDExhausted
}

// sameGroups reports whether two lists hold the same groups. The client
// writes the header and command of a group it sends, so they do not count.
func sameGroups(a, b []*openflow.GroupMod) bool {
	return slices.EqualFunc(a, b, func(x, y *openflow.GroupMod) bool {
		return x.GroupID == y.GroupID && x.Type == y.Type && reflect.DeepEqual(x.Buckets, y.Buckets)
	})
}

// stamp returns the rules with a cookie.
func stamp(rules []zoneflows.FlowRule, cookie string) []zoneflows.FlowRule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].Cookie = cookie
	}
	return out
}

func formatCookie(cookie uint64) string {
	return fmt.Sprintf("0x%x", cookie)
}

func keyName(key Key) string {
	return key.Tenant + "/" + key.Namespace + "/" + key.Name
}
